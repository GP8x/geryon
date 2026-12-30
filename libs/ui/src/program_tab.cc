#include "geryon/ui/messages.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/code_ai.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/review_bar.hh"
#include "geryon/ui/review_list.hh"
#include "geryon/ui/review_tab.hh"
#include "geryon/ui/program_tab.hh"

#include <memory>
#include <QPushButton>
#include <QElapsedTimer>
#include <QTimer>

#include <QApplication>
#include <QAction>
#include <QCursor>
#include <QLabel>
#include <QPointer>
#include <QStyle>
#include <QVBoxLayout>
#include <algorithm>

#include "geryon/ai/ai_settings.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/wordmark.hh"
#include "geryon/ui/workspace.hh"
#ifdef GERYON_SCRIPTING
#include "geryon/ui/extensions.hh"
#endif
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "marked_function.hh"

namespace geryon::ui {

ProgramTab::ProgramTab(Workspace& workspace, QString path, QWidget* parent)
    : EditorTab(parent), workspace_(workspace), path_(std::move(path)) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  // While it's read: the wordmark at work, over what's being opened.
  opening_ = new QWidget(this);
  auto* middle = new QVBoxLayout(opening_);
  middle->setSpacing(space(Space::L));
  middle->addStretch(1);
  mark_ = new Wordmark(40, opening_);
  mark_->set_surface("ui.base");
  mark_->set_working(true);
  middle->addWidget(mark_, 0, Qt::AlignHCenter);
  status_ = new QLabel(tr("Opening %1…").arg(name()), opening_);
  status_->setAlignment(Qt::AlignCenter);
  status_->setEnabled(false);
  middle->addWidget(status_);
  // One that takes a moment can be given up; its room is there from the start.
  give_up_ = new QPushButton(tr("Cancel"), opening_);
  give_up_->setObjectName(QStringLiteral("OpeningCancel"));
  give_up_->setAutoDefault(false);
  QSizePolicy kept = give_up_->sizePolicy();
  kept.setRetainSizeWhenHidden(true);
  give_up_->setSizePolicy(kept);
  give_up_->hide();
  connect(give_up_, &QPushButton::clicked, this, &ProgramTab::cancel_wanted);
  middle->addWidget(give_up_, 0, Qt::AlignHCenter);
  middle->addStretch(1);
  layout->addWidget(opening_);
}

void ProgramTab::set_banner(QWidget* banner) {
  if (banner_ != nullptr && banner_ != banner) banner_->deleteLater();
  banner_ = banner;
  if (banner == nullptr) return;
  banner->setParent(this);
  // Under the recovery banner, which stays on top.
  static_cast<QVBoxLayout*>(layout())->insertWidget(recovery_ != nullptr ? 1 : 0, banner);
  banner->show();
}

NoticeBar* ProgramTab::recovery_banner() const { return qobject_cast<NoticeBar*>(recovery_.data()); }

void ProgramTab::update_recovery() {
  const QString notice = view_ != nullptr && document_ != nullptr ? workspace_.recovery_notice(*document_) : QString();
  if (notice.isEmpty()) {
    if (recovery_ != nullptr) {
      // Later: this can come from one of its own buttons.
      recovery_->hide();
      recovery_->deleteLater();
      recovery_ = nullptr;
    }
    return;
  }
  if (recovery_ != nullptr) {
    // Said again in place: a click on one of its buttons may still be under way (Discard… asks).
    if (auto* title = recovery_->findChild<QLabel*>(QStringLiteral("NoticeTitle"))) title->setText(notice);
    return;
  }
  auto* show = new QAction(tr("Show"), this);
  auto* keep = new QAction(tr("Keep"), this);
  auto* discard = new QAction(tr("Discard…"), this);
  auto* bar = new NoticeBar("archive-restore", notice, {}, {show, keep, discard}, false, this);
  for (QAction* a : {show, keep, discard}) a->setParent(bar);
  // One sentence in the body's face, the count in bold, wrapping in a narrow tab.
  if (auto* title = bar->findChild<QLabel*>(QStringLiteral("NoticeTitle"))) {
    title->setFont(role_font(TextRole::Body, bar->font()));
    title->setTextFormat(Qt::RichText);
    title->setWordWrap(true);
  }
  // Keep is the way on, filled; Show a quiet look; Discard… asks first.
  const QList<ActionButton*> buttons = bar->buttons();
  for (ActionButton* b : buttons) {
    b->setProperty("primary", b->action() == keep);
    b->setProperty("quiet", b->action() == show);
    b->style()->unpolish(b);
    b->style()->polish(b);
  }
  connect(show, &QAction::triggered, this, [this] {
    if (view_ == nullptr) return;
    // Selected as Select Program Changes selects, and the first of it brought into view.
    program::AddressSet changes = workspace_.recovered_changes(path_);
    if (changes.empty()) {
      if (ProgramOverlays* overlays = view_->overlays()) changes = overlays->step_set("unsaved");
    }
    if (changes.empty()) {
      Q_EMIT message(tr("Nothing differs from the saved version"));
      return;
    }
    view_->set_selection(changes);
    if (!changes.contains(view_->cursor_address())) view_->go_to(changes.first());
  });
  connect(keep, &QAction::triggered, this, [this] { workspace_.keep_recovered(path_); });
  connect(discard, &QAction::triggered, this, [this] { (void)workspace_.discard_recovered(this, path_); });
  static_cast<QVBoxLayout*>(layout())->insertWidget(0, bar);
  bar->show();
  recovery_ = bar;
}

void ProgramTab::keep_place() {
  // Where it was, for opening there next time (navigation.start.at = last).
  if (view_ != nullptr && document_ != nullptr && document_->loaded()) document_->set_ui_state(QStringLiteral("place"), view_->save_place());
}

ProgramTab::~ProgramTab() {
  keep_place();
  // The view reads the listing, down to its hover's preview, so it goes first.
  delete view_;
}

std::optional<program::Address> ProgramTab::start_symbol() const {
  const listing::ListingModel& m = *listing_;
  const bool underscores = workspace_.store().get(keys::start_underscores);
  for (const std::string& name : workspace_.store().get(keys::start_symbols)) {
    for (const std::string& tried : underscores ? std::vector<std::string>{name, "_" + name, "__" + name} : std::vector<std::string>{name}) {
      const auto a = m.find(tried);
      const program::MemoryBlock* b = a ? m.program().block_at(*a) : nullptr;
      if (b != nullptr && b->initialized()) return a;  // not an import's placeholder, which has no bytes
    }
  }
  return std::nullopt;
}

void ProgramTab::go_to_start() {
  if (view_ == nullptr) return;
  // The start symbol, else the lowest code block's start, else the lowest address.
  if (const auto a = start_symbol()) return view_->go_to(*a);
  for (const program::MemoryBlock& b : listing_->program().blocks()) {
    if ((b.flags & 1) != 0 && b.initialized()) return view_->go_to(b.start);
  }
  if (const auto first = listing_->first()) view_->go_to(*first);
}

QJsonObject ProgramTab::start_place() const {
  const listing::ListingModel& m = *listing_;
  const std::string at = workspace_.store().get(keys::start_at);
  const auto place_at = [](program::Address a) { return QJsonObject{{QStringLiteral("cursor"), QString::fromStdString(a.str())}}; };
  // Each falls back to the next, as ProgramStartingLocationPlugin's do.
  if (at == "last") {
    if (const QJsonObject kept = document_->ui_state(QStringLiteral("place")); !kept.isEmpty()) return kept;
    if (const auto& user = document_->ghidra_user_data(); user && user->last_address) {
      if (const auto a = m.program().addresses().parse(*user->last_address); a && m.program().block_at(*a) != nullptr) return place_at(*a);
    }
  }
  if (at == "last" || at == "symbol") {
    if (const auto a = start_symbol()) return place_at(*a);
  }
  if (at != "lowest") {
    for (const program::MemoryBlock& b : m.program().blocks()) {
      if ((b.flags & 1) != 0 && b.initialized()) return place_at(b.start);
    }
  }
  if (const auto first = m.first()) return place_at(*first);
  return {};
}

void ProgramTab::apply_scope() {
  if (view_ == nullptr || document_ == nullptr) return;
  const std::optional<ProgramDocument::Scope>& scope = document_->scope();
  const bool alone = scope && !scope_left_ && (scope->view || workspace_.store().get(keys::listing_only_scope));
  const program::AddressSet* now = view_->model().scope();
  if (!alone && now == nullptr) return;
  if (alone && now != nullptr && *now == scope->set) return;
  view_->set_scope(alone ? std::optional<program::AddressSet>(scope->set) : std::nullopt);
}

QString ProgramTab::name() const { return path_.section(QLatin1Char('/'), -1); }

void ProgramTab::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  load();
}

void ProgramTab::load() {
  if (document_ != nullptr) return;
  document_ = workspace_.document(path_);
  if (document_ == nullptr) {
    Q_EMIT load_failed(tr("no project is open"));
    return;
  }
  if (document_->loaded()) {
    finish_loading();
    return;
  }
  connect(document_.get(), &ProgramDocument::ready, this, &ProgramTab::finish_loading);
  connect(document_.get(), &ProgramDocument::failed, this, &ProgramTab::load_failed);
  connect(document_.get(), &ProgramDocument::failed, this, [this] {
    failed_ = true;
    if (mark_ != nullptr) mark_->set_working(false);
    Q_EMIT state_changed();
  });
  // Past a moment it can be canceled; past two seconds it says how long it's been.
  auto* ticks = new QTimer(opening_);
  connect(ticks, &QTimer::timeout, opening_, [this, ticks, clock = std::make_shared<QElapsedTimer>()] {
    if (!clock->isValid()) clock->start();
    if (failed_ || give_up_ == nullptr) return ticks->stop();
    give_up_->show();
    if (const qint64 s = (clock->elapsed() + 400) / 1000; s >= 2) status_->setText(tr("Opening %1… %2 s").arg(name()).arg(s));
  });
  ticks->start(400);
  Q_EMIT state_changed();
}

QString ProgramTab::title() const { return plain_title(); }

bool ProgramTab::unsaved() const { return document_ != nullptr && document_->unsaved(); }

void ProgramTab::focus_view() {
  if (view_ != nullptr) return view_->setFocus();
  setFocus();
}

FindBar* ProgramTab::find_bar() { return view_ != nullptr ? &view_->find_bar() : nullptr; }

bool ProgramTab::working() const { return document_ != nullptr && !document_->loaded() && !failed_; }

void ProgramTab::start_from(const ProgramTab& other) {
  if (other.view_ == nullptr) return;
  place_ = other.place();
  listing_ = other.listing_->another_view();
}

void ProgramTab::finish_loading() {
  if (view_ != nullptr) return;
  Q_EMIT state_changed();
  if (listing_ == nullptr) listing_ = document_->new_listing();
  view_ = new ListingView(workspace_.store(), *listing_, this);
  view_->set_layouts(&workspace_.layouts());
  view_->set_indicators(&workspace_.indicators());
  // The overlays; the selection is one of their layers, for the other views.
  if (ProgramOverlays* overlays = workspace_.overlays().of(document_)) {
    view_->set_overlays(overlays);
    connect(view_, &ListingView::selection_changed, overlays, [overlays, view = QPointer<ListingView>(view_)] {
      if (view != nullptr) overlays->set_selection(view->selection());
    });
  }
  delete opening_;
  opening_ = nullptr;
  give_up_ = nullptr;
  status_ = nullptr;
  mark_ = nullptr;
  layout()->addWidget(view_);
  view_->show();  // a layout would only get to it on the next pass of the event loop
  // A tab opened afresh starts where navigation.start.at says.
  if (place_.isEmpty()) place_ = start_place();
  view_->restore_place(place_);
  // After the program's first analysis: on to the start symbol, if the cursor hasn't moved.
  connect(document_.get(), &ProgramDocument::analysis_finished, view_, [this, opened_at = view_->cursor_address()](const QString& error, bool canceled) {
    const std::string after = workspace_.store().get(keys::start_after_analysis);
    if (!error.isEmpty() || canceled || after == "never" || moved_after_open_ || view_ == nullptr || view_->cursor_address() != opened_at) return;
    moved_after_open_ = true;
    const auto symbol = start_symbol();
    if (!symbol || *symbol == opened_at) return;
    if (after == "move") {
      view_->go_to(*symbol);
    } else {
      Q_EMIT start_offered(*symbol);
    }
  });
  // Linked cursors: where this view goes, the others of the program follow.
  connect(view_, &ListingView::cursor_moved, this, [this](program::Address a) {
    if (!pinned() && workspace_.store().get(keys::link_cursors)) document_->tell_cursor(this, a);
  });
  connect(document_.get(), &ProgramDocument::cursor_told, this, [this](const void* from, program::Address a) {
    if (from != this && !pinned()) view_->follow(a);
  });
  connect(document_.get(), &ProgramDocument::edited, view_, &ListingView::reload);
  // The scope: the listing shows only it with listing.only_scope, or for Ghidra's view.
  connect(document_.get(), &ProgramDocument::scope_changed, view_, [this] {
    scope_left_ = false;
    apply_scope();
  });
  scope_subscription_ = workspace_.store().subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::find(changed, std::string(keys::listing_only_scope.name)) != changed.end()) {
      QMetaObject::invokeMethod(this, [this] { apply_scope(); }, Qt::QueuedConnection);
    }
    // Ghost names switched on or off: shown or gone.
    if (std::ranges::find(changed, std::string(ai::keys::ghost_enabled.name)) != changed.end()) {
      QMetaObject::invokeMethod(this, [this] {
        if (view_ != nullptr) view_->refresh_ghosts();
      }, Qt::QueuedConnection);
    }
  });
  connect(view_, &ListingView::left_scope, this, [this](program::Address a) {
    const std::optional<ProgramDocument::Scope>& scope = document_->scope();
    if (!scope) return;
    if (scope->view) {
      // Ghidra's view takes in the fragment it's sent to (ViewManager.addToView).
      ProgramDocument::Scope grown = *scope;
      if (auto trees = document_->program().program_trees()) {
        for (const program::ProgramTree& t : *trees) {
          if (QString::fromStdString(t.name) != scope->tree) continue;
          for (const auto& [id, ranges] : t.ranges) {
            if (!std::ranges::any_of(ranges, [&](const auto& r) { return !(a < r.first) && !(r.second < a); })) continue;
            for (const auto& [first, last] : ranges) grown.set.add(first, last);
          }
        }
      }
      if (!grown.set.contains(a)) grown.set.add(a, view_->model().unit_end(a));
      document_->set_scope(std::move(grown));
      return;
    }
    scope_left_ = true;
    apply_scope();
    Q_EMIT message(tr("%1 is outside the scope %2: this tab shows everything again").arg(QString::fromStdString(a.str()), scope->label));
  });
  apply_scope();
#ifdef GERYON_SCRIPTING
  // Extensions' annotations: asked for as code units are laid out, laid out again as they come.
  Extensions& extensions = workspace_.extensions();
  view_->set_annotations([held = QPointer<Extensions>(&extensions), weak = std::weak_ptr<ProgramDocument>(document_)](program::Address a)
                             -> std::optional<ListingView::Annotation> {
    const std::shared_ptr<ProgramDocument> document = weak.lock();
    if (held == nullptr || document == nullptr) return std::nullopt;
    const ExtensionCell* cell = held->listing_annotation(document, a);
    if (cell == nullptr) return std::nullopt;
    return ListingView::Annotation{cell->text, cell->error};
  });
  connect(&extensions, &Extensions::cells_ready, view_, [this](const QString& program, const QString& column) {
    if (program != document_->path() || (!column.isEmpty() && column != QLatin1String("@listing"))) return;
    view_->relayout();
    view_->viewport()->update();
  });
  // The AI's proposals, as a diff at the code units they're of, accepted or rejected there.
  connect(&workspace_.ai().work(), &AiWork::review_changed, view_, [this] { update_review(); });
  connect(&workspace_.ai().work(), &AiWork::facts_changed, view_, &ListingView::refresh_strip);
  connect(&workspace_.ai(), &AiHost::enabled_changed, view_, [this] { update_review(); });
  // Ghost names: those kept shown while they're on; Tab takes one, Shift+Tab drops it; the
  // function at the cursor two seconds is asked about (its C first, as the decompiler has it).
  AiWork& work = workspace_.ai().work();
  view_->set_ghosts([&work, path = path_](program::Address entry) { return work.ghosts_of(path, entry); },
                    [&work, path = path_](program::Address entry, const QString& name) { return work.ghost_reason(path, entry, name); });
  connect(&work, &AiWork::ghosts_changed, view_, [this](const QString& program, quint64) {
    if (program != path_) return;
    view_->refresh_ghosts();
    update_lens();
  });
  connect(&workspace_.ai(), &AiHost::enabled_changed, view_, [this] { view_->refresh_ghosts(); });
  connect(view_, &ListingView::ghost_answered, this, [this](program::Address entry, const QString& name, bool take) {
    if (auto* w = qobject_cast<MainWindow*>(window())) w->ai_commands().answer_ghost(path_, entry, name, take);
  });
  ghost_timer_ = new QTimer(this);
  ghost_timer_->setSingleShot(true);
  ghost_timer_->setInterval(2000);
  connect(view_, &ListingView::cursor_moved, ghost_timer_, qOverload<>(&QTimer::start));
  connect(ghost_timer_, &QTimer::timeout, this, [this] {
    AiWork& ai = workspace_.ai().work();
    if (view_ == nullptr || document_ == nullptr || !document_->loaded() || !isVisible() || !ai.ghosts_on()) return;
    const program::Function* f = document_->listing().function_containing(view_->cursor_address());
    if (f == nullptr) return;
    QPointer<ProgramTab> self(this);
    document_->decompile(*f, [self, entry = f->entry](std::shared_ptr<const DecompiledResult> result) {
      if (self == nullptr || self->document_ == nullptr || !self->document_->loaded()) return;
      const program::Function* now = self->document_->listing().function_at(entry);
      const program::Function* here = self->view_ != nullptr ? self->document_->listing().function_containing(self->view_->cursor_address()) : nullptr;
      if (now == nullptr || here != now) return;  // gone elsewhere since
      self->workspace_.ai().work().want_ghosts(self->document_, *now, std::move(result));
    });
  });
  // The toolbar over a selection of more than one code unit, once the mouse rests there.
  toolbar_ = new SelectionToolbar(view_->viewport());
  connect(toolbar_, &SelectionToolbar::command, this, [this](const QString& id) {
    view_->setFocus();
    if (auto* w = qobject_cast<MainWindow*>(window())) {
      if (QAction* a = w->commands().action(id); a != nullptr && a->isEnabled()) a->trigger();
    }
  });
  connect(view_, &ListingView::selection_changed, toolbar_, [this](qulonglong units) {
    if (units < 2 || !(QApplication::mouseButtons() & Qt::LeftButton) || !workspace_.ai().enabled() || !workspace_.store().get(ai::keys::code_selection_toolbar)) {
      toolbar_->withdraw();
      return;
    }
    toolbar_->offer(view_->selection_place(), 400);
  });
  connect(toolbar_, &SelectionToolbar::shown, view_, &ListingView::hover_dismiss);
  // The review bar: the function's proposals, one at a time, at the listing's foot.
  bar_ = new ReviewBar(view_);
  connect(view_, &ListingView::cursor_moved, bar_, [this] { update_bar(); });
  connect(document_.get(), &ProgramDocument::analysis_finished, bar_, [this] { update_bar(); });  // its functions are known now
  connect(bar_, &ReviewBar::step, this, [this](int by) {
    const int total = static_cast<int>(bar_items_.size());
    if (total <= 0 || document_ == nullptr) return;
    const int at = bar_->current() < 0 ? (by > 0 ? 0 : total - 1) : (bar_->current() + by + total) % total;
    const auto& [run, index] = bar_items_[static_cast<std::size_t>(at)];
    const auto found = std::ranges::find(workspace_.ai().work().review(), run, &ReviewRun::id);
    if (found == workspace_.ai().work().review().end() || index >= static_cast<int>(found->items.size())) return;
    bar_pick_ = at;
    if (auto a = changeset::parse_address(document_->program(), found->items[static_cast<std::size_t>(index)].at.toStdString())) view_->go_to(*a);
    view_->setFocus();
    update_bar();
  });
  const auto picked = [this]() -> std::optional<std::pair<QString, int>> {
    if (bar_->current() < 0 || bar_->current() >= static_cast<int>(bar_items_.size())) return std::nullopt;
    return bar_items_[static_cast<std::size_t>(bar_->current())];
  };
  connect(bar_, &ReviewBar::accept_current, this, [this, picked] {
    if (const auto p = picked()) {
      if (auto done = workspace_.ai().work().accept(p->first, {p->second}); !done) {
        if (auto* w = qobject_cast<MainWindow*>(window())) w->edit_commands().refuse(tr("accept the proposal"), done.error());
      }
    }
  });
  connect(bar_, &ReviewBar::reject_current, this, [this, picked] {
    if (const auto p = picked()) workspace_.ai().work().reject(p->first, {p->second});
  });
  connect(bar_, &ReviewBar::accept_all, this, [this] {
    if (auto done = workspace_.ai().work().accept(bar_items_); !done) {
      if (auto* w = qobject_cast<MainWindow*>(window())) w->edit_commands().refuse(tr("accept the changes"), done.error());
    }
  });
  // The function's, as the bar counts them.
  connect(bar_, &ReviewBar::open_review, this, [this] {
    if (auto* w = qobject_cast<MainWindow*>(window()); w != nullptr && document_ != nullptr) {
      w->open_review_tab()->show_only({.program = document_->path(), .entry = QString::fromStdString(bar_function_.str())});
    }
  });
  connect(view_, &ListingView::review_requested, this, [this](int proposal, bool accept) {
    if (proposal < 0 || proposal >= static_cast<int>(review_rows_.size())) return;
    const auto [run, index] = review_rows_[static_cast<std::size_t>(proposal)];
    AiWork& runs = workspace_.ai().work();
    if (!accept) return runs.reject(run, {index});
    if (auto done = runs.accept(run, {index}); !done) {
      const QString why = QString::fromStdString(done.error().message);
      notify_failure(this, tr("Couldn't accept the change"), plain_cause(why), why);
    }
  });
  // Drawn as the switch says, from now on.
  hold_ai_surface(workspace_.ai().surfaces(), view_,
                  {"decoration:listing.review", AiSurfaceKind::Decoration, [this](bool) { update_review(); }, [this] { return !review_rows_.empty(); }});
  connect(&extensions, &Extensions::changed, view_, [this] {
    view_->relayout();
    view_->viewport()->update();
  });
#endif
  connect(document_.get(), &ProgramDocument::save_state_changed, this, [this] { Q_EMIT title_changed(); });
  // A crash's work recovered as it opened: said at the top until it's kept, discarded or saved.
  connect(&workspace_, &Workspace::recovery_changed, this, [this](const QString& path) {
    if (path == path_) update_recovery();
  });
  update_recovery();
  if (hasFocus()) focus_view();
  Q_EMIT loaded();
}

QJsonObject ProgramTab::place() const { return view_ != nullptr ? view_->save_place() : place_; }

QJsonObject ProgramTab::save() const {
  QJsonObject out = place();
  out[QStringLiteral("program")] = path_;
  return out;
}

void ProgramTab::open_ask() {
  if (ask_ != nullptr) return ask_->focus_prompt();
  if (view_ == nullptr || document_ == nullptr || !document_->loaded()) return;
  const program::Function* f = document_->listing().function_containing(view_->cursor_address());
  if (f == nullptr) {
    if (auto* w = qobject_cast<MainWindow*>(window())) w->refuse(tr("Put the cursor in a function first"));
    return;
  }
  const QString name = f->symbol != nullptr ? QString::fromStdString(document_->listing().symbols().name(*f->symbol)) : QString::fromStdString(f->entry.str());
  ask_ = new AskBox(workspace_, document_, f->entry, name, view_->viewport());
  ask_zone_ = view_->add_zone(view_->cursor_address(), 0, Zone{0, ask_, {}});
  connect(ask_, &AskBox::resized, this, [this] {
    if (ask_zone_ >= 0 && ask_ != nullptr) view_->set_zone_rows(ask_zone_, zone_rows(Zone{0, ask_, {}}, view_->row_height()));
  });
  connect(ask_, &AskBox::closed, this, [this] {
    const int zone = ask_zone_;
    ask_zone_ = -1;
    ask_ = nullptr;
    // Not from inside its own signal: the zone deletes it.
    if (zone >= 0) QMetaObject::invokeMethod(this, [this, zone] { view_->remove_zone(zone); }, Qt::QueuedConnection);
    view_->setFocus();
  });
  connect(ask_, &AskBox::assistant_wanted, this, [this] {
    auto* w = qobject_cast<MainWindow*>(window());
    if (QAction* a = w != nullptr ? w->commands().action(QStringLiteral("assistant.chat")) : nullptr) a->trigger();
  });
  ask_->focus_prompt();
}

void ProgramTab::update_lens() {
  if (view_ == nullptr) return;
  AiHost& ai = workspace_.ai();
  const program::Function* f = document_ != nullptr && document_->loaded() ? document_->listing().function_containing(view_->cursor_address()) : nullptr;
  if (f != nullptr && only_marked(document_->listing(), *f)) f = nullptr;  // its code isn't known yet
  const bool on = f != nullptr && ai.enabled() && workspace_.store().get(ai::keys::code_lens);
  // Another function, or none: the one there was goes.
  const int after = on ? view_->above_title(f->entry) : -1;  // it moves as the comment over it grows
  // The cursor's row stays where it is meanwhile: a click may still be on it.
  view_->keep_row([&] {
    if (lens_zone_ >= 0 && (!on || lens_entry_ != f->entry || lens_after_ != after)) {
      view_->remove_zone(lens_zone_);
      lens_zone_ = -1;
      lens_ = nullptr;
    }
    if (!on || lens_zone_ >= 0) return;
    lens_ = new LensLine(view_->viewport());
    connect(lens_, &LensLine::command, this, [this](const QString& id) {
      view_->setFocus();
      if (auto* w = qobject_cast<MainWindow*>(window())) {
        if (QAction* a = w->commands().action(id); a != nullptr && a->isEnabled()) a->trigger();
      }
    });
    connect(lens_, &LensLine::waiting_clicked, this, [this] {
      if (bar_ != nullptr) Q_EMIT bar_->step(1);
    });
    lens_entry_ = f->entry;
    lens_after_ = after;
    lens_zone_ = view_->add_zone(f->entry, after, Zone{1, lens_, {}});
  });
  if (!on) return;
  lens_->set_waiting(static_cast<int>(ai.work().pending_in(document_->path(), f->entry).size()));
  lens_->set_suggestions(static_cast<int>(ai.work().ghosts_of(document_->path(), f->entry).size()));
}

void ProgramTab::update_bar() {
  update_lens();
  if (bar_ == nullptr) return;
  bar_items_.clear();
  AiHost& ai = workspace_.ai();
  if (view_ == nullptr || document_ == nullptr || !document_->loaded() || !ai.enabled() || !workspace_.store().get(ai::keys::review_enabled)) return bar_->set(-1, 0);
  const program::Function* f = document_->listing().function_containing(view_->cursor_address());
  bar_function_ = f != nullptr ? f->entry : program::Address{};
  if (f == nullptr) return bar_->set(-1, 0);
  int current = -1;
  std::vector<program::Address> where;
  for (const AiWork::Pending& p : ai.work().pending_in(document_->path(), f->entry)) {
    const ReviewRun::Item& here = p.run->items[static_cast<std::size_t>(p.index)];
    where.push_back(changeset::parse_address(document_->program(), here.at.toStdString()).value_or(program::Address{}));
    const ReviewRun::Item& item = p.run->items[static_cast<std::size_t>(p.index)];
    if (auto at = changeset::parse_address(document_->program(), item.at.toStdString()); at && *at == view_->cursor_address() && current < 0) {
      current = static_cast<int>(bar_items_.size());
    }
    bar_items_.emplace_back(p.run->id, p.index);
  }
  // The one stepped to, while the cursor is still there (several may be at one address).
  if (bar_pick_ >= 0 && bar_pick_ < static_cast<int>(where.size()) && where[static_cast<std::size_t>(bar_pick_)] == view_->cursor_address()) current = bar_pick_;
  bar_->set(current, static_cast<int>(bar_items_.size()));
}

void ProgramTab::update_review() {
  update_bar();
  review_rows_.clear();
  if (view_ != nullptr) view_->refresh_strip();  // its AI chips
  AiHost& ai = workspace_.ai();
  const settings::Store& store = workspace_.store();
  if (view_ == nullptr || document_ == nullptr || !document_->loaded()) return;
  if (!ai.enabled() || !store.get(ai::keys::review_enabled) || !store.get(ai::keys::review_inline_listing)) {
    view_->set_review({});
    return;
  }
  std::map<program::Address, std::vector<ListingView::ReviewLine>> lines;
  for (const ReviewRun& run : ai.work().review()) {
    if (run.program != document_->path()) continue;
    for (std::size_t i = 0; i < run.items.size(); ++i) {
      const ai::Proposal& p = run.items[i].proposal;
      auto at = changeset::parse_address(document_->program(), run.items[i].at.toStdString());
      if (!at) continue;
      ListingView::ReviewLine r;
      const QString kind = QString::fromStdString(p.kind);
      if (!p.now.empty()) r.old_text = kind + QStringLiteral(": ") + QString::fromStdString(p.now);
      r.new_text = kind + QStringLiteral(": ") + QString::fromStdString(p.proposed);
      r.warning = !ai::caution(p).empty();
      r.tooltip = QString::fromStdString(p.reason);
      r.proposal = static_cast<int>(review_rows_.size());
      review_rows_.emplace_back(run.id, static_cast<int>(i));
      lines[*at].push_back(std::move(r));
    }
  }
  view_->set_review(lines.empty() ? ListingView::Review() : ListingView::Review([lines = std::move(lines)](program::Address a) {
    const auto it = lines.find(a);
    return it == lines.end() ? std::vector<ListingView::ReviewLine>{} : it->second;
  }));
}

}  // namespace geryon::ui
