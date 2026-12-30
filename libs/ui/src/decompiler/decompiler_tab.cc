#include "geryon/ui/messages.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/ai/actions.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/hover_cards.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/code_ai.hh"
#include "geryon/ui/review_bar.hh"
#include "geryon/ui/review_list.hh"
#include "geryon/ui/review_tab.hh"
#include "geryon/ui/ai_facts.hh"
#include "geryon/ui/decompiler_tab.hh"

#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/signature.hh"

#include <QAction>
#include <QLabel>
#include <QCursor>
#include <QHBoxLayout>
#include <QMenu>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>

#include "geryon/ai/ai_settings.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/high_text.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/decompiler_view.hh"
#ifdef GERYON_SCRIPTING
#include "geryon/ui/extensions.hh"
#endif
#include "geryon/ui/hover_popup.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/indicators.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_settings.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui/workspace.hh"

namespace geryon::ui {

DecompilerTab::DecompilerTab(Workspace& workspace, QWidget* parent) : EditorTab(parent), workspace_(workspace) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  custom_options_ = new QToolButton(this);
  custom_options_->setObjectName(QStringLiteral("custom_options"));
  custom_options_->setText(tr("⚙ custom options"));
  custom_options_->setToolTip(tr("Options other than the defaults shaped this output"));
  custom_options_->setPopupMode(QToolButton::InstantPopup);
  custom_options_->setAutoRaise(true);
  custom_options_->setMenu(new ItemMenu(custom_options_));
  custom_options_->hide();
  auto* header = new QHBoxLayout;
  header->setContentsMargins(0, 0, 0, 0);
  // Proposed: the function as its waiting proposals would make it, read-only.
  proposed_band_ = new QLabel(this);
  proposed_band_->setObjectName(QStringLiteral("DecompilerProposedBand"));
  proposed_band_->setWordWrap(true);
  proposed_band_->hide();
  header->addWidget(proposed_band_, 1);
  header->addStretch(1);
  proposed_button_ = new QToolButton(this);
  proposed_button_->setObjectName(QStringLiteral("DecompilerProposed"));
  proposed_button_->setText(tr("Proposed"));
  proposed_button_->setIcon(icon("eye"));
  proposed_button_->setCheckable(true);
  proposed_button_->setAutoRaise(true);
  proposed_button_->setToolTip(tr("The function as it would be with its waiting proposals applied (on a copy: nothing changes); again, as it is"));
  proposed_button_->hide();
  connect(proposed_button_, &QToolButton::toggled, this, &DecompilerTab::set_proposed);
  without_button_ = new QToolButton(this);
  without_button_->setObjectName(QStringLiteral("DecompilerWithout"));
  without_button_->setText(tr("Without AI"));
  without_button_->setCheckable(true);
  without_button_->setAutoRaise(true);
  without_button_->setToolTip(tr("The function as it was before its unreviewed AI changes (on a copy: nothing changes); again, as it is"));
  without_button_->hide();
  connect(without_button_, &QToolButton::toggled, this, &DecompilerTab::set_without);
  header->addWidget(without_button_);
  header->addWidget(custom_options_);
  layout->addLayout(header);
  view_ = new DecompilerView(workspace.store(), this);
  view_->set_indicators(&workspace.indicators(), [this](const decomp::CToken& token) { return provenance_of(token); });
  layout->addWidget(view_);
  view_->show_message(tr("No program open"), tr("Open a program to see its functions in C."));
  connect(view_, &DecompilerView::cursor_moved, this, [this](program::Address a) {
    // Decompiler Outgoing Events: off, the listing stays where it is.
    if (source_ == nullptr || source_->view() == nullptr || pinned() || !workspace_.store().get(keys::decompiler_follow_out)) return;
    following_ = true;
    source_->view()->sync_to(a);
    following_ = false;
  });
  connect(view_, &DecompilerView::follow_requested, this, [this](program::Address a) {
    if (source_ != nullptr && source_->view() != nullptr) source_->view()->go_to(a);
  });
  // Comment annotations as links, drawn as the listing draws them.
  view_->set_comment_links([this](const std::string& line) {
    std::vector<DecompilerView::CommentRun> out;
    if (document_ == nullptr) return out;
    for (const listing::Run& r : document_->listing().comment_runs(line)) {
      DecompilerView::CommentRun run{r.text, std::nullopt, r.target};
      if (r.link.valid()) run.link = r.link;
      out.push_back(std::move(run));
    }
    return out;
  });
  connect(view_, &DecompilerView::annotation_requested, this, [this](const QString& target) {
    if (auto* w = qobject_cast<MainWindow*>(window())) (void)w->follow_annotation(target);
  });
  connect(view_, &DecompilerView::context_requested, this, &DecompilerTab::context_requested);
  // The AI's proposals, as a diff in the C, accepted or rejected there.
  connect(&workspace_.ai().work(), &AiWork::review_changed, this, &DecompilerTab::update_review);
  connect(&workspace_.ai(), &AiHost::enabled_changed, this, &DecompilerTab::update_review);
  hold_ai_surface(workspace_.ai().surfaces(), this,
                  {"decoration:decompiler.review", AiSurfaceKind::Decoration, [this](bool) { update_review(); }, [this] { return view_->has_review(); }});
  hold_ai_surface(workspace_.ai().surfaces(), this,
                  {"control:decompiler.copies", AiSurfaceKind::Control, [this](bool) { update_review(); },
                   [this] { return (proposed_button_ != nullptr && proposed_button_->isVisibleTo(this)) || (without_button_ != nullptr && without_button_->isVisibleTo(this)); }});
  hold_ai_surface(workspace_.ai().surfaces(), this,
                  {"decoration:decompiler.lens", AiSurfaceKind::Decoration, [this](bool) { update_review(); }, [this] { return lens_ != nullptr && lens_->isVisible(); }});
  lens_subscription_ = workspace_.store().subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::find(changed, std::string(ai::keys::code_lens.name)) != changed.end()) {
      QMetaObject::invokeMethod(this, [this] { update_review(); }, Qt::QueuedConnection);
    }
    // Ghost names switched on or off: shown or gone.
    if (std::ranges::find(changed, std::string(ai::keys::ghost_enabled.name)) != changed.end()) {
      QMetaObject::invokeMethod(this, [this] {
        if (shown_ != nullptr && document_ != nullptr) view_->set_ghosts(workspace_.ai().work().ghosts_of(document_->path(), shown_->entry));
      }, Qt::QueuedConnection);
    }
  });
  const auto answer = [this](const DecompilerView::Proposals& proposals, bool accept) {
    AiWork& work = workspace_.ai().work();
    if (!accept) return work.reject(proposals);
    if (auto done = work.accept(proposals); !done) {
      const QString why = QString::fromStdString(done.error().message);
      notify_failure(this, proposals.size() == 1 ? tr("Couldn't accept the change") : tr("Couldn't accept the changes"), plain_cause(why), why);
    }
  };
  connect(view_, &DecompilerView::review_requested, this, answer);
  connect(view_, &DecompilerView::hover_requested, this, &DecompilerTab::show_hover);
  // A zone the view took out (another function shown): the lens with it.
  connect(view_, &DecompilerView::zone_removed, this, [this](int id) {
    if (id == ask_zone_) {
      ask_zone_ = -1;
      ask_ = nullptr;
    }
    if (id != lens_zone_) return;
    lens_zone_ = -1;
    lens_ = nullptr;
  });
  // Ghost names: asked for once a function has been in front two seconds; shown as they come.
  ghost_timer_ = new QTimer(this);
  ghost_timer_->setSingleShot(true);
  ghost_timer_->setInterval(2000);
  connect(ghost_timer_, &QTimer::timeout, this, [this] {
    if (shown_ != nullptr && document_ != nullptr && isVisible()) workspace_.ai().work().want_ghosts(document_, *shown_, result_);
  });
  connect(&workspace_.ai().work(), &AiWork::facts_changed, this, &DecompilerTab::update_chips);
  connect(&workspace_.ai().work(), &AiWork::type_records_changed, this, [this](const QString& program) {
    if (document_ != nullptr && document_->path() == program) view_->refresh_names();  // the types' marks
  });
  connect(&workspace_.ai().work(), &AiWork::ghosts_changed, this, [this](const QString& program, quint64 entry) {
    if (shown_ == nullptr || document_ == nullptr || document_->path() != program || shown_->entry.offset != entry) return;
    view_->set_ghosts(workspace_.ai().work().ghosts_of(program, shown_->entry));
    if (lens_ != nullptr) lens_->set_suggestions(static_cast<int>(workspace_.ai().work().ghosts_of(program, shown_->entry).size()));
  });
  connect(view_, &DecompilerView::ghost_answered, this, [this](const QString& name, bool take) {
    if (shown_ == nullptr || document_ == nullptr) return;
    if (auto* w = qobject_cast<MainWindow*>(window())) w->ai_commands().answer_ghost(document_->path(), shown_->entry, name, take);
  });
  // The toolbar over a selection, once the mouse rests there.
  toolbar_ = new SelectionToolbar(view_->viewport());
  connect(toolbar_, &SelectionToolbar::command, this, &DecompilerTab::run_command);
  connect(view_, &DecompilerView::selection_released, this, [this](QRect lines) {
    if (!workspace_.ai().enabled() || !workspace_.store().get(ai::keys::code_selection_toolbar)) return;
    toolbar_->offer(lines, 400);
  });
  connect(toolbar_, &SelectionToolbar::shown, this, [this] {
    if (hover_ != nullptr && !hover_->pinned()) hover_->dismiss();
  });
  // The review bar: the function's proposals, one at a time, at the view's foot.
  bar_ = new ReviewBar(view_);
  bar_->add_tool(proposed_button_);
  connect(view_, &DecompilerView::cursor_moved, bar_, [this] {
    if (bar_->total() > 0) bar_->set(view_->proposal_index_at_cursor(), bar_->total());
  });
  connect(bar_, &ReviewBar::step, this, [this](int by) {
    const int total = bar_->total();
    if (total <= 0) return;
    const int at = bar_->current() < 0 ? (by > 0 ? 0 : total - 1) : (bar_->current() + by + total) % total;
    view_->show_proposal(at);
    view_->setFocus();
    bar_->set(view_->proposal_index_at_cursor(), total);
  });
  const auto command = [this](const char* id) {
    view_->setFocus();
    if (auto* w = qobject_cast<MainWindow*>(window())) {
      if (QAction* a = w->commands().action(QLatin1String(id))) a->trigger();
    }
  };
  connect(bar_, &ReviewBar::accept_current, this, [command] { command("ai.review.accept_here"); });
  connect(bar_, &ReviewBar::reject_current, this, [command] { command("ai.review.reject_here"); });
  // The function's, as the bar counts them.
  connect(bar_, &ReviewBar::open_review, this, [this] {
    if (auto* w = qobject_cast<MainWindow*>(window()); w != nullptr && shown_ != nullptr && document_ != nullptr) {
      w->open_review_tab()->show_only({.program = document_->path(), .entry = QString::fromStdString(shown_->entry.str())});
    }
  });
  connect(bar_, &ReviewBar::accept_all, this, [this, answer] {
    if (shown_ == nullptr || document_ == nullptr) return;
    DecompilerView::Proposals all;
    for (const AiWork::Pending& p : workspace_.ai().work().pending_in(document_->path(), shown_->entry)) all.emplace_back(p.run->id, p.index);
    answer(all, true);
  });
  connect(view_, &DecompilerView::strip_chip, this, [this](int id) {
    // The listing's cursor to the function first: the commands act on what's at it.
    if (shown_ != nullptr && source_ != nullptr && source_->view() != nullptr) source_->view()->go_to(shown_->entry);
    open_ai_chip(this, id);
  });
  connect(view_, &DecompilerView::mark_clicked, this, [this] {
    if (hover_ != nullptr) hover_->pin();
  });
  connect(view_, &DecompilerView::type_requested, this, [this](const decomp::CToken& token, bool edit) {
    // The type in the Data Types panel, or its editor.
    const std::optional<std::int64_t> id = type_of(token);
    auto* w = qobject_cast<MainWindow*>(window());
    if (!id || w == nullptr || document_ == nullptr) return;
    if (edit) return w->open_type_editor(document_.get(), nullptr, *id);
    show_type(*id);
  });
  connect(view_, &DecompilerView::hover_left, this, [this] {
    // A card waits a moment for the mouse to come onto it.
    if (hover_ != nullptr) hover_->hide_soon();
  });
  connect(view_, &DecompilerView::hover_gone, this, [this] {
    if (hover_ != nullptr && !hover_->pinned()) hover_->dismiss();
  });
#ifdef GERYON_SCRIPTING
  // Extensions' annotations: asked for with each function shown, drawn as they come.
  Extensions& extensions = workspace_.extensions();
  connect(&extensions, &Extensions::changed, this, &DecompilerTab::update_annotations);
  connect(&extensions, &Extensions::cells_ready, this, [this](const QString& program, const QString& column) {
    if (document_ != nullptr && document_->path() == program && (column.isEmpty() || column == QLatin1String("@decompiler"))) update_annotations();
  });
#endif
}

void DecompilerTab::update_annotations() {
#ifdef GERYON_SCRIPTING
  if (shown_ == nullptr || result_ == nullptr || document_ == nullptr) return;
  const program::Address entry = shown_->entry;
  view_->set_annotations(workspace_.extensions().decompiler_annotations(document_, entry).value_or(std::vector<std::pair<QString, QString>>{}),
                         QString::fromStdString(entry.space->name) + QLatin1Char(':') + QString::number(entry.offset, 16));
#endif
}

void DecompilerTab::set_run_follow(RunFollow follow) {
  if (follow == run_follow_) return;
  run_follow_ = follow;
  update_review();
}

void DecompilerTab::update_chips() {
  if (shown_ == nullptr || result_ == nullptr || document_ == nullptr || !document_->loaded()) return;
  // The strip's AI chips: its summary, its changes, its proposals, its threads.
  std::vector<FunctionStrip::Chip> chips;
  if (const std::optional<FunctionAiFacts> ai = ai_facts(document_->listing(), shown_->entry)) {
    // What waits is the review bar's to count, while that shows over this same code.
    const bool in_bar = ai->waiting > 0 && workspace_.store().get(ai::keys::review_enabled) && workspace_.store().get(ai::keys::review_inline_decompiler);
    chips = ai_chips(*ai);
    if (in_bar) std::erase_if(chips, [](const FunctionStrip::Chip& c) { return c.id == kWaitingChip; });
  }
  if (std::optional<FunctionStrip::Chip> run = run_chip(run_follow_)) chips.push_back(std::move(*run));
  view_->set_strip_chips(std::move(chips));
}

void DecompilerTab::update_review() {
  if (bar_ != nullptr) bar_->set(-1, 0);
  if (shown_ == nullptr || result_ == nullptr || document_ == nullptr || !document_->loaded()) return;
  update_chips();
  AiHost& ai = workspace_.ai();
  const settings::Store& store = workspace_.store();
  std::vector<DecompilerView::InlineProposal> shown;
  if (ai.enabled() && store.get(ai::keys::review_enabled) && store.get(ai::keys::review_inline_decompiler)) {
    for (const AiWork::Pending& pending : ai.work().pending_in(document_->path(), shown_->entry)) {
      const ReviewRun::Item& item = pending.run->items[static_cast<std::size_t>(pending.index)];
      const ai::Proposal& p = item.proposal;
      DecompilerView::InlineProposal r;
      r.run = pending.run->id;
      r.index = pending.index;
      r.kind = p.kind;
      r.now = p.now;
      r.proposed = p.proposed;
      if (const changeset::Value* name = p.item.get("name"); name != nullptr && name->as_text() != nullptr) r.name = *name->as_text();
      if (const changeset::Value* type = p.item.get("type"); type != nullptr && type->as_text() != nullptr) r.type = *type->as_text();
      if (auto at = changeset::parse_address(document_->program(), item.at.toStdString())) r.at = *at;
      if (!p.kind.ends_with("comment")) {  // its own row says what a comment is
        ChangeWords words = change_words(p);
        r.was = std::move(words.was);
        r.becomes = std::move(words.becomes);
      }
      r.confidence = p.confidence;
      r.reason = QString::fromStdString(p.reason);
      r.warning = QString::fromStdString(ai::caution(p));
      shown.push_back(std::move(r));
    }
  }
  const int total = static_cast<int>(shown.size());
  // Proposed is offered while proposals wait here; it shows them applied, so no diff then.
  // Without, while it has unreviewed AI changes.
  // The AI off: neither, and the function as it is.
  if (!ai.enabled() && (proposed_ || without_)) {
    proposed_ ? set_proposed(false) : set_without(false);
    return;
  }
  proposed_button_->setVisible(ai.enabled() && (total > 0 || proposed_));
  {
    const std::optional<FunctionAiFacts> facts = ai_facts(document_->listing(), shown_->entry);
    without_button_->setVisible(ai.enabled() && ((facts && facts->unreviewed > 0) || without_));
  }
  if (proposed_ || without_) shown.clear();
  view_->set_review(std::move(shown));
  update_lens(bar_ != nullptr ? 0 : total);
  // The bar at the foot: which of them the cursor's on, and how many.
  if (bar_ != nullptr) bar_->set(view_->proposal_index_at_cursor(), total);
}

void DecompilerTab::set_proposed(bool on) {
  if (on == proposed_) return;
  {
    const QSignalBlocker quiet(proposed_button_), quiet_too(without_button_);
    proposed_button_->setChecked(on);
    if (on) without_button_->setChecked(false);
  }
  if (!on || shown_ == nullptr || document_ == nullptr) {
    proposed_ = without_ = false;
    proposed_band_->hide();
    refresh();  // as it is
    return;
  }
  proposed_ = true;
  without_ = false;
  AiWork& work = workspace_.ai().work();
  std::vector<const ai::Proposal*> waiting;
  for (const AiWork::Pending& p : work.pending_in(document_->path(), shown_->entry)) waiting.push_back(&p.run->items[static_cast<std::size_t>(p.index)].proposal);
  show_copy(ai::proposals_changeset(waiting, ai::RunInfo{}, false, "Proposed"),
            tr("Proposed: as it would be with its %1 waiting proposals applied").arg(waiting.size()));
}

void DecompilerTab::set_without(bool on) {
  if (on == without_) return;
  {
    const QSignalBlocker quiet(proposed_button_), quiet_too(without_button_);
    without_button_->setChecked(on);
    if (on) proposed_button_->setChecked(false);
  }
  if (!on || shown_ == nullptr || document_ == nullptr) {
    proposed_ = without_ = false;
    proposed_band_->hide();
    refresh();
    return;
  }
  without_ = true;
  proposed_ = false;
  // Its unreviewed AI changes, by their records: each taken back to what it replaced.
  std::vector<std::pair<program::Address, std::string>> rows;
  const listing::ListingModel& m = document_->listing();
  const auto& all = m.provenance_records().all();
  for (const auto& [first, last] : shown_->body) {
    for (auto it = all.lower_bound(first); it != all.end() && it->first <= last; ++it) {
      for (const auto& [about, record] : it->second) {
        if (record.ai && listing::recorded_provenance(m, it->first, about) == program::Provenance::AiUnreviewed) rows.emplace_back(it->first, about);
      }
    }
  }
  show_copy(ai::revert_changeset(m, rows, "Without"), tr("Without: as it was before its %1 unreviewed AI changes").arg(rows.size()));
}

void DecompilerTab::show_copy(const changeset::ChangeSet& set, const QString& what) {
  proposed_band_->setText(what + QStringLiteral("…"));
  proposed_band_->show();
  QPointer<DecompilerTab> self(this);
  const program::Address entry = shown_->entry;
  auto asked = document_->decompile_proposed(entry, set, [self, what, entry](Result<std::shared_ptr<const decomp::DecodedFunction>> decoded, QStringList left_out) {
    if (self == nullptr || !self->proposed() || self->shown_ == nullptr || self->shown_->entry != entry) return;
    if (!decoded) {
      self->proposed_band_->setText(tr("%1: it couldn't be decompiled (%2)").arg(what.section(QLatin1Char(':'), 0, 0), QString::fromStdString(decoded.error().message)));
      return;
    }
    self->view_->set_review({});
    self->view_->show_function(*decoded, false);
    self->proposed_band_->setText(left_out.isEmpty() ? tr("%1. Nothing has changed.").arg(what)
                                                     : tr("%1, but for what couldn't be made on the copy (%2). Nothing has changed.").arg(what, left_out.join(QStringLiteral("; "))));
    self->proposed_band_->setToolTip(left_out.join(QLatin1Char('\n')));
  });
  if (!asked) proposed_band_->setText(tr("%1: %2").arg(what.section(QLatin1Char(':'), 0, 0), QString::fromStdString(asked.error().message)));
}

void DecompilerTab::open_ask() {
  if (ask_ != nullptr) return ask_->focus_prompt();
  if (shown_ == nullptr || document_ == nullptr || !document_->loaded()) return;
  ask_ = new AskBox(workspace_, document_, shown_->entry, function_name_, view_->viewport());
  ask_zone_ = view_->add_zone(view_->cursor_line(), Zone{0, ask_, {}});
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
  connect(ask_, &AskBox::assistant_wanted, this, [this] { run_command(QStringLiteral("assistant.chat")); });
  ask_->focus_prompt();
}

void DecompilerTab::run_command(const QString& id) {
  view_->setFocus();
  if (auto* w = qobject_cast<MainWindow*>(window())) {
    if (QAction* a = w->commands().action(id); a != nullptr && a->isEnabled()) a->trigger();
  }
}

void DecompilerTab::update_lens(int waiting) {
  // Not for a program that hasn't been analyzed: its functions aren't known yet.
  const bool analyzed = document_ != nullptr && document_->loaded() && document_->program().option("Program Information", "Analyzed") == "true";
  const bool on = workspace_.ai().enabled() && workspace_.store().get(ai::keys::code_lens) && shown_ != nullptr && result_ != nullptr && analyzed;
  if (!on) {
    if (lens_zone_ >= 0) view_->remove_zone(lens_zone_);
    lens_zone_ = -1;
    lens_ = nullptr;
    return;
  }
  if (lens_zone_ < 0) {
    lens_ = new LensLine(view_->viewport());
    connect(lens_, &LensLine::command, this, &DecompilerTab::run_command);
    connect(lens_, &LensLine::waiting_clicked, this, [this] {
      if (bar_ != nullptr) Q_EMIT bar_->step(1);
    });
    lens_zone_ = view_->add_zone(-1, Zone{1, lens_, {}});
  }
  if (lens_ == nullptr) return;
  lens_->set_waiting(waiting);
  lens_->set_suggestions(static_cast<int>(workspace_.ai().work().ghosts_of(document_->path(), shown_->entry).size()));
}

DecompilerTab::~DecompilerTab() = default;

void DecompilerTab::focus_view() { view_->setFocus(); }

FindBar* DecompilerTab::find_bar() { return &view_->find_bar(); }

QString DecompilerTab::title() const {
  // A slow one: the function on its way, and from two seconds how long it has taken.
  if (wanted_ != nullptr && waited_.isValid() && waited_.elapsed() >= kTaskShowAfterMs) {
    const qint64 seconds = waited_.elapsed() / 1000;
    return seconds >= 2 ? tr("Decompile: %1 \u00b7 %2 s").arg(wanted_name_).arg(seconds) : tr("Decompile: %1").arg(wanted_name_);
  }
  return function_name_.isEmpty() ? tr("Decompiler") : tr("Decompile: %1").arg(function_name_);
}

QString DecompilerTab::short_title() const {
  if (wanted_ != nullptr && waited_.isValid() && waited_.elapsed() >= kTaskShowAfterMs) {
    const qint64 seconds = waited_.elapsed() / 1000;
    return seconds >= 2 ? tr("%1 \u00b7 %2 s").arg(wanted_name_).arg(seconds) : wanted_name_;
  }
  return function_name_.isEmpty() ? title() : function_name_;
}

QString DecompilerTab::tip() const { return document_ != nullptr ? document_->path() : QString(); }

QJsonObject DecompilerTab::save() const {
  QJsonObject out;
  out[QStringLiteral("kind")] = QStringLiteral("decompiler");
  return out;
}

std::optional<program::Address> DecompilerTab::function_entry() const {
  return shown_ != nullptr ? std::optional(shown_->entry) : std::nullopt;
}

void DecompilerTab::update_custom_options() {
  QMenu* menu = custom_options_->menu();
  menu->clear();
  ProgramSettings* settings = document_ != nullptr && shown_ != nullptr ? workspace_.program_settings(document_->path()) : nullptr;
  const settings::Context context = settings != nullptr ? settings->context(shown_->entry) : workspace_.session().context();
  const auto custom = decomp::custom_options(workspace_.store(), context);
  custom_options_->setVisible(!custom.empty() && shown_ != nullptr);
  bool own = false;
  for (const decomp::CustomOption& o : custom) {
    own = own || o.scope == settings::Scope::Function;
    QAction* line = menu->addAction(tr("%1 = %2 (%3)").arg(QString::fromStdString(o.key), QString::fromStdString(o.value), QString::fromStdString(std::string(settings::scope_name(o.scope)))));
    line->setEnabled(false);
  }
  if (custom.empty() || shown_ == nullptr) return;
  menu->addSeparator();
  connect(menu->addAction(tr("Options for This Function…")), &QAction::triggered, this, &DecompilerTab::options_requested);
  QAction* reset = menu->addAction(tr("Reset This Function to Defaults"));
  reset->setEnabled(own);
  const program::Address entry = shown_->entry;
  const QString path = document_->path();
  connect(reset, &QAction::triggered, this, [this, path, entry] { workspace_.reset_function_options(path, entry); });
}

namespace {

/// A type's length in bytes, as far as the program or the decompiler says it; else 0.
int length_of(const program::DataTypeManager& types, const decomp::HighType& t) {
  if (t.size > 0) return t.size;  // a pointer's, an array's, one the decompiler made up
  if (t.kind != decomp::HighType::Kind::Base) return 0;
  const program::DataTypeRecord* r = types.find(static_cast<std::int64_t>(t.id));
  return r != nullptr ? std::max(0, types.length(r->id)) : 0;
}

}  // namespace

std::optional<CardPart> DecompilerTab::variable_part(const decomp::CToken& token) const {
  const std::shared_ptr<const decomp::DecodedFunction>& high = view_->function();
  if (high == nullptr || shown_ == nullptr) return std::nullopt;
  // The variable: what the piece of it used here belongs to, a declaration's own; else by its name.
  std::uint64_t id = token.symbol;
  const decomp::HighVariable* variable = nullptr;
  const decomp::HighVarnode* piece = nullptr;
  if (const int index = high->tree && token.varnode >= 0 ? high->tree->varnode(token.varnode) : -1; index >= 0) {
    const decomp::HighTree& tree = *high->tree;
    piece = &tree.varnodes[static_cast<std::size_t>(index)];
    if (piece->high >= 0) {
      variable = &tree.variables[static_cast<std::size_t>(piece->high)];
      if (variable->symbol != 0) id = variable->symbol;
      if (variable->representative >= 0) piece = &tree.varnodes[static_cast<std::size_t>(variable->representative)];
    }
  }
  const decomp::HighSymbol* symbol = id != 0 ? high->locals.find(id) : nullptr;
  if (symbol == nullptr) {
    const auto named = std::ranges::find(high->locals.symbols, token.text, &decomp::HighSymbol::name);
    if (named != high->locals.symbols.end()) symbol = &*named;
  }
  // A declaration has no piece of it: its variable's, by the symbol.
  if (piece == nullptr && symbol != nullptr && high->tree) {
    const std::vector<decomp::HighVariable>& all = high->tree->variables;
    if (const auto its = std::ranges::find(all, symbol->id, &decomp::HighVariable::symbol); its != all.end()) {
      variable = &*its;
      if (its->representative >= 0) piece = &high->tree->varnodes[static_cast<std::size_t>(its->representative)];
    }
  }
  if (symbol == nullptr && (piece == nullptr || piece->space == nullptr || piece->space->type == program::SpaceType::Constant)) return std::nullopt;
  using Kind = decomp::HighVariable::Kind;
  CardPart out;
  out.icon = "variable";
  const bool global = symbol == nullptr && variable != nullptr && variable->kind == Kind::Global;
  const bool parameter = symbol != nullptr ? symbol->is_parameter() : variable != nullptr && variable->kind == Kind::Param;
  const CardText name = card_code(QString::fromStdString(symbol != nullptr ? symbol->name : token.text),
                                  parameter ? "decompiler.parameter" : global ? "decompiler.global" : "decompiler.variable");
  const decomp::HighType* type = symbol != nullptr ? &symbol->type : variable != nullptr ? variable->type.get() : nullptr;
  if (type != nullptr) {
    // As C declares it: an array's length goes after the name.
    QString before = ui::type_text(decomp::high_type_name(*type)), after;
    if (const qsizetype length = before.indexOf(QLatin1Char('[')); length > 0) {
      after = before.mid(length);
      before = before.left(length).trimmed();
    }
    if (!before.endsWith(QLatin1Char('*'))) before += QLatin1Char(' ');
    out.head = {card_code(before, "decompiler.type"), name};
    if (!after.isEmpty()) out.head.push_back(card_code(after, "decompiler.text"));
  } else {
    out.head = {name};
  }
  // Where all of it is, as the listing writes it. A symbol's place comes without a size where
  // that's its type's.
  int size = type != nullptr ? length_of(document_->listing().types(), *type) : 0;
  if (size == 0 && piece != nullptr) size = piece->size;
  program::VariableStorage storage;
  if (symbol != nullptr) storage = symbol->storage;
  if (storage.kind != program::VariableStorage::Kind::Varnodes || storage.varnodes.empty() || storage.is_hash()) {
    storage = {};
    if (piece != nullptr && piece->join) {
      storage = *piece->join;
    } else if (piece != nullptr && piece->space != nullptr) {
      storage.kind = program::VariableStorage::Kind::Varnodes;
      storage.varnodes.push_back({program::Address{piece->space, piece->offset}, piece->size});
    }
  }
  if (!storage.varnodes.empty()) {
    if (storage.varnodes.size() == 1) storage.varnodes.front().size = std::max(size, storage.varnodes.front().size);
    if (size == 0) size = storage.size();
    const program::AddressSpace* space = storage.varnodes.front().address.space;
    const bool temporary = space != nullptr && space->type == program::SpaceType::Unique;
    const QString where = QString::fromStdString(program::storage_string(storage, document_->listing().program().registers()));
    out.rows.push_back(temporary ? CardRow{tr("Storage"), {card_words(tr("temporary"))}} : copy_row(tr("Storage"), {card_code(where)}, where));
  }
  if (size > 0) out.rows.push_back({tr("Size"), {card_words(count_text(size, "byte(s)"))}});
  return out;
}

std::optional<std::int64_t> DecompilerTab::type_of(const decomp::CToken& token) const {
  // A type token's type, or a field's structure: by the decompiler's id, else by name.
  if (document_ == nullptr) return std::nullopt;
  const program::DataTypeManager& types = document_->listing().types();
  const std::string name = token.kind == decomp::CToken::Kind::Type ? token.text : token.type_name;
  if (const program::DataTypeRecord* found = types.find(static_cast<std::int64_t>(token.type))) return found->id;
  std::optional<std::int64_t> out;
  for (const program::DataTypeRecord& t : types.all()) {
    if (t.name == name) out = t.id;
  }
  return out;
}

void DecompilerTab::show_type(std::int64_t type) {
  auto* w = qobject_cast<MainWindow*>(window());
  if (w == nullptr || document_ == nullptr) return;
  if (DataTypesPanel* panel = w->program_panels().data_types()) panel->reveal(document_.get(), nullptr, document_->listing().types().path(type));
}

HoverPopup& DecompilerTab::hover_card() {
  if (hover_ != nullptr) return *hover_;
  hover_ = new HoverPopup(workspace_.store(), document_->listing(), this);
  hover_->set_indicators(&workspace_.indicators());
  connect(hover_, &HoverPopup::change_answered, this, [this](const QString& command, program::Address at, const QString& about) {
    if (auto* w = qobject_cast<MainWindow*>(window())) w->ai_commands().act_on(command, document_, at, about);
  });
  connect(hover_, &HoverPopup::type_wanted, this, &DecompilerTab::show_type);
  // Go and References through the listing; a constant's commands with the cursor on it, as the
  // window runs them.
  connect(hover_, &HoverPopup::go_wanted, this, [this](program::Address entry) {
    if (source_ != nullptr && source_->view() != nullptr) source_->view()->go_to(entry);
  });
  connect(hover_, &HoverPopup::references_wanted, this, [this](program::Address entry) {
    if (source_ != nullptr && source_->view() != nullptr) source_->view()->show_references(entry);
  });
  connect(hover_, &HoverPopup::suggestion_answered, view_, [this](const QString& name, bool take) {
    Q_EMIT view_->ghost_answered(name, take);
    view_->setFocus();
  });
  connect(hover_, &HoverPopup::command_wanted, this, [this](const QString& id) {
    view_->place_cursor(hover_point_);
    view_->setFocus();
    if (auto* w = qobject_cast<MainWindow*>(window())) {
      if (QAction* a = w->commands().action(id)) a->trigger();
    }
  });
  return *hover_;
}

void DecompilerTab::show_hover(const decomp::CToken& token, std::optional<program::Address> target, QPoint global) {
  // Not while one is pinned or the pointer is on it, nor over an edit, a menu or a box.
  if (document_ == nullptr || (hover_ != nullptr && (hover_->pinned() || hover_->holding())) || !FloatingCard::may_open(this)) return;
  HoverPopup& card = hover_card();
  hover_point_ = global;
  const QString name = QString::fromStdString(token.text);
  // Who made it, where an AI did, over what it is.
  const std::optional<ProvenanceFacts> change = change_of(token);
  card.set_change(change);
  const program::Provenance state = provenance_of(token);
  card.set_note(state == program::Provenance::Guess && workspace_.indicators().of(state) != nullptr ? Indicators::description(state) : QString());
  // A name the AI suggests another for: that, why, and its buttons.
  if (const QString ghost = view_->ghost_for(name); !ghost.isEmpty() && shown_ != nullptr) {
    return card.show_suggestion(name, ghost, workspace_.ai().work().ghost_reason(document_->path(), shown_->entry, name), global);
  }
  using Kind = decomp::CToken::Kind;
  const listing::ListingModel& model = document_->listing();
  // The function's own name has its card as one it calls does.
  if (!target && token.kind == Kind::FunctionName && shown_ != nullptr) target = shown_->entry;
  const auto place = [&](program::Address a) {
    if (card.show_function(a, global)) return true;
    if (!model.containing(a)) return false;
    card.show_listing(a, global);
    return true;
  };
  if (target && place(*target)) return;
  if (token.kind == Kind::Type || token.kind == Kind::Field || token.kind == Kind::BitField) {
    if (const std::optional<std::int64_t> id = type_of(token)) {
      const program::DataTypeRecord* holder = model.types().find(*id);
      if (token.kind == Kind::Type || holder == nullptr) return card.show_type(*id, global);
      // A field's place: a bit-field's is its number among them.
      for (const program::TypeComponent& c : holder->components) {
        if ((token.kind == Kind::BitField ? c.ordinal : c.offset) == token.offset) return card.show_type(*id, global, field_part(model.types(), *holder, c));
      }
      return card.show_type(*id, global);
    }
  } else if (token.kind == Kind::Variable) {
    if (card.show_scalar(name, global, function_entry())) return;
    if (const std::optional<CardPart> variable = variable_part(token)) return card.show_part(*variable, global);
    // A name of the program's used whole, as an array's is: what's there.
    if (const std::optional<program::Address> a = model.find(token.text); a && place(*a)) return;
  } else if (card.show_scalar(name, global, function_entry())) {
    return;
  }
  if (change) card.show_card({}, global);
}

std::optional<std::string> DecompilerTab::comment_of(const decomp::CToken& token) const {
  if (!token.address) return std::nullopt;
  // The one at its address that says the same (an address has one of each kind).
  const auto words = [](const std::string& text) { return QString::fromStdString(text).simplified(); };
  const QString shown = words(token.text);
  for (const char* about : {"comment:pre", "comment:eol", "comment:post", "comment:plate"}) {
    const std::optional<std::string> text = listing::provenance_content(document_->listing(), *token.address, about);
    if (text && words(*text) == shown && listing::recorded_provenance(document_->listing(), *token.address, about)) return about;
  }
  return std::nullopt;
}

std::optional<ProvenanceFacts> DecompilerTab::change_of(const decomp::CToken& token) const {
  using Kind = decomp::CToken::Kind;
  const program::Provenance state = provenance_of(token);
  if (state != program::Provenance::AiUnreviewed && state != program::Provenance::AiReviewed) return std::nullopt;
  const listing::ListingModel& model = document_->listing();
  if (token.kind == Kind::Comment) {
    const std::optional<std::string> about = comment_of(token);
    return about ? provenance_facts(model, *token.address, *about) : std::nullopt;
  }
  if (token.kind == Kind::Type) {
    const std::optional<AiWork::TypeRecord> record = workspace_.ai().work().type_record(*document_, token.text);
    if (!record) return std::nullopt;
    ProvenanceFacts f;  // no address: its record goes by its path
    f.about = QString::fromStdString(record->path);
    f.state = state;
    f.kind = tr("Data type");
    f.now = QString::fromStdString(token.text);
    f.reason = QString::fromStdString(record->reason);
    f.who = QString::fromStdString(record->model);
    f.when = date_text(record->time);
    return f;
  }
  if (token.kind == Kind::Variable && shown_ != nullptr) {
    // By where it's kept, as its record is.
    if (const auto about = listing::resolve_about(model, shown_->entry, "var:@" + token.text)) return provenance_facts(model, shown_->entry, *about);
  }
  const program::Symbol* symbol = model.symbols().marked_named(token.text);
  return symbol != nullptr ? provenance_facts(model, model.symbols().record_address(*symbol), program::about_name(symbol->id)) : std::nullopt;
}

program::Provenance DecompilerTab::provenance_of(const decomp::CToken& token) const {
  using Token = decomp::CToken::Kind;
  if (document_ == nullptr || !document_->loaded()) return program::Provenance::Default;
  // A whole comment: by its record.
  if (token.kind == Token::Comment && token.address) {
    const std::optional<std::string> about = comment_of(token);
    return about ? listing::recorded_provenance(document_->listing(), *token.address, *about).value_or(program::Provenance::Default) : program::Provenance::Default;
  }
  // A type the AI defined: by its record in the sidecar.
  if (token.kind == Token::Type) {
    const std::optional<AiWork::TypeRecord> record = workspace_.ai().work().type_record(*document_, token.text);
    if (!record || !record->ai) return program::Provenance::Default;
    return record->reviewed ? program::Provenance::AiReviewed : program::Provenance::AiUnreviewed;
  }
  if (token.kind != Token::FunctionName && token.kind != Token::Variable && token.kind != Token::Label) return program::Provenance::Default;
  const program::SymbolTable& symbols = document_->listing().symbols();
  const program::Symbol* symbol = symbols.marked_named(token.text);
  return symbol != nullptr ? symbols.provenance(*symbol) : program::Provenance::Default;
}

void DecompilerTab::follow(ProgramTab* tab) {
  if (tab == source_ || pinned()) return;
  delete hover_;
  hover_ = nullptr;
  if (source_ != nullptr) disconnect(source_, nullptr, this, nullptr);
  if (source_ != nullptr && source_->view() != nullptr) disconnect(source_->view(), nullptr, this, nullptr);
  if (document_ != nullptr) disconnect(document_.get(), nullptr, this, nullptr);
  source_ = tab;
  shown_ = wanted_ = nullptr;
  document_ = tab != nullptr ? tab->document() : nullptr;
  if (tab == nullptr) {
    view_->set_overlays(nullptr);
    function_name_.clear();
    view_->show_message(tr("No program open"), tr("Open a program to see its functions in C."));
    Q_EMIT title_changed();
    return;
  }
  const auto attach = [this, tab] {
    document_ = tab->document();
    view_->set_overlays(workspace_.overlays().of(document_));
    view_->set_big_endian(document_->program().big_endian());
    connect(tab->view(), &ListingView::cursor_moved, this, &DecompilerTab::cursor_moved);
    connect(document_.get(), &ProgramDocument::edited, view_, &DecompilerView::refresh_names);
    connect(document_.get(), &ProgramDocument::decompiler_changed, this, [this, tab] {
      if (source_ != tab) return;
      shown_ = wanted_ = nullptr;
      show_function_at(tab->view()->cursor_address());
    });
    show_function_at(tab->view()->cursor_address());
  };
  if (tab->view() != nullptr) {
    attach();
  } else {
    view_->show_working(tr("Opening %1").arg(tab->name()), tr("Reading the program"));
    connect(tab, &ProgramTab::loaded, this, attach);
  }
}

void DecompilerTab::refresh() {
  if (document_ == nullptr || shown_ == nullptr) return;
  const program::Function* f = shown_;
  document_->forget_decompile(*f);
  decompile(*f, f->entry);
}

void DecompilerTab::cursor_moved(program::Address a) {
  if (pinned()) return;
  show_function_at(a);
}

void DecompilerTab::show_function_at(program::Address a) {
  if (document_ == nullptr) return;
  const listing::ListingModel& listing = document_->listing();
  const program::Function* f = listing.function_containing(a);
  if (f == nullptr) {
    // Code outside any function shows what Ghidra shows.
    shown_ = wanted_ = nullptr;
    result_.reset();
    ++request_;
    function_name_.clear();
    last_shown_.reset();
    // Over data neither Disassemble nor Create Function can work.
    const auto unit = listing.defined_unit(a);
    view_->show_message(tr("No function here"), tr("Put the cursor in a function to see its C."), unit && !unit->instruction ? QList<QAction*>() : none_actions());
    Q_EMIT title_changed();
    update_custom_options();
    return;
  }
  if (f == shown_) {
    // Back before what was wanted came: it isn't any more, or it would replace this.
    if (wanted_ != nullptr) {
      document_->cancel_decompile(ticket_);
      ++request_;
      wanted_ = nullptr;
      Q_EMIT state_changed();
    }
    if (!following_) view_->mark_address(a);
    return;
  }
  pending_mark_ = a;
  if (f != wanted_) decompile(*f, a);
}

QList<QAction*> DecompilerTab::none_actions() {
  // The window's own commands, about the listing's cursor: it takes the keyboard for them.
  if (none_.isEmpty()) {
    auto* w = qobject_cast<MainWindow*>(window());
    if (w == nullptr) return {};
    for (const char* id : {"edit.disassemble", "edit.create_function"}) {
      QAction* command = w->commands().action(QLatin1String(id));
      if (command == nullptr) continue;
      auto* here = new QAction(command->icon(), command->text(), this);
      connect(here, &QAction::triggered, this, [this, command] {
        auto* now = qobject_cast<MainWindow*>(window());
        if (now == nullptr || now->current_view() == nullptr) return;
        now->current_view()->setFocus(Qt::OtherFocusReason);
        command->trigger();
      });
      none_ << here;
    }
  }
  return none_;
}

QList<QAction*> DecompilerTab::failed_actions() {
  if (again_ == nullptr) {
    again_ = new QAction(tr("Try Again"), this);
    connect(again_, &QAction::triggered, this, &DecompilerTab::refresh);
    details_ = new QAction(tr("Details"), this);
    connect(details_, &QAction::triggered, this, [this] { show_error_card(this, tr("Can't decompile %1").arg(failed_.first), tr("What the decompiler said:"), failed_.second); });
  }
  return {again_, details_};
}

void DecompilerTab::decompile(const program::Function& function, program::Address) {
  wanted_ = &function;
  const std::uint64_t request = ++request_;
  const QPointer<DecompilerTab> self(this);
  const QString name = QString::fromStdString(document_->listing().symbols().shown_name(*function.symbol));
  wanted_name_ = name;
  waited_.start();
  // Slow ones show the shape of what's coming, and the tab what and how long; what's on show
  // stays until then.
  // The function that's on show (an edit asks for it again) stays in sight until it's back.
  const bool again = last_shown_ && *last_shown_ == std::pair{document_->path(), function.entry} && result_ != nullptr;
  QTimer::singleShot(kTaskShowAfterMs, this, [this, request, again] {
    if (request == request_ && wanted_ != nullptr && wanted_ != shown_ && !again) {
      view_->show_skeleton();
      Q_EMIT state_changed();
      Q_EMIT title_changed();
    }
  });
  document_->cancel_decompile(ticket_);
  ticket_ = document_->decompile(function, [self, request, name, f = &function, path = document_->path(), entry = function.entry](std::shared_ptr<const DecompiledResult> result) {
    if (self == nullptr || request != self->request_) return;
    self->shown_ = f;
    self->wanted_ = nullptr;
    // The function as it is again: Proposed and Without are over.
    if (self->proposed_ || self->without_) {
      self->proposed_ = self->without_ = false;
      self->proposed_band_->hide();
      const QSignalBlocker quiet(self->proposed_button_), quiet_too(self->without_button_);
      self->proposed_button_->setChecked(false);
      self->without_button_->setChecked(false);
    }
    self->function_name_ = name;
    Q_EMIT self->title_changed();
    self->update_custom_options();
    if (!result->error.isEmpty() && result->function == nullptr) {
      self->last_shown_.reset();
      self->failed_ = {name, result->error};
      self->view_->show_message(tr("Can't decompile %1").arg(name), tr("The decompiler gave up on it. Its disassembly is in the listing."), self->failed_actions());
      return;
    }
    self->result_ = result;
    self->view_->set_ghosts(self->workspace_.ai().work().ghosts_of(path, entry));  // of what was asked: the tab may follow another since
    const std::pair now{path, entry};
    const bool same = self->last_shown_ && *self->last_shown_ == now;
    self->last_shown_ = now;
    self->view_->show_function(result->function, same);
    if (self->ghost_timer_ != nullptr) self->ghost_timer_->start();
    self->update_annotations();
    self->update_review();
    if (self->pending_mark_) self->view_->mark_address(*self->pending_mark_, !same);  // the same C again doesn't move for it
  });
}

}  // namespace geryon::ui
