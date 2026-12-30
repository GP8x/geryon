#include "view_options.hh"

#include <QAction>
#include <QCoreApplication>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLocale>
#include <QPointer>
#include <QPushButton>
#include <QResizeEvent>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QShortcut>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <memory>
#include <string>
#include <utility>

#include "geryon/settings/files.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/sections.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/change_setting.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "settings_editors.hh"
#include "settings_rows.hh"

namespace geryon::ui {

using settings::Scope;
using settings::Spec;
using settings::Value;

namespace {

/// The canvas's own few, on every graph.
constexpr std::string_view kCanvas[] = {"graph.view.satellite", "graph.view.tools", "graph.view.scroll_wheel_pans", "graph.view.animation"};

const std::vector<ViewOptions>& all_views() {
  static const std::vector<ViewOptions> views = {
      {"listing", "ui.view_options.listing", QT_TRANSLATE_NOOP("ViewOptions", "Listing"), "code_views.listing", {}, {}, {}},
      {"decompiler", "ui.view_options.decompiler", QT_TRANSLATE_NOOP("ViewOptions", "Decompiler"), "code_views.decompiler", {}, {}, {}},
      {"function_graph",
       "ui.view_options.function_graph",
       QT_TRANSLATE_NOOP("ViewOptions", "Function Graph"),
       "code_views.graph",
       {"Function graph", "Function graph layout", "Nested code layout", "Canvas controls", "Zoom and panning", "Drawing and detail", "Layout"},
       {},
       "graph.function.view"},
      {"call_graph",
       "ui.view_options.call_graph",
       QT_TRANSLATE_NOOP("ViewOptions", "Call Graph"),
       "code_views.graph",
       {"Call graph", "Call graph vertices", "Call graph edges", "Canvas controls", "Zoom and panning", "Drawing and detail", "Layout"},
       {},
       "graph.calls.caller_depth"},
      {"hex", "ui.view_options.hex", QT_TRANSLATE_NOOP("ViewOptions", "Hex"), "code_views.hex", {}, {}, {}},
      {"graph", {}, QT_TRANSLATE_NOOP("ViewOptions", "Graph"), "code_views.graph", {"Canvas controls", "Zoom and panning", "Drawing and detail", "Layout"},
       std::vector<std::string_view>(std::begin(kCanvas), std::end(kCanvas)), "graph.view.satellite"},
  };
  return views;
}

bool of_view(const ViewOptions& view, const settings::Place& at) {
  if (at.page == nullptr || std::string_view(at.page->id) != view.page) {
    // The listing's fields are the listing's too.
    return view.id == "listing" && at.page != nullptr && std::string_view(at.page->id) == "code_views.listing_fields";
  }
  return view.groups.empty() || std::ranges::find(view.groups, at.group) != view.groups.end();
}

QString view_name(const ViewOptions& view) { return QCoreApplication::translate("ViewOptions", view.name); }

QLabel* text_label(const QString& text, TextRole role, QWidget* parent, bool quiet = false) {
  auto* l = new QLabel(text, parent);
  l->setTextFormat(Qt::PlainText);
  set_text_role(l, role);
  if (quiet) l->setProperty("quiet", true);
  return l;
}

QPushButton* link(const QString& text, QWidget* parent) {
  auto* b = new QPushButton(text, parent);
  b->setProperty("link", true);
  b->setAutoDefault(false);
  b->setCursor(Qt::PointingHandCursor);
  return b;
}

/// The rows' edits: yours, saved as they're made, as Home's are.
class Host final : public settings_window::RowHost {
 public:
  Host(settings::Store& store, settings::Context context, settings_window::ChoicesByKey choices)
      : store_(store), context_(std::move(context)), choices_(std::move(choices)) {}
  [[nodiscard]] const settings::Store& store() const override { return store_; }
  [[nodiscard]] settings::Context context() const override { return context_; }
  [[nodiscard]] Scope scope() const override { return Scope::User; }
  [[nodiscard]] const settings_window::Choices* choices(std::string_view key) const override {
    const auto it = choices_.find(key);
    return it == choices_.end() ? nullptr : &it->second;
  }
  Result<void> set(const Spec& spec, const Value& value) override {
    Result<void> r = change_setting(store_, spec.key, value, Scope::User);
    if (r) r = settings::save_scope(store_, Scope::User, settings::standard_dirs().user);
    return r;
  }
  Result<void> reset(const Spec& spec) override {
    Result<void> r = store_.reset(spec.key, Scope::User);
    if (r) r = settings::save_scope(store_, Scope::User, settings::standard_dirs().user);
    return r;
  }
  void row_menu(const Spec&, QWidget*) override {}
  void reset_all(const std::vector<std::string>&, const QString&) override {}
  [[nodiscard]] Editor editor(const Spec&, std::function<void(const Value&)>, QWidget*) override { return {}; }

 private:
  settings::Store& store_;
  settings::Context context_;
  settings_window::ChoicesByKey choices_;
};

/// What's inside the popover: the rows, or the list of what shows while it's chosen.
class Panel final : public QWidget {
 public:
  Panel(MainWindow& window, const ViewOptions& view, Popover& pop, QWidget* anchor)
      : QWidget(&pop),
        window_(window),
        view_(view),
        pop_(pop),
        anchor_(anchor),
        host_(window.store(), window.session().context(), settings_window::read_choices(&window)) {
    setObjectName(QStringLiteral("ViewOptions"));
    setProperty("view", QString::fromLatin1(view.id.data(), static_cast<qsizetype>(view.id.size())));
    auto* v = new QVBoxLayout(this);
    v->setContentsMargins(0, space(Space::S), 0, space(Space::S));
    v->setSpacing(0);
    title_ = text_label({}, TextRole::Strong, this);
    title_->setObjectName(QStringLiteral("ViewOptionsTitle"));
    title_->setContentsMargins(space(Space::M), space(Space::XS), space(Space::M), space(Space::S));
    v->addWidget(title_);
    // Escape closes the popover wherever the keyboard is among the rows: on its way through a
    // row's control it would only go back to the row.
    escape_ = new QShortcut(QKeySequence(Qt::Key_Escape), this, [this] { pop_.close(); });  // lint:allow(raw-keys): Escape, as in every popover
    escape_->setContext(Qt::WidgetWithChildrenShortcut);
    show_rows();
  }

  void show_rows() {
    clear();
    choosing_ = false;
    escape_->setEnabled(true);
    title_->setText(tr("%1 Options").arg(view_name(view_)));
    const std::vector<const Spec*> shown = view_shown(view_, window_.store());
    auto* list = new QWidget;
    list->setObjectName(QStringLiteral("ViewOptionsRows"));
    auto* rows = new QVBoxLayout(list);
    rows->setContentsMargins(0, 0, 0, 0);
    rows->setSpacing(0);
    for (const Spec* spec : shown) {
      auto* row = new settings_window::SettingRow(*spec, host_, list);
      row->set_compact();
      rows->addWidget(row);
    }
    if (shown.empty()) {
      QLabel* none = text_label(tr("Nothing shows here: choose what does."), TextRole::Small, list, true);
      none->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
      rows->addWidget(none);
    }
    add_rows(list);
    add_line();

    auto* foot = new QWidget(this);
    auto* f = new QVBoxLayout(foot);
    f->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::XS));
    f->setSpacing(space(Space::XS));
    // The view's own: what it sets for one place, not for every view.
    const auto own = [&](const char* id) {
      QAction* a = window_.commands().action(QString::fromLatin1(id));
      if (a == nullptr) return;
      QPushButton* b = link(a->text(), foot);
      b->setObjectName(QStringLiteral("ViewOptionsCommand"));
      b->setEnabled(a->isEnabled());
      connect(b, &QPushButton::clicked, this, [this, a = QPointer<QAction>(a)] {
        pop_.close();
        if (a != nullptr) a->trigger();
      });
      f->addWidget(b, 0, Qt::AlignLeft);
    };
    if (view_.id == "listing") own("listing.field_settings");
    if (view_.id == "decompiler") own("decompiler.function_options");
    if (view_.id == "function_graph") own("graph.function.edit_fields");

    auto* all_line = new QHBoxLayout;
    all_line->setSpacing(space(Space::S));
    QPushButton* all = link(tr("All %1 Settings…").arg(view_name(view_)), foot);
    all->setObjectName(QStringLiteral("ViewOptionsAll"));
    connect(all, &QPushButton::clicked, this, [this] {
      pop_.close();
      if (!view_.at.empty()) {
        window_.show_setting(QString::fromUtf8(view_.at.data(), static_cast<qsizetype>(view_.at.size())));
      } else {
        window_.show_settings_page(QString::fromUtf8(view_.page.data(), static_cast<qsizetype>(view_.page.size())));
      }
    });
    all_line->addWidget(all);
    const auto more = static_cast<int>(view_settings(view_, window_.store().registry()).size()) - static_cast<int>(shown.size());
    if (more > 0) {
      QLabel* count = text_label(tr("%1 more").arg(QLocale().toString(more)), TextRole::Small, foot, true);
      count->setObjectName(QStringLiteral("ViewOptionsMore"));
      all_line->addWidget(count);
    }
    all_line->addStretch(1);
    f->addLayout(all_line);
    if (!view_.list_key.empty()) {
      QPushButton* choose = link(tr("Choose What Shows Here…"), foot);
      choose->setObjectName(QStringLiteral("ViewOptionsChoose"));
      connect(choose, &QPushButton::clicked, this, [this] { QTimer::singleShot(0, this, [this] { show_choose(); }); });
      f->addWidget(choose, 0, Qt::AlignLeft);
    }
    add(foot);
    refit();
  }

  /// The list of what shows, edited in place: × takes one out, drag orders, Add… finds more.
  void show_choose() {
    const Spec* spec = window_.store().registry().find(std::string(view_.list_key));
    if (spec == nullptr) return;
    clear();
    choosing_ = true;
    escape_->setEnabled(false);  // in the list it gives up what's being typed
    title_->setText(tr("What %1 Options Show").arg(view_name(view_)));
    std::vector<settings_window::ListChoice> choices;
    for (const Spec* s : view_settings(view_, window_.store().registry())) {
      choices.push_back({QString::fromStdString(s->key), QString::fromStdString(settings::title(*s)), QString::fromStdString(settings::place(*s).group), {}});
    }
    auto* list = new settings_window::ListEditor(std::move(choices), {false, false, tr("Add Setting…"), tr("settings")},
                                                 // What's taken out can be put back once this has closed.
                                                 [self = QPointer<Panel>(this), &window = window_, key = spec->key](const Value& value) {
                                                   if (window.store().set(key, value, Scope::User)) {
                                                     (void)settings::save_scope(window.store(), Scope::User, settings::standard_dirs().user);
                                                   }
                                                   if (self != nullptr) self->update_reset();
                                                 },
                                                 nullptr);
    list->setObjectName(QStringLiteral("ViewOptionsList"));
    if (const auto r = window_.store().resolve(spec->key)) list->show_value(r->value);
    list_ = list;
    auto* holder = new QWidget(this);
    holder->setMinimumWidth(kWidth);
    auto* h = new QVBoxLayout(holder);
    h->setContentsMargins(space(Space::M), 0, space(Space::M), space(Space::S));
    h->addWidget(list);
    add(holder);
    add_line();

    auto* foot = new QWidget(this);
    auto* f = new QHBoxLayout(foot);
    f->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::XS));
    reset_ = link(tr("Reset to Geryon's List"), foot);
    reset_->setObjectName(QStringLiteral("ViewOptionsReset"));
    connect(reset_, &QPushButton::clicked, this, [this, key = spec->key] {
      if (window_.store().reset(key, Scope::User)) (void)settings::save_scope(window_.store(), Scope::User, settings::standard_dirs().user);
      if (const auto r = window_.store().resolve(key); r && list_ != nullptr) list_->show_value(r->value);
      update_reset();
    });
    f->addWidget(reset_);
    f->addStretch(1);
    auto* done = new QPushButton(tr("Done"), foot);
    done->setObjectName(QStringLiteral("ViewOptionsDone"));
    done->setAutoDefault(false);
    connect(done, &QPushButton::clicked, this, [this] { QTimer::singleShot(0, this, [this] { show_rows(); }); });
    f->addWidget(done);
    add(foot);
    update_reset();
    refit();
  }

  [[nodiscard]] bool choosing() const { return choosing_; }

 private:
  void clear() {
    for (QWidget* w : parts_) delete w;
    parts_.clear();
    list_ = nullptr;
    reset_ = nullptr;
  }
  void add(QWidget* w) {
    layout()->addWidget(w);
    parts_.push_back(w);
  }
  void add_line() {
    auto* line = new QFrame(this);
    line->setObjectName(QStringLiteral("ViewOptionsLine"));
    line->setFrameShape(QFrame::NoFrame);
    line->setFixedHeight(1);
    add(line);
  }
  /// The rows; past what the screen has room for, they scroll.
  void add_rows(QWidget* rows) {
    const QScreen* screen = anchor_ != nullptr && anchor_->screen() != nullptr ? anchor_->screen() : this->screen();
    const int room = screen != nullptr ? screen->availableGeometry().height() * 3 / 5 : 600;
    const QSize want = rows->sizeHint();
    rows->setMinimumWidth(std::max(want.width(), kWidth));
    if (want.height() <= room) {
      rows->setParent(this);
      add(rows);
      return;
    }
    auto* area = new QScrollArea(this);
    area->setObjectName(QStringLiteral("ViewOptionsScroll"));
    area->setFrameShape(QFrame::NoFrame);
    area->setWidgetResizable(true);
    area->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    area->setWidget(rows);
    area->setFixedHeight(room);
    area->setMinimumWidth(rows->minimumWidth() + area->verticalScrollBar()->sizeHint().width());
    add(area);
  }
  void update_reset() {
    if (reset_ == nullptr) return;
    const auto r = window_.store().resolve(std::string(view_.list_key));
    reset_->setEnabled(r && r->origin.scope == Scope::User);
  }
  /// The popover's size again; its right edge stays on the button's as it grows or shrinks.
  void refit() {
    if (pop_.isVisible()) pop_.adjustSize();
  }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QWidget::resizeEvent(event);
    if (!pop_.isVisible() || anchor_ == nullptr) return;
    const QRect card = pop_.card();
    const int right = anchor_->mapToGlobal(QPoint(anchor_->width(), 0)).x();
    pop_.move(right - card.width() - card.left(), pop_.y());
  }

 private:

  static constexpr int kWidth = 400;
  MainWindow& window_;
  const ViewOptions& view_;
  Popover& pop_;
  QPointer<QWidget> anchor_;
  Host host_;
  QLabel* title_ = nullptr;
  std::vector<QWidget*> parts_;
  settings_window::ListEditor* list_ = nullptr;
  QPushButton* reset_ = nullptr;
  QShortcut* escape_ = nullptr;
  bool choosing_ = false;
};

}  // namespace

const ViewOptions* view_options(std::string_view id) {
  for (const ViewOptions& v : all_views()) {
    if (v.id == id) return &v;
  }
  return nullptr;
}

const ViewOptions* view_options_of(const Spec& spec) {
  const settings::Place at = settings::place(spec);
  for (const ViewOptions& v : all_views()) {
    if (!v.list_key.empty() && of_view(v, at)) return &v;
  }
  return nullptr;
}

std::vector<const Spec*> view_settings(const ViewOptions& view, const settings::Registry& registry) {
  std::vector<const Spec*> of;
  for (const Spec* spec : registry.all()) {
    if (spec->key != view.list_key && of_view(view, settings::place(*spec))) of.push_back(spec);
  }
  std::vector<const Spec*> ordered;
  for (const auto& [spec, at] : settings::arranged(of)) ordered.push_back(spec);
  return ordered;
}

std::vector<const Spec*> view_shown(const ViewOptions& view, const settings::Store& store) {
  std::vector<std::string> keys;
  if (view.list_key.empty()) {
    for (std::string_view k : view.fixed) keys.emplace_back(k);
  } else if (const auto r = store.resolve(std::string(view.list_key))) {
    if (const auto* list = std::get_if<settings::StringList>(&r->value)) keys = *list;
  }
  std::vector<const Spec*> shown;
  for (const std::string& key : keys) {
    const Spec* spec = store.registry().find(key);
    if (spec != nullptr && std::ranges::find(shown, spec) == shown.end()) shown.push_back(spec);
  }
  return shown;
}

Popover* open_view_options(MainWindow& window, const ViewOptions& view, QWidget* anchor) {
  auto* pop = new Popover(anchor);
  pop->setObjectName(QStringLiteral("ViewOptionsPopover"));
  pop->body()->addWidget(new Panel(window, view, *pop, anchor));
  pop->open_at(anchor, Qt::AlignRight);
  return pop;
}

}  // namespace geryon::ui
