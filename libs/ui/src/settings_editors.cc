#include "settings_editors.hh"

#include <QPointer>
#include <QAction>
#include <QComboBox>
#include <QDrag>
#include <QDropEvent>
#include <QFrame>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QMimeData>
#include <QMouseEvent>
#include <QPainter>
#include <QPushButton>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <optional>
#include <utility>

#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/keymap_manager.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"
#include "settings_lists.hh"

namespace geryon::ui::settings_window {

namespace {

QColor tint(std::string_view name, const QColor& fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) {
    if (const QColor c = t->color(name); c.isValid()) return c;
  }
  return fallback;
}

QFont caps_font(const QFont& base) {
  QFont f = role_font(TextRole::Small, base);
  f.setCapitalization(QFont::MixedCase);
  f.setLetterSpacing(QFont::PercentageSpacing, 100);
  return f;
}

/// The gestures the listing keeps for itself: a click, and with Shift or Ctrl, select.
bool reserved(const std::string& gesture) { return gesture == "LeftClick" || gesture == "Shift+LeftClick" || gesture == "Ctrl+LeftClick"; }

QLabel* text_label(const QString& text, TextRole role, QWidget* parent, bool quiet = false) {
  auto* l = new QLabel(text, parent);
  l->setTextFormat(Qt::PlainText);
  l->setWordWrap(true);
  set_text_role(l, role);
  if (quiet) l->setProperty("quiet", true);
  return l;
}

/// A gesture in a sentence: "Ctrl+Alt+Double-click".
QString said(const QString& gesture) {
  auto [caps, words] = GestureCaps::parts(gesture);
  caps << words;
  return caps.join(QLatin1Char('+'));
}

QString command_title(const CommandRegistry& commands, const QString& id) {
  if (QAction* a = commands.action(id)) return a->text().remove(QLatin1Char('&'));
  return id;
}

}  // namespace

// --- GestureCaps ------------------------------------------------------------------------------

GestureCaps::GestureCaps(const QString& gesture, QWidget* parent) : QWidget(parent) {
  std::tie(caps_, words_) = parts(gesture);
  setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
  setAccessibleName(caps_.isEmpty() ? words_ : caps_.join(QLatin1Char('+')) + QLatin1Char('+') + words_);
}

std::pair<QStringList, QString> GestureCaps::parts(const QString& gesture) {
  QStringList bits = gesture.split(QLatin1Char('+'), Qt::SkipEmptyParts);
  QString mouse = bits.isEmpty() ? QString() : bits.takeLast();
  const bool twice = mouse.endsWith(QLatin1String("DoubleClick"));
  mouse.chop(twice ? 11 : mouse.endsWith(QLatin1String("Click")) ? 5 : 0);
  QString words;
  if (mouse == QLatin1String("Left")) {
    words = twice ? QObject::tr("Double-click") : QObject::tr("Click");
  } else if (mouse == QLatin1String("Middle")) {
    words = twice ? QObject::tr("Middle double-click") : QObject::tr("Middle click");
  } else if (mouse == QLatin1String("Back")) {
    words = twice ? QObject::tr("Back button twice") : QObject::tr("Back button");
  } else if (mouse == QLatin1String("Forward")) {
    words = twice ? QObject::tr("Forward button twice") : QObject::tr("Forward button");
  } else {
    words = mouse;
  }
  return {bits, words};
}

QSize GestureCaps::sizeHint() const {
  const QFont small = caps_font(font());
  const QSizeF caps = key_caps_size(caps_, small);
  const int gap = caps_.isEmpty() ? 0 : space(Space::S);
  return {static_cast<int>(std::ceil(caps.width())) + gap + fontMetrics().horizontalAdvance(words_) + 1,
          std::max(static_cast<int>(caps.height()), fontMetrics().height())};
}

void GestureCaps::paintEvent(QPaintEvent*) {
  QPainter p(this);
  const QFont small = caps_font(font());
  const QSizeF caps = key_caps_size(caps_, small);
  double x = 0.5;
  if (!caps_.isEmpty()) {
    paint_key_caps(p, QPointF(x, (height() - caps.height()) / 2 + 0.5), caps.height() - 1, caps_, small, tint("ui.raised", palette().color(QPalette::Button)),
                   tint("ui.control_border", palette().color(QPalette::Mid)), tint("ui.status_text", palette().color(QPalette::Text)));
    x += caps.width() + space(Space::S);
  }
  p.setFont(font());
  p.setPen(tint("ui.text", palette().color(QPalette::Text)));
  p.drawText(QRectF(x, 0, width() - x, height()), Qt::AlignLeft | Qt::AlignVCenter, words_);
}

// --- GestureEditor ----------------------------------------------------------------------------

GestureEditor::GestureEditor(const KeymapManager& keymaps, const CommandRegistry& commands, std::function<void(const settings::Value&)> commit,
                             QWidget* parent)
    : QWidget(parent), keymaps_(keymaps), commands_(commands), commit_(std::move(commit)) {
  setObjectName(QStringLiteral("GestureEditor"));
  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(0, space(Space::S), 0, 0);
  v->setSpacing(space(Space::S));
  rows_ = new QVBoxLayout;
  rows_->setSpacing(0);
  v->addLayout(rows_);

  // A gesture to add: modifiers, a button, once or twice; then its command.
  auto* adding = new QWidget(this);
  QLayout* add = flow_layout(adding);  // on two lines where one has no room for it
  modifiers_ = new QComboBox(this);
  modifiers_->setObjectName(QStringLiteral("GestureModifiers"));
  for (const char* m : {"", "Ctrl+", "Alt+", "Shift+", "Ctrl+Alt+", "Ctrl+Shift+", "Alt+Shift+", "Ctrl+Alt+Shift+"}) {
    modifiers_->addItem(*m == 0 ? tr("No modifier") : QString::fromLatin1(m).chopped(1), QString::fromLatin1(m));
  }
  button_ = new QComboBox(this);
  button_->setObjectName(QStringLiteral("GestureButton"));
  button_->addItem(tr("Left button"), QStringLiteral("Left"));
  button_->addItem(tr("Middle button"), QStringLiteral("Middle"));
  button_->addItem(tr("Back button"), QStringLiteral("Back"));
  button_->addItem(tr("Forward button"), QStringLiteral("Forward"));
  kind_ = new QComboBox(this);
  kind_->setObjectName(QStringLiteral("GestureKind"));
  kind_->addItem(tr("Click"), QStringLiteral("Click"));
  kind_->addItem(tr("Double-click"), QStringLiteral("DoubleClick"));
  auto* choose = new QPushButton(icon("plus"), tr("Add Gesture…"), this);
  choose->setObjectName(QStringLiteral("GestureAdd"));
  choose->setAutoDefault(false);
  connect(choose, &QPushButton::clicked, this, &GestureEditor::add);
  for (QWidget* w : std::initializer_list<QWidget*>{modifiers_, button_, kind_, choose}) {
    add->addWidget(w);
    guard_wheels(w);
  }
  v->addWidget(adding);
  auto* note = new QLabel(tr("A gesture moves the cursor to the click, then runs its command. A click, and one with Shift or Ctrl, select; "
                             "the right button opens the menu."),
                          this);
  note->setWordWrap(true);
  note->setProperty("quiet", true);
  set_text_role(note, TextRole::Small);
  v->addWidget(note);
}

void GestureEditor::show_value(const settings::Value& value) {
  const auto* entries = std::get_if<settings::StringList>(&value);
  wanted_ = with_mouse_entries(keymaps_.default_mouse("listing"), entries != nullptr ? *entries : settings::StringList{});
  rebuild();
}

void GestureEditor::set_gesture(const QString& gesture, const QString& command) {
  MouseBindings wanted = wanted_;
  if (command.isEmpty()) {
    wanted.erase(gesture.toStdString());
  } else {
    wanted[gesture.toStdString()] = command.toStdString();
  }
  go_to_ = command.isEmpty() ? QString() : gesture;
  commit_(settings::StringList(mouse_entries(keymaps_.default_mouse("listing"), wanted)));
}

void GestureEditor::remove(const QString& gesture) {
  const auto was = wanted_.find(gesture.toStdString());
  if (was == wanted_.end()) return;
  Note back;
  back.undo = [self = QPointer<GestureEditor>(this), gesture, command = QString::fromStdString(was->second), &keymaps = keymaps_, commit = commit_, left = wanted_]() mutable {
    if (self != nullptr) return self->set_gesture(gesture, command);
    left[gesture.toStdString()] = command.toStdString();
    commit(settings::StringList(mouse_entries(keymaps.default_mouse("listing"), left)));
  };
  QWidget* over = window();  // the page can be made again by the change
  set_gesture(gesture, {});
  notify(over, tr("Removed %1").arg(said(gesture)), Tone::Neutral, std::move(back));
}

void GestureEditor::add() {
  const QString gesture = modifiers_->currentData().toString() + button_->currentData().toString() + kind_->currentData().toString();
  if (reserved(gesture.toStdString())) {
    (void)Toast::pop(window(), tr("A click, and one with Shift or Ctrl, select: choose another gesture"), Tone::Warning);
    return;
  }
  Pick k;
  k.title = tr("A command for %1").arg(said(gesture));
  k.what = tr("command(s)");
  std::vector<QString> ids;
  for (QAction* a : commands_.actions()) {
    const QString id = CommandRegistry::id_of(a);
    k.rows.push_back({a->text().remove(QLatin1Char('&')), CommandRegistry::category_of(a), id});
    ids.push_back(id);
  }
  const std::optional<int> picked = pick(this, k);
  if (!picked || *picked < 0 || *picked >= static_cast<int>(ids.size())) return;
  set_gesture(gesture, ids[static_cast<std::size_t>(*picked)]);
}

void GestureEditor::rebuild() {
  InPlace in_place(this, "gesture");
  if (!go_to_.isEmpty()) in_place.go_to(std::exchange(go_to_, QString()));
  // Gone at once, deleted later: the button that asked for this may be on one.
  while (QLayoutItem* item = rows_->takeAt(0)) {
    if (QWidget* w = item->widget()) {
      w->hide();
      w->deleteLater();
    }
    delete item;
  }
  const MouseBindings& keymap = keymaps_.default_mouse("listing");
  const Keymap* preset = keymaps_.preset();
  const QString preset_name = preset != nullptr ? QString::fromStdString(preset->name()) : QString();
  for (const auto& [gesture, id] : wanted_) {
    auto* row = new QWidget(this);
    row->setObjectName(QStringLiteral("GestureRow"));
    row->setProperty("gesture", QString::fromStdString(gesture));
    auto* h = new QHBoxLayout(row);
    h->setContentsMargins(0, space(Space::XS), 0, space(Space::XS));
    h->setSpacing(space(Space::M));
    auto* caps = new GestureCaps(QString::fromStdString(gesture), row);
    caps->setMinimumWidth(caps->sizeHint().width());
    auto* left = new QWidget(row);
    left->setFixedWidth(240);
    auto* lh = new QHBoxLayout(left);
    lh->setContentsMargins(0, 0, 0, 0);
    lh->addWidget(caps);
    lh->addStretch(1);
    h->addWidget(left);
    auto* what = new QLabel(command_title(commands_, QString::fromStdString(id)), row);
    what->setToolTip(QString::fromStdString(id));
    h->addWidget(what, 1);
    const auto base = keymap.find(gesture);
    const bool mine = base == keymap.end() || base->second != id;
    auto* from = new QLabel(mine ? tr("You") : preset_name, row);
    from->setObjectName(QStringLiteral("GestureFrom"));
    from->setProperty(mine ? "accent" : "quiet", true);
    h->addWidget(from);
    auto* remove = new QToolButton(row);
    remove->setObjectName(QStringLiteral("GestureRemove"));
    remove->setIcon(icon("x"));
    remove->setAutoRaise(true);
    remove->setToolTip(tr("Take this gesture away"));
    connect(remove, &QToolButton::clicked, this, [this, g = QString::fromStdString(gesture)] { this->remove(g); });
    h->addWidget(remove);
    rows_->addWidget(row);
  }
  if (wanted_.empty()) {
    auto* none = new QLabel(tr("None: a click only selects"), this);
    none->setProperty("quiet", true);
    rows_->addWidget(none);
  }
}

}  // namespace geryon::ui::settings_window

// --- ListEditor -----------------------------------------------------------------------------------

namespace geryon::ui::settings_window {

namespace {

constexpr const char* kEntryMime = "application/x-geryon-list-entry";

/// "Highlight/code.pin_highlight" → "Highlight"; none for a top-level entry.
QString group_of(const QString& entry) {
  const qsizetype slash = entry.lastIndexOf(QLatin1Char('/'));
  return slash < 0 ? QString() : entry.left(slash);
}

QString bare(const QString& entry) {
  const qsizetype slash = entry.lastIndexOf(QLatin1Char('/'));
  return slash < 0 ? entry : entry.mid(slash + 1);
}

settings::Value stored(const QStringList& entries) {
  settings::StringList out;
  for (const QString& e : entries) out.push_back(e.toStdString());
  return out;
}

QString in_group(const QString& group, const QString& entry) { return group.isEmpty() ? bare(entry) : group + QLatin1Char('/') + bare(entry); }

}  // namespace

std::vector<ListChoice> status_items() {
  return {{QStringLiteral("location"), ListEditor::tr("Location"), ListEditor::tr("At the left"), icon("map-pin")},
          {QStringLiteral("function"), ListEditor::tr("Function"), ListEditor::tr("At the left"), icon("braces")},
          {QStringLiteral("instruction"), ListEditor::tr("Instruction"), ListEditor::tr("At the left"), icon("binary")},
          {QStringLiteral("fragment"), ListEditor::tr("Program tree fragment"), ListEditor::tr("At the left"), icon("folder-tree")},
          {QStringLiteral("selection"), ListEditor::tr("Selection size"), ListEditor::tr("At the left"), icon("square-dashed-mouse-pointer")},
          {QStringLiteral("marked"), ListEditor::tr("Marked addresses"), ListEditor::tr("At the left"), icon("highlighter")},
          {QStringLiteral("project"), ListEditor::tr("Project"), ListEditor::tr("At the right"), icon("folder")},
          {QStringLiteral("tasks"), ListEditor::tr("Running tasks"), ListEditor::tr("At the right"), icon("activity")},
          {QStringLiteral("analysis"), ListEditor::tr("Analysis"), ListEditor::tr("At the right"), icon("microscope")},
          {QStringLiteral("language"), ListEditor::tr("Language"), ListEditor::tr("At the right"), icon("file-code")},
          {QStringLiteral("keymap"), ListEditor::tr("Keymap"), ListEditor::tr("At the right"), icon("command")},
          {QStringLiteral("unsaved"), ListEditor::tr("Unsaved changes"), ListEditor::tr("At the right"), icon("save")}};
}

std::vector<ListChoice> location_segments() {
  return {{QStringLiteral("address"), ListEditor::tr("Address"), {}, icon("at-sign")},
          {QStringLiteral("symbol_offset"), ListEditor::tr("Function or label, and the offset"), {}, icon("braces")},
          {QStringLiteral("file_offset"), ListEditor::tr("Memory block and file offset"), {}, icon("file-digit")},
          {QStringLiteral("field"), ListEditor::tr("Field"), {}, icon("columns-3")}};
}

ListEditor::ListEditor(std::vector<ListChoice> choices, Shape shape, std::function<void(const settings::Value&)> commit, QWidget* parent)
    : QWidget(parent), choices_(std::move(choices)), shape_(std::move(shape)), commit_(std::move(commit)) {
  setObjectName(QStringLiteral("ListEditor"));
  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(0, 0, 0, 0);
  v->setSpacing(space(Space::S));
  list_ = new QWidget(this);
  list_->setObjectName(QStringLiteral("ListEditorEntries"));
  list_->setAcceptDrops(true);
  list_->installEventFilter(this);
  rows_ = new QVBoxLayout(list_);
  rows_->setContentsMargins(0, 0, 0, 0);
  rows_->setSpacing(0);
  v->addWidget(list_);
  drop_line_ = new QFrame(list_);
  drop_line_->setObjectName(QStringLiteral("ListEditorDrop"));
  drop_line_->setFixedHeight(2);
  drop_line_->setAutoFillBackground(true);
  QPalette accent = drop_line_->palette();
  accent.setColor(QPalette::Window, tint("ui.accent", palette().color(QPalette::Highlight)));
  drop_line_->setPalette(accent);
  drop_line_->hide();
  auto* foot = new QHBoxLayout;
  foot->setSpacing(space(Space::M));
  auto* adding = new QPushButton(icon("plus"), shape_.add.isEmpty() ? tr("Add…") : shape_.add, this);
  adding->setObjectName(QStringLiteral("ListEditorAdd"));
  adding->setAutoDefault(false);
  connect(adding, &QPushButton::clicked, this, &ListEditor::add);
  foot->addWidget(adding);
  if (shape_.lines) {
    auto* line = new QPushButton(icon("plus"), tr("Add Separator"), this);
    line->setObjectName(QStringLiteral("ListEditorAddLine"));
    line->setAutoDefault(false);
    connect(line, &QPushButton::clicked, this, [this] {
      const QString group = current_ >= 0 && current_ < entries_.size() ? group_of(entries_[current_]) : QString();
      insert(in_group(group, QStringLiteral("-")), current_ >= 0 ? current_ + 1 : -1);
    });
    foot->addWidget(line);
  }
  foot->addStretch(1);
  QLabel* how = text_label(tr("Drag by the grip, or Alt+Up and Alt+Down"), TextRole::Small, this, true);
  how->setWordWrap(false);
  foot->addWidget(how);
  v->addLayout(foot);
}

ListEditor::~ListEditor() = default;

void ListEditor::show_value(const settings::Value& value) {
  QStringList next;
  if (const auto* list = std::get_if<settings::StringList>(&value)) {
    for (const std::string& s : *list) next << QString::fromStdString(s);
  }
  if (next == entries_ && !entry_rows_.empty()) return;
  entries_ = next;
  rebuild();
}

QPushButton* ListEditor::opener(QWidget* parent) {
  toggle_ = new QPushButton(tr("Edit"), parent);
  toggle_->setObjectName(QStringLiteral("ListEditorOpen"));
  toggle_->setAutoDefault(false);
  connect(toggle_, &QPushButton::clicked, this, [this] { set_open(!open_); });
  open_ = false;
  hide();
  return toggle_;
}

void ListEditor::set_open(bool open) {
  if (toggle_ == nullptr || open == open_) return;
  open_ = open;
  setVisible(open);
  toggle_->setText(open ? tr("Done") : tr("Edit"));
  if (open) focus_entry(0);
}

QString ListEditor::title_of(const QString& entry) const {
  const QString id = bare(entry);
  if (id == QLatin1String("-")) return tr("Separator");
  QStringList titles;
  for (const QString& one : id.split(QLatin1Char('|'), Qt::SkipEmptyParts)) {
    const auto it = std::ranges::find(choices_, one, &ListChoice::id);
    if (const QString title = it != choices_.end() ? it->title : one; !titles.contains(title)) titles << title;
  }
  return titles.join(tr(" or "));
}

QString ListEditor::summary() const {
  QStringList titles;
  for (const QString& e : entries_) {
    if (bare(e) != QLatin1String("-")) titles << title_of(e);
  }
  if (titles.isEmpty()) return tr("None");
  if (titles.size() == 1) return titles.front();
  if (titles.size() == 2) return tr("%1 and %2").arg(titles[0], titles[1]);
  if (titles.size() == 3) return tr("%1, %2 and %3").arg(titles[0], titles[1], titles[2]);
  return tr("%1, %2 and %3 more").arg(titles[0], titles[1]).arg(titles.size() - 2);
}

void ListEditor::move(int from, int to) {
  const auto n = static_cast<int>(entries_.size());
  if (from < 0 || from >= n) return;
  to = std::clamp(to, 0, n - 1);
  if (to == from) return;
  // A step across a group's heading puts it in the group, where it is.
  if (std::abs(to - from) == 1 && group_of(entries_[to]) != group_of(entries_[from])) {
    entries_[from] = in_group(group_of(entries_[to]), entries_[from]);
    focus_after_ = from;
  } else {
    entries_.move(from, to);
    focus_after_ = to;
  }
  current_ = focus_after_;
  rebuild();
  commit();
}

void ListEditor::remove(int at) {
  if (at < 0 || at >= entries_.size()) return;
  const QString entry = entries_[at];
  const QString said = bare(entry) == QLatin1String("-") ? tr("Removed a separator") : tr("Removed %1").arg(title_of(entry));
  QWidget* over = window();
  entries_.removeAt(at);
  focus_after_ = std::min<int>(at, static_cast<int>(entries_.size()) - 1);
  current_ = focus_after_;
  Note back;
  // Back into the list as it is by then, not the list as it was.
  back.undo = [self = QPointer<ListEditor>(this), commit = commit_, left = entries_, entry, at]() mutable {
    if (self != nullptr) return self->insert(entry, std::min(at, static_cast<int>(self->entries_.size())));
    left.insert(at, entry);
    commit(stored(left));
  };
  rebuild();
  commit();  // it can make the page again
  notify(over, said, Tone::Neutral, std::move(back));
}

void ListEditor::insert(const QString& entry, int at) {
  if (at < 0 || at > entries_.size()) at = static_cast<int>(entries_.size());
  entries_.insert(at, entry);
  focus_after_ = at;
  current_ = at;
  rebuild();
  commit();
}

void ListEditor::commit() { commit_(stored(entries_)); }

void ListEditor::add() {
  Pick k;
  k.title = (shape_.add.isEmpty() ? tr("Add") : shape_.add).remove(QStringLiteral("…"));
  k.what = shape_.what;
  std::vector<QString> ids;
  for (const ListChoice& c : choices_) {
    if (std::ranges::any_of(entries_, [&c](const QString& e) { return bare(e).split(QLatin1Char('|')).contains(c.id); })) continue;
    k.rows.push_back({c.title, c.category, c.id});
    ids.push_back(c.id);
  }
  const std::optional<int> picked = pick(this, k);
  if (!picked || *picked < 0 || *picked >= static_cast<int>(ids.size())) return;
  const QString group = current_ >= 0 && current_ < entries_.size() ? group_of(entries_[current_]) : QString();
  insert(in_group(group, ids[static_cast<std::size_t>(*picked)]), current_ >= 0 ? current_ + 1 : -1);
}

void ListEditor::focus_entry(int at) {
  if (at < 0 || at >= static_cast<int>(entry_rows_.size())) return;
  entry_rows_[static_cast<std::size_t>(at)]->setFocus(Qt::OtherFocusReason);
}

int ListEditor::drop_index(int y) const {
  for (std::size_t k = 0; k < entry_rows_.size(); ++k) {
    if (y < entry_rows_[k]->geometry().center().y()) return static_cast<int>(k);
  }
  return static_cast<int>(entry_rows_.size());
}

void ListEditor::rebuild() {
  InPlace in_place(this, "index");
  if (focus_after_ >= 0) in_place.go_to(std::exchange(focus_after_, -1));
  // Gone at once, deleted later: the key or button that asked for this may be on one.
  while (QLayoutItem* item = rows_->takeAt(0)) {
    if (QWidget* w = item->widget()) {
      w->hide();
      w->removeEventFilter(this);
      w->deleteLater();
    }
    delete item;
  }
  entry_rows_.clear();
  headings_.clear();
  const bool grouped = shape_.groups && std::ranges::any_of(entries_, [](const QString& e) { return !group_of(e).isEmpty(); });
  const int px = icon_px(IconSize::Row);
  const bool icons = std::ranges::any_of(choices_, [](const ListChoice& c) { return !c.icon.isNull(); });
  for (int i = 0; i < entries_.size(); ++i) {
    const QString& entry = entries_[i];
    const QString group = group_of(entry);
    if (grouped && (i == 0 || group != group_of(entries_[i - 1]))) {
      const QString words = group.isEmpty()                       ? tr("In the menu")
                            : group == QLatin1String("Quick")     ? tr("Quick: icons on top")
                            : group == QLatin1String("More")      ? tr("Under More")
                                                                  : tr("%1 ▸").arg(group);
      QLabel* heading = text_label(words, TextRole::Small, list_, true);
      heading->setObjectName(QStringLiteral("ListEditorHeading"));
      heading->setContentsMargins(0, i == 0 ? 0 : space(Space::S), 0, space(Space::XS));
      rows_->addWidget(heading);
      headings_.emplace_back(heading, i);
    }
    auto* row = new QWidget(list_);
    row->setObjectName(QStringLiteral("ListEntry"));
    row->setProperty("entry", entry);
    row->setProperty("index", i);
    row->setAttribute(Qt::WA_StyledBackground);
    row->setFocusPolicy(Qt::StrongFocus);
    row->installEventFilter(this);
    auto* h = new QHBoxLayout(row);
    h->setContentsMargins(grouped && !group.isEmpty() ? space(Space::L) : 0, space(Space::XS), 0, space(Space::XS));
    h->setSpacing(space(Space::S));
    auto* grip = new QLabel(row);
    grip->setObjectName(QStringLiteral("ListEntryGrip"));
    set_label_icon(grip, "grip-vertical", px, "ui.secondary_text");
    grip->setCursor(Qt::OpenHandCursor);
    grip->setProperty("index", i);
    grip->setToolTip(tr("Drag to move"));
    grip->installEventFilter(this);
    h->addWidget(grip);
    const QString id = bare(entry);
    if (id == QLatin1String("-")) {
      auto* line = new QFrame(row);
      line->setObjectName(QStringLiteral("ListEntryLine"));
      line->setFrameShape(QFrame::NoFrame);
      line->setFixedHeight(1);
      h->addWidget(line, 1, Qt::AlignVCenter);
    } else {
      const QStringList ids = id.split(QLatin1Char('|'), Qt::SkipEmptyParts);
      const auto it = std::ranges::find(choices_, ids.value(0), &ListChoice::id);
      const bool known = std::ranges::all_of(ids, [this](const QString& one) { return std::ranges::find(choices_, one, &ListChoice::id) != choices_.end(); });
      // Its icon, where the choices have them; a warning for what isn't one.
      if (!known || icons) {
        auto* mark = new QLabel(row);
        mark->setFixedWidth(px);
        if (!known) {
          set_label_icon(mark, "triangle-alert", px, "ui.warning");
        } else if (it != choices_.end() && !it->icon.isNull()) {
          set_label_icon(mark, it->icon, px);
        }
        h->addWidget(mark);
      }
      auto* title = new QLabel(title_of(entry), row);
      title->setObjectName(QStringLiteral("ListEntryTitle"));
      h->addWidget(title);
      row->setToolTip(!known           ? tr("Geryon has nothing called %1 here, so it's skipped").arg(id)
                      : ids.size() > 1 ? tr("The first of these the view has: %1").arg(ids.join(QStringLiteral(", ")))
                                       : id);
      h->addStretch(1);
    }
    auto* remove = new QToolButton(row);
    remove->setObjectName(QStringLiteral("ListEntryRemove"));
    remove->setIcon(icon("x"));
    remove->setAutoRaise(true);
    remove->setFocusPolicy(Qt::NoFocus);
    remove->setToolTip(tr("Take it away"));
    connect(remove, &QToolButton::clicked, this, [this, i] { this->remove(i); });
    h->addWidget(remove);
    rows_->addWidget(row);
    entry_rows_.push_back(row);
  }
  if (entries_.isEmpty()) {
    QLabel* none = text_label(tr("None"), TextRole::Small, list_, true);
    rows_->addWidget(none);
  }
}

bool ListEditor::eventFilter(QObject* watched, QEvent* event) {
  auto* w = qobject_cast<QWidget*>(watched);
  // A row: the keys that move and take away; where Add puts one.
  if (w != nullptr && w->objectName() == QLatin1String("ListEntry")) {
    const int at = w->property("index").toInt();
    if (event->type() == QEvent::FocusIn) current_ = at;
    if (event->type() == QEvent::KeyPress) {
      const auto* key = static_cast<QKeyEvent*>(event);
      const bool alt = key->modifiers() == Qt::AltModifier;
      if (alt && key->key() == Qt::Key_Up) {
        move(at, at - 1);
        return true;
      }
      if (alt && key->key() == Qt::Key_Down) {
        move(at, at + 1);
        return true;
      }
      if (key->modifiers() == Qt::NoModifier && key->key() == Qt::Key_Delete) {
        remove(at);
        return true;
      }
      if (key->modifiers() == Qt::NoModifier && (key->key() == Qt::Key_Up || key->key() == Qt::Key_Down)) {
        focus_entry(at + (key->key() == Qt::Key_Up ? -1 : 1));
        return true;
      }
    }
    return false;
  }
  // The grip: a drag.
  if (w != nullptr && w->objectName() == QLatin1String("ListEntryGrip") && event->type() == QEvent::MouseButtonPress &&
      static_cast<QMouseEvent*>(event)->button() == Qt::LeftButton) {
    const int at = w->property("index").toInt();
    auto* mime = new QMimeData;
    mime->setData(QString::fromLatin1(kEntryMime), QByteArray::number(at));
    auto* drag = new QDrag(w);
    drag->setMimeData(mime);
    if (at >= 0 && at < static_cast<int>(entry_rows_.size())) drag->setPixmap(entry_rows_[static_cast<std::size_t>(at)]->grab());
    drag->exec(Qt::MoveAction);
    return true;
  }
  // The entries: where a drag would put it, and the drop.
  if (watched == list_) {
    const auto ours = [this](const QDropEvent* e) {
      const auto* from = qobject_cast<const QWidget*>(e->source());
      return e->mimeData()->hasFormat(QString::fromLatin1(kEntryMime)) && from != nullptr && isAncestorOf(from);
    };
    switch (event->type()) {
      case QEvent::DragEnter:
      case QEvent::DragMove: {
        auto* e = static_cast<QDropEvent*>(event);
        if (!ours(e)) return false;
        e->acceptProposedAction();
        const int k = drop_index(e->position().toPoint().y());
        const int y = k < static_cast<int>(entry_rows_.size()) ? entry_rows_[static_cast<std::size_t>(k)]->geometry().top()
                                                               : (entry_rows_.empty() ? 0 : entry_rows_.back()->geometry().bottom());
        drop_line_->setGeometry(0, std::max(0, y - 1), list_->width(), 2);
        drop_line_->raise();
        drop_line_->show();
        return true;
      }
      case QEvent::DragLeave:
        drop_line_->hide();
        return true;
      case QEvent::Drop: {
        auto* e = static_cast<QDropEvent*>(event);
        drop_line_->hide();
        if (!ours(e)) return false;
        e->acceptProposedAction();
        const int from = e->mimeData()->data(QString::fromLatin1(kEntryMime)).toInt();
        const int y = e->position().toPoint().y();
        int k = drop_index(y);
        const auto n = static_cast<int>(entries_.size());
        // Its group: the one it lands in, by the heading above it.
        QString group;
        if (k > 0 && k < n && group_of(entries_[k - 1]) != group_of(entries_[k])) {
          const auto h = std::ranges::find(headings_, k, &std::pair<QWidget*, int>::second);
          group = h != headings_.end() && y > h->first->geometry().center().y() ? group_of(entries_[k]) : group_of(entries_[k - 1]);
        } else if (k >= n) {
          group = n > 0 ? group_of(entries_[n - 1]) : QString();
        } else {
          group = group_of(entries_[k]);
        }
        if (from < 0 || from >= n) return true;
        QString entry = shape_.groups ? in_group(group, entries_[from]) : entries_[from];
        entries_.removeAt(from);
        if (k > from) --k;
        entries_.insert(std::clamp(k, 0, static_cast<int>(entries_.size())), entry);
        focus_after_ = std::clamp(k, 0, static_cast<int>(entries_.size()) - 1);
        current_ = focus_after_;
        // After the drag has let go of the grip it started from.
        QTimer::singleShot(0, this, [this] {
          rebuild();
          commit();
        });
        return true;
      }
      default:
        break;
    }
  }
  return QWidget::eventFilter(watched, event);
}

}  // namespace geryon::ui::settings_window
