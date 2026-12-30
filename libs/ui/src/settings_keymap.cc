#include "settings_keymap.hh"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QDesktopServices>
#include <QFocusEvent>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPainter>
#include <QPushButton>
#include <QScrollArea>
#include <QStandardItemModel>
#include <QTimer>
#include <QTreeView>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <filesystem>
#include <optional>
#include <ranges>

#include "geryon/ui/item_menu.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/keymap_manager.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/keymap.hh"
#include "icon_label.hh"

namespace geryon::ui::settings_window {

namespace {

enum : int {
  IdRole = Qt::UserRole + 0x600,  ///< QString: the command's id, on each of its row's cells
  KeysRole,                       ///< QStringList: its keys, in portable text
  ConflictRole,                   ///< bool: a key of it is another's where it works too
  CategoryRole,                   ///< QString: on a category's row
  CountRole,                      ///< QString: how many commands it has, or shows of them
};

enum Column : int { kCommand, kKeys, kWhere, kFrom, kReset, kColumns };
/// The room a command's name keeps, in characters, before the other columns give way.
constexpr int kNameRoom = 28;

QColor tint(std::string_view name, const QColor& fallback) {
  if (const ThemeManager* t = ThemeManager::instance()) {
    if (const QColor c = t->color(name); c.isValid()) return c;
  }
  return fallback;
}

/// Key caps' font for a view's font: small, without a label's capitals.
QFont caps_font(const QFont& base) {
  QFont f = role_font(TextRole::Small, base);
  f.setCapitalization(QFont::MixedCase);
  f.setLetterSpacing(QFont::PercentageSpacing, 100);
  return f;
}

QString native(const QString& portable) { return QKeySequence(portable, QKeySequence::PortableText).toString(QKeySequence::NativeText); }

bool same_keys(const QString& a, const QString& b) {
  return QKeySequence(a, QKeySequence::PortableText) == QKeySequence(b, QKeySequence::PortableText);
}

std::vector<std::string> to_std(const QStringList& keys) {
  std::vector<std::string> out;
  for (const QString& k : keys) out.push_back(k.toStdString());
  return out;
}

/// A command's name in a sentence: without the "…" that says it asks something first.
QString in_words(QString title) {
  while (title.endsWith(QChar(0x2026)) || title.endsWith(QLatin1Char('.'))) title.chop(1);
  return title;
}

/// Where a command works: the name of the view or panel it belongs to, its category without one.
QString place_of(const QObject* scope, const QString& category) {
  for (const QObject* o = scope; o != nullptr; o = o->parent()) {
    if (const QString name = o->property("command_place").toString(); !name.isEmpty()) return name;
  }
  return category;
}

/// Draws a command's id after its title, a category's count after its name, and keys as key caps
/// with "or" between.
class KeysDelegate final : public RowDelegate {
 public:
  KeysDelegate(QAbstractItemView* view, QFont code) : RowDelegate(view), code_(std::move(code)) {}

  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    RowDelegate::paint(p, option, index);
    if (!index.parent().isValid()) {
      if (index.column() != kCommand) return;
      const QFont f = role_font(TextRole::Small, option.font);
      const QRect text = text_rect(option, index);
      const int x = text.right() + 1 + space(Space::S);
      p->save();
      p->setFont(f);
      p->setPen(tint("ui.secondary_text", option.palette.color(QPalette::PlaceholderText)));
      p->drawText(QRect(x, option.rect.top(), option.rect.right() - x, option.rect.height()), Qt::AlignLeft | Qt::AlignVCenter, index.data(CountRole).toString());
      p->restore();
      return;
    }
    const QColor faint = tint("ui.placeholder_text", option.palette.color(QPalette::PlaceholderText));
    const QRect text = text_rect(option, index);
    if (index.column() == kCommand) {
      QFont f = code_;
      f.setPointSizeF(option.font.pointSizeF() * 0.92);  // lint:allow(raw-size): the code type a step under the row's
      const int x = text.right() + 1 + space(Space::S);
      const QRect room(x, option.rect.top(), option.rect.right() - space(Space::S) - x, option.rect.height());
      if (room.width() < space(Space::XL)) return;
      p->save();
      p->setFont(f);
      p->setPen(faint);
      // An id's end tells it from the next; a cut one loses its front.
      p->drawText(room, Qt::AlignLeft | Qt::AlignVCenter, QFontMetrics(f).elidedText(index.data(IdRole).toString(), Qt::ElideLeft, room.width()));
      p->restore();
    } else if (index.column() == kKeys) {
      const QStringList keys = index.data(KeysRole).toStringList();
      const QFont small = caps_font(option.font);
      const QFontMetrics fm(small);
      const double h = fm.height() + 6;
      const double top = option.rect.center().y() - h / 2 + 0.5;
      const QColor face = tint("ui.raised", option.palette.color(QPalette::Button));
      const QColor edge = tint("ui.control_border", option.palette.color(QPalette::Mid));
      const QColor ink = tint("ui.status_text", option.palette.color(QPalette::Text));
      double x = text.left();
      p->save();
      for (qsizetype i = 0; i < keys.size(); ++i) {
        if (i > 0) {
          const QString word = QObject::tr("or");
          p->setFont(option.font);
          p->setPen(faint);
          const int w = QFontMetrics(option.font).horizontalAdvance(word);
          x += space(Space::S);
          p->drawText(QRectF(x, option.rect.top(), w, option.rect.height()), Qt::AlignCenter, word);
          x += w + space(Space::S);
        }
        const QStringList caps = KeyCaps::caps(QKeySequence(keys[i], QKeySequence::PortableText));
        paint_key_caps(*p, QPointF(x, top), h, caps, small, face, edge, ink);
        x += key_caps_size(caps, small).width();
      }
      if (index.data(ConflictRole).toBool()) {
        const int s = icon_px(IconSize::Row);
        icon("triangle-alert", "ui.warning").paint(p, QRect(static_cast<int>(x) + space(Space::S), option.rect.center().y() - s / 2, s, s));
      }
      p->restore();
    }
  }

 private:
  QFont code_;
};

/// The note under the table: a key's other command, tinted as a warning or as news.
class NoteFrame final : public QFrame {
 public:
  NoteFrame(bool warning, QWidget* parent) : QFrame(parent), warning_(warning) {
    setObjectName(QStringLiteral("KeymapNote"));
    setProperty("warning", warning);
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QColor panel = tint("ui.panel", palette().color(QPalette::Base));
    const QColor tone = tint(warning_ ? "ui.warning" : "ui.accent", palette().color(QPalette::Highlight));
    p.setPen(QPen(blend(tone, panel, 0.45), 1));
    p.setBrush(blend(tone, panel, 0.10));
    const double r = current_radii().card;
    p.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
  }

 private:
  bool warning_;
};

}  // namespace

// --- KeyRecorder ------------------------------------------------------------------------------

KeyRecorder::KeyRecorder(int steps, QWidget* parent) : QWidget(parent), steps_(std::clamp(steps, 1, 4)) {
  setObjectName(QStringLiteral("KeyRecorder"));
  setFocusPolicy(Qt::StrongFocus);
  setAttribute(Qt::WA_InputMethodEnabled, false);
  setAccessibleName(tr("Press keys"));
  pause_ = new QTimer(this);
  pause_->setSingleShot(true);
  pause_->setInterval(1000);
  connect(pause_, &QTimer::timeout, this, &KeyRecorder::finish);
}

bool KeyRecorder::event(QEvent* event) {
  // Every key is the one being recorded: the window's shortcuts and Tab don't take it.
  if (event->type() == QEvent::ShortcutOverride) {
    event->accept();
    return true;
  }
  if (event->type() == QEvent::KeyPress) {
    keyPressEvent(static_cast<QKeyEvent*>(event));
    return true;
  }
  return QWidget::event(event);
}

void KeyRecorder::keyPressEvent(QKeyEvent* event) {
  event->accept();
  if (done_) return;
  int key = event->key();
  if (key == 0 || key == Qt::Key_unknown || key == Qt::Key_Control || key == Qt::Key_Shift || key == Qt::Key_Alt || key == Qt::Key_Meta ||
      key == Qt::Key_AltGr) {
    return;  // a modifier alone: the key with it is to come
  }
  Qt::KeyboardModifiers mods = event->modifiers() & (Qt::ShiftModifier | Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier);
  // Escape cancels, whatever's been pressed; Enter keeps what has.
  if (key == Qt::Key_Escape && mods == Qt::NoModifier) {
    done_ = true;
    pause_->stop();
    Q_EMIT cancelled();
    return;
  }
  if (!keys_.isEmpty() && (key == Qt::Key_Return || key == Qt::Key_Enter) && (mods & ~Qt::KeypadModifier) == Qt::NoModifier) return finish();
  if (key == Qt::Key_Backtab) {
    key = Qt::Key_Tab;
    mods |= Qt::ShiftModifier;
  }
  keys_ << QKeyCombination(mods, static_cast<Qt::Key>(key));
  update();
  if (keys_.size() >= steps_) {
    finish();
  } else {
    pause_->start();
  }
}

void KeyRecorder::focusOutEvent(QFocusEvent* event) {
  QWidget::focusOutEvent(event);
  if (done_) return;
  if (!keys_.isEmpty()) return finish();
  done_ = true;
  Q_EMIT cancelled();
}

void KeyRecorder::finish() {
  if (done_) return;
  done_ = true;
  pause_->stop();
  if (keys_.isEmpty()) {
    Q_EMIT cancelled();
    return;
  }
  QKeySequence keys(keys_.value(0), keys_.value(1, QKeyCombination::fromCombined(0)), keys_.value(2, QKeyCombination::fromCombined(0)),
                    keys_.value(3, QKeyCombination::fromCombined(0)));
  Q_EMIT recorded(keys);
}

QSize KeyRecorder::sizeHint() const {
  const QFontMetrics fm(font());
  return {fm.horizontalAdvance(tr("Press keys…")) + 120, fm.height() + 12};
}

void KeyRecorder::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  const QRectF box = QRectF(rect()).adjusted(1, 1, -1, -1);
  const double r = current_radii().control;
  p.setPen(QPen(tint("ui.focus_border", palette().color(QPalette::Highlight)), 2));
  p.setBrush(tint("ui.panel", palette().color(QPalette::Base)));
  p.drawRoundedRect(box, r, r);
  const int s = icon_px(IconSize::Row);
  const int pad = space(Space::S);
  icon("keyboard").paint(&p, QRect(static_cast<int>(box.left()) + pad, static_cast<int>(box.center().y()) - s / 2, s, s));
  const QFont small = caps_font(font());
  const QFontMetrics fm(small);
  const double h = fm.height() + 6;
  const QColor face = tint("ui.raised", palette().color(QPalette::Button));
  const QColor edge = tint("ui.control_border", palette().color(QPalette::Mid));
  const QColor ink = tint("ui.status_text", palette().color(QPalette::Text));
  double x = box.left() + pad + s + pad;
  // The keys so far, or what to do.
  if (keys_.isEmpty()) {
    p.setPen(tint("ui.text", palette().color(QPalette::Text)));
    p.setFont(font());
    p.drawText(QRectF(x, box.top(), box.width() - x, box.height()), Qt::AlignLeft | Qt::AlignVCenter, tr("Press keys…"));
  } else {
    QKeySequence so_far(keys_.value(0), keys_.value(1, QKeyCombination::fromCombined(0)));
    const QStringList caps = KeyCaps::caps(so_far);
    paint_key_caps(p, QPointF(x, box.center().y() - h / 2), h, caps, small, face, edge, ink);
    // A second key may follow; these don't.
    const double after = x + key_caps_size(caps, small).width() + pad;
    const QString rest = tr("Enter keeps · Esc cancels");
    if (after + fm.horizontalAdvance(rest) + pad <= box.right()) {
      p.setPen(tint("ui.placeholder_text", palette().color(QPalette::PlaceholderText)));
      p.setFont(small);
      p.drawText(QRectF(after, box.top(), box.right() - pad - after, box.height()), Qt::AlignRight | Qt::AlignVCenter, rest);
    }
  }
  // Escape, to cancel, at the right.
  const QStringList esc{QKeySequence(Qt::Key_Escape).toString(QKeySequence::NativeText)};  // lint:allow(raw-keys): the recorder's own cancel key, shown
  const double w = key_caps_size(esc, small).width();
  if (keys_.isEmpty()) paint_key_caps(p, QPointF(box.right() - pad - w, box.center().y() - h / 2), h, esc, small, face, edge, ink);
}

// --- KeymapPage -------------------------------------------------------------------------------

KeymapPage::KeymapPage(CommandRegistry& commands, KeymapManager& keymaps, bool editable, QFont code, QWidget* parent)
    : QWidget(parent), commands_(commands), keymaps_(keymaps), editable_(editable) {
  setObjectName(QStringLiteral("KeymapPage"));
  gather();
  layout_ = new QVBoxLayout(this);
  layout_->setContentsMargins(0, 0, 0, 0);
  layout_->setSpacing(space(Space::M));

  // Search and find by key; then the chips and the file, on as many lines as they need.
  bar_ = new QHBoxLayout;
  bar_->setSpacing(space(Space::S));
  search_ = new QLineEdit(this);
  search_->setObjectName(QStringLiteral("KeymapSearch"));
  search_->setPlaceholderText(tr("Search %1 commands").arg(number_text(command_count())));
  search_->addAction(icon("search"), QLineEdit::LeadingPosition);
  search_->setClearButtonEnabled(true);
  search_->setMinimumWidth(240);
  connect(search_, &QLineEdit::textEdited, this, [this](const QString& text) { set_search(text); });
  connect(search_, &QLineEdit::textChanged, this, [this](const QString& text) {
    if (text.isEmpty() && !search_text_.isEmpty()) set_search({});  // the clear button
  });
  bar_->addWidget(search_);
  by_key_button_ = new QPushButton(icon("keyboard"), tr("Find by Key"), this);
  by_key_button_->setObjectName(QStringLiteral("KeymapFindKey"));
  by_key_button_->setAutoDefault(false);
  by_key_button_->setToolTip(tr("Press a key to see what it does"));
  connect(by_key_button_, &QPushButton::clicked, this, &KeymapPage::find_by_key);
  bar_->addWidget(by_key_button_);
  bar_->addStretch(1);
  layout_->addLayout(bar_);
  auto* second = new QWidget(this);
  QLayout* flow = flow_layout(second);
  const std::vector<std::tuple<QString, std::string_view, QString>> chips = {{QStringLiteral("changed"), "pencil", tr("Changed")},
                                                                             {QStringLiteral("conflicts"), "triangle-alert", tr("Conflicts")},
                                                                             {QStringLiteral("unbound"), "", tr("Unbound")}};
  for (const auto& [kind, glyph, words] : chips) {
    auto* chip = new QPushButton(second);
    chip->setObjectName(QStringLiteral("SettingsFilter"));
    chip->setProperty("kind", kind);
    chip->setProperty("words", words);
    chip->setCheckable(true);
    chip->setAutoDefault(false);
    chip->setCursor(Qt::PointingHandCursor);
    if (!glyph.empty()) chip->setIcon(icon(glyph, "ui.icon", "ui.accent_text"));
    connect(chip, &QPushButton::clicked, this, [this, kind](bool on) { set_filter(on ? kind : QString()); });
    chips_[kind] = chip;
    flow->addWidget(chip);
  }
  auto* file = new QPushButton(tr("Open keybindings.toml"), second);
  file->setObjectName(QStringLiteral("KeymapOpenFile"));
  file->setProperty("link", true);
  file->setAutoDefault(false);
  file->setCursor(Qt::PointingHandCursor);
  file->setToolTip(QString::fromStdString(keymaps_.user_bindings_file().string()));
  connect(file, &QPushButton::clicked, this, [this] {
    std::error_code ec;
    if (!std::filesystem::exists(keymaps_.user_bindings_file(), ec)) (void)keymaps_.set_user_bindings({});
    QDesktopServices::openUrl(QUrl::fromLocalFile(QString::fromStdString(keymaps_.user_bindings_file().string())));
  });
  flow->addWidget(file);
  if (editable_) {
    auto* ghidra = new QPushButton(tr("Import Ghidra's keys…"), second);
    ghidra->setObjectName(QStringLiteral("KeymapImportGhidra"));
    ghidra->setProperty("link", true);
    ghidra->setAutoDefault(false);
    ghidra->setCursor(Qt::PointingHandCursor);
    ghidra->setToolTip(tr("The keys you changed in Ghidra, from its Key Bindings export (.kbxml)"));
    connect(ghidra, &QPushButton::clicked, this, &KeymapPage::import_ghidra);
    flow->addWidget(ghidra);
  }
  layout_->addWidget(second);

  // The table: as tall as its rows, so the page scrolls, not it.
  model_ = new QStandardItemModel(0, kColumns, this);
  model_->setHorizontalHeaderLabels({tr("Command"), tr("Keys"), tr("Where"), tr("From"), QString()});
  auto* card = new QWidget(this);
  card->setObjectName(QStringLiteral("KeymapCard"));
  card->setAttribute(Qt::WA_StyledBackground);
  auto* in_card = new QVBoxLayout(card);
  in_card->setContentsMargins(space(Space::M), space(Space::XS), space(Space::M), space(Space::XS));
  in_card->setSpacing(0);
  view_ = new QTreeView(card);
  view_->setObjectName(QStringLiteral("KeymapTable"));
  view_->setFrameShape(QFrame::NoFrame);
  view_->setModel(model_);
  view_->setUniformRowHeights(true);
  view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  view_->setSelectionMode(QAbstractItemView::SingleSelection);
  view_->setSelectionBehavior(QAbstractItemView::SelectRows);
  view_->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  view_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  view_->setContextMenuPolicy(Qt::CustomContextMenu);
  view_->setExpandsOnDoubleClick(true);
  view_->setAllColumnsShowFocus(true);
  use_row_design(view_, new KeysDelegate(view_, std::move(code)));
  QHeaderView* header = view_->header();
  header->setStretchLastSection(false);
  header->setSectionResizeMode(kCommand, QHeaderView::Stretch);
  header->setSectionResizeMode(kReset, QHeaderView::Fixed);
  view_->installEventFilter(this);
  connect(view_, &QTreeView::expanded, this, [this](const QModelIndex& index) {
    if (!arranging_) open_.insert(index.data(CategoryRole).toString());
    fit();
  });
  connect(view_, &QTreeView::collapsed, this, [this](const QModelIndex& index) {
    if (!arranging_) open_.erase(index.data(CategoryRole).toString());
    fit();
  });
  connect(view_, &QTreeView::doubleClicked, this, [this](const QModelIndex& index) {
    if (index.parent().isValid() && index.column() != kReset) record(index.data(IdRole).toString());
  });
  connect(view_, &QTreeView::clicked, this, [this](const QModelIndex& index) {
    if (index.parent().isValid() && index.column() == kReset && editable_) {
      if (const Command* c = find(index.data(IdRole).toString()); c != nullptr && c->mine) reset(c->id);
    }
  });
  connect(view_, &QTreeView::customContextMenuRequested, this, [this](QPoint at) {
    const QModelIndex index = view_->indexAt(at);
    if (index.isValid() && index.parent().isValid()) row_menu(index, view_->viewport()->mapToGlobal(at));
  });
  connect(view_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this](const QModelIndex& index) {
    if (!arranging_) scroll_to(index);
  });
  connect(header, &QHeaderView::sectionResized, this, &KeymapPage::place_recorder);
  in_card->addWidget(view_);
  none_ = new QLabel(card);
  none_->setObjectName(QStringLiteral("KeymapNone"));
  none_->setTextFormat(Qt::PlainText);
  none_->setProperty("quiet", true);
  none_->setContentsMargins(space(Space::S), space(Space::S), space(Space::S), space(Space::S));
  none_->hide();
  in_card->addWidget(none_);
  layout_->addWidget(card);
  connect(&keymaps_, &KeymapManager::reloaded, this, &KeymapPage::rebuild);
  rebuild();
}

KeymapPage::~KeymapPage() = default;

QString KeymapPage::preset_name() const {
  const Keymap* k = keymaps_.preset();
  return k != nullptr ? QString::fromStdString(k->name()) : QString();
}

void KeymapPage::gather() {
  list_.clear();
  std::set<std::string, std::less<>> mine;
  for (const auto& [id, keys] : keymaps_.user_bindings()) mine.insert(std::string(current_command_id(id)));
  const auto scope_of = [](const QAction* a) -> const QObject* { return a->shortcutContext() == Qt::WindowShortcut ? nullptr : a->parent(); };
  // Keys used more than once where they work: the same scope. A panel's own key and a
  // window-wide one don't meet: the panel's wins while it has the focus.
  std::map<std::pair<QString, const QObject*>, int> uses;
  for (QAction* a : commands_.actions()) {
    for (const QKeySequence& k : a->shortcuts()) ++uses[{k.toString(QKeySequence::PortableText), scope_of(a)}];
  }
  for (QAction* a : commands_.actions()) {
    Command c;
    c.id = CommandRegistry::id_of(a);
    c.title = a->text().remove(QLatin1Char('&'));
    c.category = CommandRegistry::category_of(a);
    if (c.category.isEmpty()) c.category = tr("Other");
    c.scope = scope_of(a);
    c.where = c.scope != nullptr ? place_of(c.scope, c.category) : tr("Everywhere");
    for (const QKeySequence& k : a->shortcuts()) {
      const QString text = k.toString(QKeySequence::PortableText);
      c.keys << text;
      c.conflict = c.conflict || uses[{text, c.scope}] > 1;
    }
    c.mine = mine.contains(c.id.toStdString());
    list_.push_back(std::move(c));
  }
}

const KeymapPage::Command* KeymapPage::find(const QString& id) const {
  auto it = std::ranges::find(list_, id, &Command::id);
  return it != list_.end() ? &*it : nullptr;
}

QModelIndex KeymapPage::index_of(const QString& id, int column) const {
  for (int r = 0; r < model_->rowCount(); ++r) {
    const QModelIndex head = model_->index(r, 0);
    for (int c = 0; c < model_->rowCount(head); ++c) {
      const QModelIndex at = model_->index(c, column, head);
      if (at.data(IdRole).toString() == id) return at;
    }
  }
  return {};
}

void KeymapPage::rebuild() {
  const QString current = view_->currentIndex().data(IdRole).toString();
  gather();
  arranging_ = true;
  model_->removeRows(0, model_->rowCount());
  std::map<QString, std::vector<const Command*>> by_category;
  for (const Command& c : list_) by_category[c.category].push_back(&c);
  const QColor accent = tint("ui.accent", palette().color(QPalette::Highlight));
  const QColor secondary = tint("ui.secondary_text", palette().color(QPalette::PlaceholderText));
  const QString preset = preset_name();
  const QFont strong = role_font(TextRole::Strong, view_->font());
  for (auto& [category, commands] : by_category) {
    std::ranges::sort(commands, [](const Command* a, const Command* b) { return QString::localeAwareCompare(a->title, b->title) < 0; });
    QList<QStandardItem*> head;
    for (int c = 0; c < kColumns; ++c) head << new QStandardItem;
    head[kCommand]->setText(category);
    head[kCommand]->setData(category, CategoryRole);
    head[kCommand]->setData(strong, Qt::FontRole);
    for (const Command* c : commands) {
      QList<QStandardItem*> row;
      for (int k = 0; k < kColumns; ++k) {
        auto* item = new QStandardItem;
        item->setData(c->id, IdRole);
        row << item;
      }
      row[kCommand]->setText(c->title);
      row[kCommand]->setData(c->mine, CursorRole);  // yours: the accent bar
      row[kCommand]->setToolTip(c->id);
      QStringList shown;
      for (const QString& k : c->keys) shown << native(k);
      row[kKeys]->setData(c->keys, KeysRole);
      row[kKeys]->setData(c->conflict, ConflictRole);
      row[kKeys]->setData(shown.join(tr(" or ")), Qt::AccessibleTextRole);
      row[kKeys]->setToolTip(c->conflict ? tr("Another command has this key where this one works") : editable_ ? tr("Double-click to record keys") : QString());
      row[kWhere]->setText(c->where);
      if (c->mine) {
        row[kFrom]->setText(tr("You"));
        row[kFrom]->setData(accent, Qt::ForegroundRole);
        if (editable_) {
          row[kReset]->setIcon(icon("rotate-ccw"));
          row[kReset]->setToolTip(preset.isEmpty() ? tr("Reset") : tr("Use %1's keys").arg(preset));
        }
      } else if (!c->keys.isEmpty()) {
        row[kFrom]->setText(preset);
        row[kFrom]->setData(secondary, Qt::ForegroundRole);
      }
      head[kCommand]->appendRow(row);
    }
    model_->appendRow(head);
  }
  apply_filter();
  update_chips();
  // The row it was on again, the page where it is.
  arranging_ = true;
  if (!current.isEmpty()) {
    if (const QModelIndex at = index_of(current, kCommand); at.isValid()) view_->setCurrentIndex(at);
  }
  arranging_ = false;
}

bool KeymapPage::matches(const Command& c) const {
  if (filter_ == QLatin1String("changed") && !c.mine) return false;
  if (filter_ == QLatin1String("conflicts") && !c.conflict) return false;
  if (filter_ == QLatin1String("unbound") && !c.keys.isEmpty()) return false;
  if (search_text_.isEmpty()) return true;
  if (by_key_) {
    const QKeySequence wanted(search_text_, QKeySequence::NativeText);
    return std::ranges::any_of(c.keys, [&wanted](const QString& k) {
      const QKeySequence have(k, QKeySequence::PortableText);
      // The key itself, or a chord it starts.
      return have == wanted || (wanted.count() == 1 && have.count() > 1 && have[0] == wanted[0]);
    });
  }
  QString hay = c.title + QLatin1Char(' ') + c.id + QLatin1Char(' ') + c.category + QLatin1Char(' ') + c.where;
  for (const QString& k : c.keys) hay += QLatin1Char(' ') + native(k) + QLatin1Char(' ') + k;
  const QStringList words = search_text_.split(QLatin1Char(' '), Qt::SkipEmptyParts);
  return std::ranges::all_of(words, [&hay](const QString& w) { return hay.contains(w, Qt::CaseInsensitive); });
}

void KeymapPage::apply_filter() {
  const bool narrowed = !filter_.isEmpty() || !search_text_.isEmpty();
  arranging_ = true;
  for (int r = 0; r < model_->rowCount(); ++r) {
    const QModelIndex head = model_->index(r, 0);
    int shown = 0;
    for (int c = 0; c < model_->rowCount(head); ++c) {
      const Command* command = find(model_->index(c, 0, head).data(IdRole).toString());
      const bool keep = command != nullptr && matches(*command);
      view_->setRowHidden(c, head, !keep);
      shown += keep ? 1 : 0;
    }
    view_->setRowHidden(r, QModelIndex(), shown == 0);
    const QString all = number_text(model_->rowCount(head));
    const QString count = narrowed ? tr("%1 of %2").arg(number_text(shown), all) : all;
    model_->setData(head, count, CountRole);
    model_->setData(head, tr("%1, %2").arg(head.data(CategoryRole).toString(), count), Qt::AccessibleTextRole);
    // What a search or a chip finds is shown open; otherwise as it was left.
    view_->setExpanded(head, narrowed ? shown > 0 : open_.contains(head.data(CategoryRole).toString()));
  }
  arranging_ = false;
  fit();
}

void KeymapPage::fit_columns() {
  const QFontMetrics fm(view_->font());
  const int round = 2 * space(Space::L);
  const std::array<std::pair<int, int>, 3> wanted = {{{kKeys, fm.horizontalAdvance(QStringLiteral("Ctrl+Shift+F12 or Ctrl+Alt+W")) + round},
                                                      {kWhere, fm.horizontalAdvance(QStringLiteral("Function Graph Tab")) + round},
                                                      {kFrom, fm.horizontalAdvance(QStringLiteral("Binary Ninja")) + round}}};
  const int reset = icon_px(IconSize::Row) + 2 * space(Space::M);
  int all = fm.averageCharWidth() * kNameRoom;
  for (const auto& [column, width] : wanted) all += width;
  // Where there's less room than that they all give way alike, the reset never.
  const double share = std::clamp(double(view_->width() - reset) / all, 0.0, 1.0);
  for (const auto& [column, width] : wanted) view_->header()->resizeSection(column, static_cast<int>(width * share));
  view_->header()->resizeSection(kReset, reset);
}

void KeymapPage::fit() {
  int rows = 0;
  for (int r = 0; r < model_->rowCount(); ++r) {
    if (view_->isRowHidden(r, QModelIndex())) continue;
    ++rows;
    const QModelIndex head = model_->index(r, 0);
    if (!view_->isExpanded(head)) continue;
    for (int c = 0; c < model_->rowCount(head); ++c) rows += view_->isRowHidden(c, head) ? 0 : 1;
  }
  view_->setFixedHeight(view_->header()->sizeHint().height() + rows * design_row_height(view_->font()) + 2 * view_->frameWidth());
  none_->setText(by_key_ ? tr("Nothing has %1.").arg(search_text_) : tr("No command matches."));
  none_->setVisible(rows == 0);
  place_recorder();
}

int KeymapPage::count(const QString& kind) const {
  return static_cast<int>(std::ranges::count_if(list_, [&kind](const Command& c) {
    if (kind == QLatin1String("changed")) return c.mine;
    if (kind == QLatin1String("conflicts")) return c.conflict;
    if (kind == QLatin1String("unbound")) return c.keys.isEmpty();
    return true;
  }));
}

void KeymapPage::update_chips() {
  for (auto& [kind, chip] : chips_) {
    const int n = count(kind);
    chip->setText(QStringLiteral("%1  %2").arg(chip->property("words").toString(), number_text(n)));
    chip->setChecked(filter_ == kind);
    // A chip with nothing to show goes, unless it's the one chosen.
    chip->setVisible(n > 0 || filter_ == kind);
  }
}

void KeymapPage::set_filter(const QString& kind) {
  filter_ = kind;
  update_chips();
  apply_filter();
}

void KeymapPage::set_search(const QString& text, bool by_key) {
  search_text_ = text.trimmed();
  by_key_ = by_key && !search_text_.isEmpty();
  if (search_->text() != text) search_->setText(text);
  search_->setProperty("byKey", by_key_);
  apply_filter();
}

void KeymapPage::find_by_key() {
  if (finding_ != nullptr) return;
  // A recorder in the search's place: the key pressed is what's searched for.
  auto* recorder = new KeyRecorder(2, this);
  finding_ = recorder;
  recorder->setMinimumWidth(search_->width());
  recorder->setFixedHeight(search_->sizeHint().height());
  search_->hide();
  bar_->insertWidget(0, recorder);
  recorder->show();
  recorder->setFocus();
  const auto done = [this, recorder](const QKeySequence& keys) {
    search_->show();
    if (!keys.isEmpty()) set_search(keys.toString(QKeySequence::NativeText), true);
    recorder->hide();
    recorder->deleteLater();
    search_->setFocus();
  };
  connect(recorder, &KeyRecorder::recorded, this, done);
  connect(recorder, &KeyRecorder::cancelled, this, [done] { done({}); });
}

void KeymapPage::show_command(const QString& id) {
  const QModelIndex at = index_of(id, kCommand);
  if (!at.isValid()) return;
  if (view_->isRowHidden(at.row(), at.parent())) {
    filter_.clear();
    set_search({});
  }
  open_.insert(at.parent().data(CategoryRole).toString());
  arranging_ = true;
  view_->expand(at.parent());
  arranging_ = false;
  fit();
  view_->setCurrentIndex(at);
  view_->setFocus();
  // After the page lays out the taller table.
  QTimer::singleShot(0, this, [this, id] {
    if (const QModelIndex now = index_of(id, kCommand); now.isValid()) scroll_to(now);
  });
}

void KeymapPage::scroll_to(const QModelIndex& index) {
  if (!index.isValid()) return;
  for (QWidget* w = parentWidget(); w != nullptr; w = w->parentWidget()) {
    if (auto* area = qobject_cast<QScrollArea*>(w); area != nullptr && area->widget() != nullptr) {
      const QRect r = view_->visualRect(index);
      const QPoint at = view_->viewport()->mapTo(area->widget(), r.center());
      area->ensureVisible(at.x(), at.y(), 0, r.height() * 2);
      return;
    }
  }
}

void KeymapPage::record(const QString& id, bool add) {
  if (!editable_) return;
  show_command(id);
  const QModelIndex keys = index_of(id, kKeys);
  if (!keys.isValid()) return;
  clear_note();
  // Over the row: its caps need more room than a row has.
  auto* recorder = new KeyRecorder(2, view_->viewport());
  recorder_ = recorder;
  recording_ = id;
  place_recorder();
  recorder->show();
  recorder->setFocus();
  // The recorder goes once its signal has been taken: not from within it.
  const auto end = [recorder] {
    recorder->hide();
    recorder->deleteLater();
  };
  connect(recorder, &KeyRecorder::recorded, this, [this, id, add, end](const QKeySequence& pressed) {
    end();
    take_keys(id, pressed, add);
    view_->setFocus();
  });
  connect(recorder, &KeyRecorder::cancelled, this, [this, end] {
    end();
    view_->setFocus();
  });
}

void KeymapPage::place_recorder() {
  if (recorder_ == nullptr) return;
  const QRect cell = view_->visualRect(index_of(recording_, kKeys));
  const QSize size = static_cast<const QWidget*>(recorder_)->sizeHint().expandedTo(QSize(cell.width(), 0));
  const QRect room = view_->viewport()->rect();
  recorder_->setGeometry(QRect(QPoint(std::max(0, std::min(cell.left(), room.right() + 1 - size.width())),
                                      std::clamp(cell.center().y() - size.height() / 2, 0, std::max(0, room.height() - size.height()))),
                               size));
}

void KeymapPage::take_keys(const QString& id, const QKeySequence& pressed, bool add) {
  const Command* c = find(id);
  if (c == nullptr || pressed.isEmpty()) return;
  const QString key = pressed.toString(QKeySequence::PortableText);
  QStringList keys = add ? c->keys : QStringList();
  if (!std::ranges::any_of(keys, [&key](const QString& k) { return same_keys(k, key); })) keys << key;
  // Who else has it: where this one works (they'd meet), and elsewhere (they don't).
  std::vector<const Command*> here, elsewhere;
  for (const Command& other : list_) {
    if (other.id == id || !std::ranges::any_of(other.keys, [&key](const QString& k) { return same_keys(k, key); })) continue;
    (other.scope == c->scope ? here : elsewhere).push_back(&other);
  }
  const QString title = in_words(c->title);
  const QString shown = pressed.toString(QKeySequence::NativeText);
  if (!here.empty()) {
    const Command* other = here.front();
    std::vector<std::pair<QString, QStringList>> giving;
    for (const Command* h : here) {
      QStringList rest = h->keys;
      rest.removeIf([&key](const QString& k) { return same_keys(k, key); });
      giving.emplace_back(h->id, rest);
    }
    const QString theirs = in_words(other->title);
    show_note(true,
              tr("<b>%1</b> is the key of <b>%2</b>, which works in the same place as %3. Take it?")
                  .arg(shown.toHtmlEscaped(), theirs.toHtmlEscaped(), title.toHtmlEscaped()),
              {{tr("Take It"),
                [this, id, keys, giving, said = tr("%1 no longer has %2").arg(theirs, shown)] {
                  clear_note();
                  assign(id, keys, giving, said);
                }},
               {tr("Cancel"), [this] { clear_note(); }}},
              id);
    return;
  }
  assign(id, keys, {});
  if (!elsewhere.empty()) {
    const Command* other = elsewhere.front();
    const QString in = other->scope != nullptr ? tr("in %1").arg(other->where) : tr("everywhere else");
    show_note(false,
              tr("<b>%1</b> is also the key of <b>%2</b> %3. They don't overlap, so both work.")
                  .arg(shown.toHtmlEscaped(), in_words(other->title).toHtmlEscaped(), in.toHtmlEscaped()),
              {{tr("Show Both"), [this, pressed] {
                  clear_note();
                  set_search(pressed.toString(QKeySequence::NativeText), true);
                }}},
              id);
  }
}

void KeymapPage::assign(const QString& id, const QStringList& keys, const std::vector<std::pair<QString, QStringList>>& others, const QString& said) {
  Bindings b = keymaps_.user_bindings();
  b[id.toStdString()] = to_std(keys);
  for (const auto& [other, rest] : others) b[other.toStdString()] = to_std(rest);
  keep(b, said);
}

void KeymapPage::keep(const Bindings& next, const QString& said) {
  // What it changes, as that is now: Undo puts back that, and nothing else changed since.
  const Bindings now = keymaps_.user_bindings();
  std::vector<std::pair<std::string, std::optional<std::vector<std::string>>>> were;
  for (const auto& [id, keys] : now) {
    if (const auto it = next.find(id); it == next.end() || it->second != keys) were.emplace_back(id, keys);
  }
  for (const auto& [id, keys] : next) {
    if (!now.contains(id)) were.emplace_back(id, std::nullopt);
  }
  if (auto written = keymaps_.set_user_bindings(next); !written) {
    notify_error(this, tr("Couldn't keep the keys"), QString::fromStdString(written.error().message));
    return;
  }
  Q_EMIT bindings_changed();
  if (said.isEmpty()) return;
  Note back;
  back.undo = [self = QPointer<KeymapPage>(this), keymaps = QPointer<KeymapManager>(&keymaps_), were] {
    if (keymaps == nullptr) return;
    Bindings b = keymaps->user_bindings();
    for (const auto& [id, keys] : were) {
      if (keys) b[id] = *keys;
      else b.erase(id);
    }
    (void)keymaps->set_user_bindings(b);
    if (self != nullptr) Q_EMIT self->bindings_changed();
  };
  notify(this, said, Tone::Neutral, std::move(back));
}

void KeymapPage::remove_keys(const QString& id) {
  if (const Command* c = find(id)) assign(id, {}, {}, tr("Removed the keys of %1").arg(in_words(c->title)));
}

void KeymapPage::reset(const QString& id) {
  const Command* c = find(id);
  if (c == nullptr) return;
  Bindings b = keymaps_.user_bindings();
  std::erase_if(b, [&id](const auto& entry) { return current_command_id(entry.first) == id.toStdString(); });
  const QString title = in_words(c->title);
  keep(b, preset_name().isEmpty() ? tr("Reset the keys of %1").arg(title) : tr("%1 has %2's keys again").arg(title, preset_name()));
}

void KeymapPage::show_note(bool warning, const QString& html,
                           const std::vector<std::pair<QString, std::function<void()>>>& actions, const QString& about) {
  clear_note();
  // At the row it's about, where the key was just pressed; under the table where that isn't shown.
  const QModelIndex row_about = index_of(about, kKeys);
  Popover* over = row_about.isValid() && !view_->visualRect(row_about).isEmpty() ? new Popover(view_->viewport()) : nullptr;
  auto* note = new NoteFrame(warning, over != nullptr ? static_cast<QWidget*>(over) : this);
  auto* row = new QHBoxLayout(note);
  row->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
  row->setSpacing(space(Space::S));
  auto* mark = new QLabel(note);
  set_label_icon(mark, warning ? "triangle-alert" : "keyboard", icon_px(IconSize::Row), warning ? "ui.warning" : "ui.accent");
  row->addWidget(mark);
  auto* words = new QLabel(html, note);
  words->setObjectName(QStringLiteral("KeymapNoteText"));
  words->setTextFormat(Qt::RichText);
  words->setWordWrap(true);
  row->addWidget(words, 1);
  if (over != nullptr) words->setFixedWidth(words->fontMetrics().averageCharWidth() * 46);
  // In a popover the first is the button to press, at the end of the row.
  std::vector<std::pair<QString, std::function<void()>>> placed = actions;
  if (over != nullptr) std::ranges::reverse(placed);
  for (const auto& [label, act] : placed) {
    auto* button = new QPushButton(label, note);
    button->setProperty(over == nullptr ? "link" : &act == &placed.back().second && warning ? "primary" : "quiet", true);
    button->setAutoDefault(false);
    button->setCursor(Qt::PointingHandCursor);
    connect(button, &QPushButton::clicked, this, [act] { act(); });
    row->addWidget(button);
  }
  if (over != nullptr) {
    over->body()->addWidget(note);
    over->open_at(view_->viewport(), view_->visualRect(row_about));
    note_ = over;
    return;
  }
  layout_->addWidget(note);
  note->show();  // at once: a widget added to a showing layout shows only later
  note_ = note;
}

void KeymapPage::clear_note() {
  if (note_ == nullptr) return;
  note_->hide();
  note_->deleteLater();
  note_ = nullptr;
}

void KeymapPage::row_menu(const QModelIndex& index, QPoint global) {
  const Command* c = find(index.data(IdRole).toString());
  if (c == nullptr) return;
  const QString id = c->id;
  ItemMenu menu(this);
  if (editable_) {
    menu.addAction(tr("Record Keys…"), this, [this, id] { record(id); });
    if (!c->keys.isEmpty()) menu.addAction(tr("Add Another Key…"), this, [this, id] { record(id, true); });
    if (!c->keys.isEmpty()) menu.addAction(tr("Remove Keys"), this, [this, id] { remove_keys(id); });
    if (c->mine) menu.addAction(preset_name().isEmpty() ? tr("Reset") : tr("Use %1's Keys").arg(preset_name()), this, [this, id] { reset(id); });
    menu.addSeparator();
  }
  menu.addAction(tr("Copy Command ID"), this, [id] { QApplication::clipboard()->setText(id); });
  menu.exec(global);
}

QWidget* KeymapPage::make_preset(std::function<void(const std::string&)> choose, QWidget* parent) {
  auto* box = new QWidget(parent);
  box->setObjectName(QStringLiteral("KeymapPresetBox"));
  auto* row = new QHBoxLayout(box);
  row->setContentsMargins(0, 0, 0, 0);
  row->setSpacing(space(Space::M));
  auto* label = new QLabel(tr("Preset"), box);
  label->setProperty("quiet", true);
  row->addWidget(label);
  QStringList names;
  std::vector<std::string> ids;
  int current = 0;
  const Keymap* now = keymaps_.preset();
  for (const Keymap* k : keymaps_.presets()) {
    if (k == now) current = static_cast<int>(ids.size());
    names << QString::fromStdString(k->name());
    ids.push_back(k->id());
  }
  QWidget* choice = choice_control(names, current, box, [choose = std::move(choose), ids](int i) {
    if (i >= 0 && i < static_cast<int>(ids.size())) choose(ids[static_cast<std::size_t>(i)]);
  });
  choice->setObjectName(QStringLiteral("KeymapPreset"));
  choice->setEnabled(editable_);
  row->addWidget(choice);
  return box;
}

bool KeymapPage::eventFilter(QObject* watched, QEvent* event) {
  if (watched == view_ && (event->type() == QEvent::Resize || event->type() == QEvent::FontChange)) fit_columns();
  if (watched == view_ && event->type() == QEvent::KeyPress) {
    auto* key = static_cast<QKeyEvent*>(event);
    const QModelIndex at = view_->currentIndex();
    if ((key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter) && at.isValid() && at.parent().isValid() && key->modifiers() == Qt::NoModifier) {
      record(at.data(IdRole).toString());
      return true;
    }
  }
  return QWidget::eventFilter(watched, event);
}

}  // namespace geryon::ui::settings_window
