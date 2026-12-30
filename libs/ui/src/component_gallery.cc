// The component gallery: every control in every state, for looking at a theme and the style
// sheet together. `geryon --gallery` opens it (beside a --screenshot, as the shot's dialog).

#include <QAction>
#include <QButtonGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QCursor>
#include <chrono>
#include <thread>
#include <QDialog>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QToolButton>
#include <QTimer>
#include <QProgressBar>
#include <QPushButton>
#include <QRadioButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QTabBar>
#include <QTableWidget>
#include <QVBoxLayout>

#include <functional>

#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/wordmark.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

QLabel* text_in(TextRole role, const QString& text, QWidget* parent) {
  auto* l = new QLabel(text, parent);
  set_text_role(l, role);
  if (role == TextRole::Label || role == TextRole::Small) l->setForegroundRole(QPalette::PlaceholderText);
  return l;
}

/// A titled row of samples.
QHBoxLayout* section(QVBoxLayout* page, const QString& title, QWidget* parent) {
  page->addSpacing(space(Space::M));
  page->addWidget(text_in(TextRole::Label, title, parent));
  auto* row = new QHBoxLayout;
  row->setSpacing(space(Space::S));
  page->addLayout(row);
  return row;
}

}  // namespace

QWidget* make_component_gallery(QWidget* parent) {
  auto* dialog = new QDialog(parent);  // lint:allow(dialog-frame): a page of every control, with nothing to answer
  dialog->setObjectName(QStringLiteral("ComponentGallery"));
  dialog->setWindowTitle(QStringLiteral("Components"));
  auto* outer = new QVBoxLayout(dialog);
  outer->setContentsMargins(0, 0, 0, 0);
  auto* scroll = new QScrollArea(dialog);
  scroll->setWidgetResizable(true);
  scroll->setFrameShape(QFrame::NoFrame);
  outer->addWidget(scroll);
  auto* body = new QWidget(scroll);
  scroll->setWidget(body);
  auto* page = new QVBoxLayout(body);
  page->setContentsMargins(space(Space::XL), space(Space::L), space(Space::XL), space(Space::XL));
  page->setSpacing(space(Space::S));

  page->addWidget(text_in(TextRole::Title, QStringLiteral("Components"), body));
  page->addWidget(text_in(TextRole::Small, QStringLiteral("Every control in its states, drawn from the theme's tokens."), body));

  // Type.
  auto* type = section(page, QStringLiteral("Type"), body);
  type->addWidget(text_in(TextRole::Heading, QStringLiteral("Heading"), body));
  type->addWidget(text_in(TextRole::Body, QStringLiteral("Body text"), body));
  type->addWidget(text_in(TextRole::Strong, QStringLiteral("Strong"), body));
  type->addWidget(text_in(TextRole::Small, QStringLiteral("Small, secondary"), body));
  type->addWidget(text_in(TextRole::Label, QStringLiteral("Label"), body));
  type->addStretch();

  // Buttons: the default (a dialog has one), quiet, destructive and disabled ones.
  auto* buttons = section(page, QStringLiteral("Buttons"), body);
  auto* save = new QPushButton(QStringLiteral("Save"), body);
  save->setDefault(true);
  buttons->addWidget(save);
  buttons->addWidget(new QPushButton(QStringLiteral("Cancel"), body));
  auto* quiet = new QPushButton(QStringLiteral("Show the changes"), body);
  quiet->setProperty("quiet", true);
  buttons->addWidget(quiet);
  auto* danger = new QPushButton(QStringLiteral("Delete 3 blocks"), body);
  danger->setProperty("tone", QStringLiteral("danger"));
  buttons->addWidget(danger);
  auto* off = new QPushButton(QStringLiteral("Disabled"), body);
  off->setEnabled(false);
  buttons->addWidget(off);
  buttons->addStretch();

  // Fields.
  auto* fields = section(page, QStringLiteral("Fields"), body);
  auto* focused = new QLineEdit(QStringLiteral("parse_header"), body);
  fields->addWidget(focused);
  auto* search = new QLineEdit(body);
  search->setPlaceholderText(QStringLiteral("Search…"));
  fields->addWidget(search);
  auto* invalid = new QLineEdit(QStringLiteral("two words"), body);
  invalid->setProperty("invalid", true);
  invalid->setToolTip(QStringLiteral("A name can't contain a space"));
  fields->addWidget(invalid);
  auto* disabled = new QLineEdit(QStringLiteral("read only"), body);
  disabled->setEnabled(false);
  fields->addWidget(disabled);
  auto* combo = new QComboBox(body);
  combo->addItems({QStringLiteral("x86:LE:64:default"), QStringLiteral("AARCH64:LE:64:v8A")});
  fields->addWidget(combo);
  auto* spin = new QSpinBox(body);
  spin->setRange(0, 64);
  spin->setValue(4);
  fields->addWidget(spin);
  fields->addStretch();

  // Choices: switches for settings that apply at once, check boxes for items in a list.
  auto* choices = section(page, QStringLiteral("Choices"), body);
  auto* on = new Switch(body);
  on->setChecked(true);
  choices->addWidget(on);
  choices->addWidget(new Switch(body));
  auto* locked = new Switch(body);
  locked->setChecked(true);
  locked->setEnabled(false);
  choices->addWidget(locked);
  choices->addSpacing(space(Space::M));
  auto* check = new QCheckBox(QStringLiteral("Checked"), body);
  check->setChecked(true);
  choices->addWidget(check);
  choices->addWidget(new QCheckBox(QStringLiteral("Unchecked"), body));
  auto* radio = new QRadioButton(QStringLiteral("Chosen"), body);
  radio->setChecked(true);
  choices->addWidget(radio);
  QButtonGroup* group = nullptr;
  QWidget* seg = segmented_switch({QStringLiteral("Assembly"), QStringLiteral("C"), QStringLiteral("P-code")}, body, group);
  if (group != nullptr && !group->buttons().isEmpty()) group->buttons().first()->setChecked(true);
  choices->addWidget(seg);
  choices->addStretch();

  // Chips, badges and key caps.
  auto* marks = section(page, QStringLiteral("Chips, badges and keys"), body);
  marks->addWidget(new Chip(QStringLiteral("crypto"), Tone::Neutral, body));
  marks->addWidget(new Chip(QStringLiteral("analyzed"), Tone::Accent, body));
  marks->addWidget(new Chip(QStringLiteral("Assistant"), Tone::Ai, body));
  marks->addWidget(new Chip(QStringLiteral("saved"), Tone::Success, body));
  marks->addWidget(new Chip(QStringLiteral("14 unsaved"), Tone::Warning, body));
  marks->addWidget(new Chip(QStringLiteral("failed"), Tone::Error, body));
  marks->addSpacing(space(Space::M));
  marks->addWidget(new Badge(3, Tone::Accent, body));
  marks->addWidget(new Badge(140, Tone::Accent, body));
  marks->addWidget(new Badge(9, Tone::Ai, body));
  marks->addSpacing(space(Space::M));
  marks->addWidget(new KeyCaps(QKeySequence(QStringLiteral("Ctrl+Shift+P")), body));
  marks->addWidget(new KeyCaps(QKeySequence(QStringLiteral("G")), body));
  marks->addWidget(new KeyCaps(QKeySequence(QStringLiteral("Ctrl+K, Ctrl+S")), body));
  marks->addStretch();

  // Kind marks: what each program item is, the same everywhere.
  QHBoxLayout* kinds = section(page, QStringLiteral("Kinds"), body);
  int in_row = 0;
  for (const Kind k : {Kind::Function, Kind::Thunk, Kind::Import, Kind::Label, Kind::Data, Kind::String, Kind::Struct, Kind::Enum,
                       Kind::Type, Kind::Parameter, Kind::Variable, Kind::Namespace, Kind::Command}) {
    if (in_row == 7) {  // two rows
      kinds->addStretch();
      kinds = new QHBoxLayout;
      kinds->setSpacing(space(Space::S));
      page->addLayout(kinds);
      in_row = 0;
    }
    kinds->addWidget(new KindMark(k, body));
    const std::string_view token = kind_token(k).substr(5);
    kinds->addWidget(text_in(TextRole::Small, QString::fromLatin1(token.data(), static_cast<qsizetype>(token.size())), body));
    kinds->addSpacing(space(Space::M));
    ++in_row;
  }
  kinds->addStretch();

  // Tabs and progress.
  auto* tabs_row = section(page, QStringLiteral("Tabs and progress"), body);
  auto* tabs = new QTabBar(body);
  tabs->addTab(QStringLiteral("Listing"));
  tabs->addTab(QStringLiteral("Decompiler"));
  tabs->addTab(QStringLiteral("Graph"));
  tabs->setCurrentIndex(1);
  tabs_row->addWidget(tabs);
  auto* progress = new QProgressBar(body);
  progress->setRange(0, 100);
  progress->setValue(42);
  progress->setFixedWidth(220);
  tabs_row->addWidget(progress);
  tabs_row->addStretch();

  // Tooltips with keys, a menu, and a toast with a way back.
  auto* floating = section(page, QStringLiteral("Tooltips, menus and toasts"), body);
  floating->addWidget(new TipCard(QStringLiteral("Go to anything"), QKeySequence(QStringLiteral("Ctrl+P")), body));
  floating->addSpacing(space(Space::M));
  auto* menu_button = new QToolButton(body);
  menu_button->setText(QStringLiteral("Menu"));
  menu_button->setToolButtonStyle(Qt::ToolButtonTextOnly);
  menu_button->setPopupMode(QToolButton::InstantPopup);
  auto* menu = new ItemMenu(menu_button);
  menu->addAction(icon("pencil"), QStringLiteral("Rename\u2026"))->setShortcut(QKeySequence(QStringLiteral("L")));
  menu->addAction(icon("type"), QStringLiteral("Retype\u2026"))->setShortcut(QKeySequence(QStringLiteral("Ctrl+L")));
  menu->addSeparator();
  menu->addAction(icon("trash", "ui.error"), QStringLiteral("Clear"));
  menu_button->setMenu(menu);
  floating->addWidget(menu_button);
  // A button whose command has keys: its tooltip shows them.
  auto* keyed = new QToolButton(body);
  auto* keyed_action = new QAction(icon("search"), QStringLiteral("Go to anything"), keyed);
  keyed_action->setShortcut(QKeySequence(QStringLiteral("Ctrl+P")));
  keyed->setDefaultAction(keyed_action);
  floating->addWidget(keyed);
  floating->addSpacing(space(Space::M));
  auto* toast = new Toast(QStringLiteral("Saved heap_lists"), Tone::Success, body);
  toast->set_action(QStringLiteral("Undo"), {});
  floating->addWidget(toast);
  auto* pop = new QPushButton(QStringLiteral("Show a toast"), body);
  pop->setProperty("quiet", true);
  QObject::connect(pop, &QPushButton::clicked, dialog, [dialog] {
    Toast::pop(dialog, QStringLiteral("Renamed FUN_00101a20 to parse_header"), Tone::Success, QStringLiteral("Undo"), [dialog] {
      Toast::pop(dialog, QStringLiteral("Renamed parse_header back to FUN_00101a20"), Tone::Neutral);
    });
  });
  floating->addWidget(pop);
  floating->addStretch();

  // What the app asks: each kind of card, a prompt, a quick pick, and an error toast.
  auto* asks = section(page, QStringLiteral("Questions, prompts and picks"), body);
  const auto opener = [&](const QString& words, std::function<void()> open) {
    auto* b = new QPushButton(words, body);
    b->setProperty("quiet", true);
    b->setAutoDefault(false);
    QObject::connect(b, &QPushButton::clicked, dialog, std::move(open));
    asks->addWidget(b);
  };
  opener(QStringLiteral("Question"), [dialog] {
    Ask a;
    a.title = QStringLiteral("Open links in the program they point into?");
    a.body = QStringLiteral("<b>0x00401a20</b> is in <b>libc.so.6</b>, which is in this project.");
    a.accept = QStringLiteral("Open libc.so.6");
    a.tick = QStringLiteral("Don't ask again");
    a.tick_setting = QStringLiteral("navigation.annotations.confirm_urls");
    (void)ask(dialog, a);
  });
  opener(QStringLiteral("Unsaved"), [dialog] {
    Ask a;
    a.kind = AskKind::Warning;
    a.title = QStringLiteral("Save heap_lists before closing?");
    a.body = QStringLiteral("<b>14 changes</b> since it was last saved.");
    a.accept = QStringLiteral("Save");
    a.lose = QStringLiteral("Don't Save");
    (void)ask(dialog, a);
  });
  opener(QStringLiteral("Destructive"), [dialog] {
    Ask a;
    a.kind = AskKind::Destructive;
    a.title = QStringLiteral("Delete 3 bookmarks?");
    a.body = QStringLiteral("<b>parse_header</b>, <b>main</b> and <b>0x00401a20</b> go. Undo brings them back.");
    a.accept = QStringLiteral("Delete");
    (void)ask(dialog, a);
  });
  opener(QStringLiteral("Choices"), [dialog] {
    Ask a;
    a.title = QStringLiteral("Paste 3 functions into heap_lists?");
    a.width = AskWidth::Medium;
    a.rows = {{QStringLiteral("Keep both"), QStringLiteral("Those of the same name get a number after it.")},
              {QStringLiteral("Replace"), QStringLiteral("Those of the same name are replaced, their comments with them."), true}};
    a.accept = QStringLiteral("Paste");
    (void)ask(dialog, a);
  });
  opener(QStringLiteral("Prompt"), [dialog] {
    Prompt p;
    p.title = QStringLiteral("Rename the project");
    p.subject = QStringLiteral("heap_lab");
    p.value = QStringLiteral("heap_lab");
    p.hint = QStringLiteral("The folder on disk is renamed too.");
    p.accept = QStringLiteral("Rename");
    p.check = [](const QString& v) { return v.contains(QLatin1Char('/')) ? QStringLiteral("A name can't have a slash.") : QString(); };
    (void)prompt(dialog, p);
  });
  opener(QStringLiteral("Quick pick"), [dialog] {
    Pick k;
    k.title = QStringLiteral("Go to an open program");
    k.rows = {{QStringLiteral("heap_lists"), QStringLiteral("/samples"), QStringLiteral("x86-64")},
              {QStringLiteral("libc.so.6"), QStringLiteral("/lib"), QStringLiteral("x86-64")},
              {QStringLiteral("hello"), QStringLiteral("/O2g"), QStringLiteral("AArch64")}};
    (void)pick(dialog, k);
  });
  opener(QStringLiteral("Tint"), [dialog] {
    Tint tint;
    tint.title = QStringLiteral("Background color");
    tint.subject = QStringLiteral("4 lines \u00b7 0010133d\u201300101348");
    (void)pick_tint(dialog, QCursor::pos(), tint);
  });
  opener(QStringLiteral("Picker"), [dialog] {
    Picker k;
    k.title = QStringLiteral("Which language and compiler for heap_lists?");
    k.body = QStringLiteral("Now <b>x86 \u00b7 64-bit \u00b7 little endian</b> with <b>gcc</b>");
    k.icon = "cpu";
    k.columns = {{QStringLiteral("Processor")}, {QStringLiteral("Variant")}, {QStringLiteral("Bits")}, {QStringLiteral("Endian")}, {QStringLiteral("Compiler")}};
    k.scopes = {QStringLiteral("Same processor"), QStringLiteral("All")};
    k.placeholder = QStringLiteral("Filter by processor, variant or compiler");
    k.accept = QStringLiteral("Change language");
    const auto row = [](const char* variant, const char* bits, QStringList compilers, int now, bool fits = true) {
      PickerRow r;
      r.cells = {QStringLiteral("x86"), QString::fromLatin1(variant), QString::fromLatin1(bits), QStringLiteral("little"), QString()};
      r.choices = std::move(compilers);
      r.now = now;
      r.fits = fits;
      return r;
    };
    k.rows = {row("default", "64", {QStringLiteral("gcc"), QStringLiteral("clang"), QStringLiteral("Visual Studio")}, 0),
              row("default", "32", {QStringLiteral("gcc"), QStringLiteral("Visual Studio"), QStringLiteral("Borland")}, -1),
              row("Real Mode", "16", {QStringLiteral("default")}, -1), row("System Management Mode", "32", {QStringLiteral("default")}, -1),
              row("Protected Mode", "16", {QStringLiteral("default")}, -1)};
    k.live = [](int r, int c) {
      PickerLive said;
      if (r == 0 && c == 0) {
        said.note = QStringLiteral("This is the language and compiler heap_lists has.");
        said.hold = true;
        return said;
      }
      said.note = QStringLiteral("Saved first, then opened again with <b>clang</b>.<br>Undo can't bring the old one back; Program \u203a Revert to Saved Version can.");
      said.accept = r == 0 ? QStringLiteral("Change compiler") : QStringLiteral("Change language");
      return said;
    };
    (void)pick_in_dialog(dialog, k);
  });
  opener(QStringLiteral("Progress"), [dialog] {
    Progress shown;
    shown.title = QStringLiteral("Archiving firmware");
    shown.subject = QStringLiteral("Into ~/backups/firmware_2026_12_11.gar");
    shown.icon = "archive";
    shown.what = QStringLiteral("files");
    ProgressCard card(dialog, shown);
    std::thread worker([&card] {
      for (int i = 0; i <= 37 && !card.stopped(); ++i) {
        card.step(QStringLiteral("Packing O0g/heap_lists"), i, 37);
        std::this_thread::sleep_for(std::chrono::milliseconds(120));
      }
      card.finish();
    });
    card.wait();
    worker.join();
  });
  opener(QStringLiteral("Error toast"), [dialog] {
    notify_error(dialog, QStringLiteral("Couldn't save heap_lists"), QStringLiteral("db.3.gbf: Permission denied"));
  });
  asks->addStretch();

  // The logo's motif: work under way, an empty state, a skeleton.
  auto* motif = section(page, QStringLiteral("Work under way, empty, loading"), body);
  motif->addWidget(new ProgressMark(body));
  motif->addWidget(text_in(TextRole::Small, QStringLiteral("Analyzing\u2026"), body));
  motif->addSpacing(space(Space::XL));
  motif->addWidget(new Blocks({{0, {{1.6, "ui.motif_2"}, {3.2}}},
                               {1.1, {{0.8}, {2.4, "ui.motif_1"}, {1.6}}},
                               {2.2, {{0.8}, {1.6, "ui.motif_3"}}},
                               {1.1, {{1.6}, {2.4}}}},
                              6, body));
  motif->addSpacing(space(Space::XL));
  motif->addWidget(new Blocks({{0, {{2.4}, {1.6}, {3.2}}}, {1.1, {{1.6}, {3.2}, {0.8}}}, {1.1, {{2.4}, {0.8}, {1.6}}}, {1.1, {{3.2}, {1.6}}}}, 6, body));
  motif->addStretch();

  // The wordmark, as About and the start page have it, and at work as a program opens.
  auto* words = section(page, QStringLiteral("Wordmark"), body);
  words->addWidget(new Wordmark(28, body));
  words->addSpacing(space(Space::XL));
  auto* working = new Wordmark(28, body);
  working->setObjectName(QStringLiteral("GalleryWordmarkWorking"));
  working->set_working(true);
  words->addWidget(working);
  words->addWidget(text_in(TextRole::Small, QStringLiteral("Opening heap_lists\u2026"), body));
  words->addStretch();

  // Rows.
  page->addSpacing(space(Space::M));
  page->addWidget(text_in(TextRole::Label, QStringLiteral("Rows"), body));
  auto* table = new QTableWidget(5, 3, body);
  table->setHorizontalHeaderLabels({QStringLiteral("Name"), QStringLiteral("Address"), QStringLiteral("Size")});
  const char* names[] = {"main", "parse_header", "FUN_00101a20", "log_error", "_start"};
  const char* addresses[] = {"00101139", "001011f0", "00101a20", "00101c44", "00101040"};
  const char* sizes[] = {"212", "96", "1,204", "58", "34"};
  for (int r = 0; r < 5; ++r) {
    table->setItem(r, 0, new QTableWidgetItem(QString::fromLatin1(names[r])));
    table->setItem(r, 1, new QTableWidgetItem(QString::fromLatin1(addresses[r])));
    table->setItem(r, 2, new QTableWidgetItem(QString::fromLatin1(sizes[r])));
  }
  table->verticalHeader()->hide();
  table->horizontalHeader()->setStretchLastSection(true);
  table->setSelectionBehavior(QAbstractItemView::SelectRows);
  table->selectRow(1);
  table->setFixedHeight(table->horizontalHeader()->height() + 5 * table->verticalHeader()->defaultSectionSize() + 4);
  page->addWidget(table);
  page->addStretch();

  dialog->resize(960, 720);
  // The first field as the keyboard leaves it, ring and all.
  QTimer::singleShot(0, focused, [focused] { focused->setFocus(Qt::TabFocusReason); });
  return dialog;
}

}  // namespace geryon::ui
