#include "geryon/ui/search_panel.hh"
#include "geryon/ui/item_menu.hh"

#include <QAction>
#include <nlohmann/json.hpp>

#include <QApplication>
#include <set>
#include <utility>
#include <QItemSelectionModel>
#include <QTreeView>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QElapsedTimer>
#include <QFile>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QStackedWidget>
#include <QTabBar>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
#include <filesystem>
#include <map>
#include <fstream>

#include "geryon/analysis/manager.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/table_export.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "reference_words.hh"
#include "../key_hints.hh"

namespace geryon::ui {

namespace {

using program::Address;
using program::AddressSet;
using Mode = SearchPanel::Mode;

constexpr int kSlice = 25;          // ms of searching before the window gets a turn
constexpr std::size_t kKept = 30;   // queries kept per project

/// How many were found: "1 match", "1,234 matches"; with `more` past the most asked for, a link
/// that asks for more.
QString found_text(std::size_t n, bool more) {
  const QString said = count_text(static_cast<std::int64_t>(n), "match(es)");
  return more ? SearchPanel::tr("The first %1 · <a href=\"more\">Show more</a>").arg(said) : said;
}

/// Within: what the scope's set is, beside its blocks.
enum Within : int { Everything = 0, InSelection = 1, InBlock = 2, InFunction = 3, InTab = 4 };

const char* mode_id(Mode m) {
  switch (m) {
    case Mode::Bytes: return "bytes";
    case Mode::Text: return "text";
    case Mode::Instructions: return "instructions";
    case Mode::Scalars: return "scalars";
    case Mode::References: return "references";
    case Mode::Tables: return "tables";
    case Mode::Decompiled: return "decompiled";
  }
  return "bytes";
}

std::optional<Mode> mode_named(const QString& id) {
  for (Mode m : {Mode::Bytes, Mode::Text, Mode::Instructions, Mode::Scalars, Mode::References, Mode::Tables, Mode::Decompiled}) {
    if (id == QLatin1String(mode_id(m))) return m;
  }
  return std::nullopt;
}

QString hex_of(const std::vector<std::uint8_t>& bytes, std::size_t most = 32) {
  QStringList parts;
  for (std::size_t i = 0; i < bytes.size() && i < most; ++i) parts << QStringLiteral("%1").arg(bytes[i], 2, 16, QLatin1Char('0'));
  return parts.join(QLatin1Char(' ')) + (bytes.size() > most ? QStringLiteral(" …") : QString());
}

ChipButton* chip(const QString& text, QWidget* parent, bool checked = false) { return bar_chip(text, {}, checked, parent); }

QHBoxLayout* row_layout() {
  auto* l = new QHBoxLayout;
  l->setContentsMargins(metrics::bar_margin, metrics::bar_margin, metrics::bar_margin, 0);
  l->setSpacing(metrics::bar_spacing);
  return l;
}

}  // namespace

/// A tab of results: the search that made them, and what it found.
struct SearchPanel::Tab {
  QString title;
  Query query;
  TablePanel* table = nullptr;
  std::vector<search::Match> matches;
  bool more = false, pinned = false, ran = false;
  bool counted = false;  ///< its status is how many there are, or that there are none
  /// The most matches to stop at when Show more asked for more than the setting's; 0 for the setting's.
  std::size_t most = 0;
  /// Rows another panel gave (Find Uses); not a search of the panel's own.
  bool foreign = false;
  std::weak_ptr<ProgramDocument> document;
  AddressSet hits;
  QString status;
  /// A kept query not yet run: run when the tab is first looked at.
  std::optional<QJsonObject> pending;
  /// Replace's rows, when the tab is a replacement's.
  std::vector<changeset::ReplaceRow> replacements;
};

SearchPanel::SearchPanel(settings::Store& store, QWidget* parent) : QWidget(parent), store_(store) {
  build_form();
  step_timer_ = new QTimer(this);
  step_timer_->setSingleShot(true);
  connect(step_timer_, &QTimer::timeout, this, &SearchPanel::step_search);
  update_form();
  show_form();
}

SearchPanel::~SearchPanel() {
  if (decompiling_ && document_ != nullptr) document_->cancel_decompile_all();
}

void SearchPanel::build_form() {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);

  // The query, the panel's bar: its mode, its text, the history, Search.
  QHBoxLayout* top = bar_layout();
  mode_ = new ChoiceChip(tr("What's looked for"), this);
  mode_->add(tr("Bytes"), static_cast<int>(Mode::Bytes));
  mode_->add(tr("Text"), static_cast<int>(Mode::Text));
  mode_->add(tr("Instructions"), static_cast<int>(Mode::Instructions));
  mode_->add(tr("Scalars"), static_cast<int>(Mode::Scalars));
  mode_->add(tr("References to"), static_cast<int>(Mode::References));
  mode_->add(tr("Address tables"), static_cast<int>(Mode::Tables));
  mode_->add(tr("Decompiled C"), static_cast<int>(Mode::Decompiled));
  text_ = panel_filter(this);
  text_->setProperty("bar_width", 2 * kFilterWidth);  // what's typed is the search itself, and its hint is a sentence
  lines_ = new QPlainTextEdit(this);
  lines_->setPlaceholderText(tr("An instruction a line: push rbp, then mov rbp*rsp; a line of ... lets others come between"));
  lines_->setTabChangesFocus(true);
  lines_->setFixedHeight(fontMetrics().lineSpacing() * 3 + 12);
  lines_->installEventFilter(this);
  lines_->hide();
  history_ = bar_icon("clock", tr("Search history"), tr("the searches kept in this project"), this);
  history_->setPopupMode(QToolButton::InstantPopup);
  history_->setMenu(new ItemMenu(history_));
  connect(history_->menu(), &QMenu::aboutToShow, this, [this] {
    QMenu* menu = history_->menu();
    menu->clear();
    if (kept_.empty()) menu->addAction(tr("Nothing kept yet"))->setEnabled(false);
    for (const Kept& k : kept_) {
      QAction* a = menu->addAction(QStringLiteral("%1  ·  %2").arg(k.text, mode_->text_of(mode_->find(static_cast<int>(k.mode)))));
      connect(a, &QAction::triggered, this, [this, k] {
        set_mode(k.mode);
        set_text(k.text);
        const QJsonObject o = QJsonDocument::fromJson(QByteArray::fromStdString(k.options)).object();
        if (o.contains(QStringLiteral("format"))) format_->setCurrentIndex(format_->findData(o.value(QStringLiteral("format")).toString()));
        if (o.contains(QStringLiteral("match"))) match_->setCurrentIndex(match_->findData(o.value(QStringLiteral("match")).toString()));
        if (k.mode == Mode::Instructions) instruction_kind_->setCurrentIndex(o.value(QStringLiteral("kind")).toString() == QLatin1String("assembly") ? 2 : 0);
      });
    }
  });
  go_ = new ProgressButton(tr("Search"), this);
  // How it's looked for and where: folded, with how many differ from the usual.
  fold_ = new ChipButton(tr("Options"), "sliders-horizontal", this);
  fold_->setObjectName(QStringLiteral("SearchOptions"));
  fold_->setToolTip(tr("How to look for it, and where"));
  top->addWidget(mode_);
  top->addWidget(text_);
  top->addWidget(fold_);
  top->addWidget(history_);
  top->addWidget(go_);
  layout->addLayout(top);
  // Instructions a line, under the bar in the text's place: the bar stays one control high.
  auto* lines_row = new QHBoxLayout;
  lines_row->setContentsMargins(metrics::bar_margin, 0, metrics::bar_margin, 0);
  lines_row->setSpacing(metrics::bar_spacing);
  lines_row->addWidget(lines_, 1);
  // Enter makes another line of them.
  auto* hint = new KeyHints(this);
  hint->setObjectName(QStringLiteral("SearchLinesHint"));
  hint->set_hints({{{tr("Ctrl"), tr("Enter")}, tr("search")}});
  hint->hide();
  lines_hint_ = hint;
  lines_row->addWidget(lines_hint_, 0, Qt::AlignBottom);
  layout->addLayout(lines_row);

  // Each mode's options, and the scope, in what Options opens.
  folded_ = new QWidget(this);
  auto* inside = new QVBoxLayout(folded_);
  inside->setContentsMargins(0, 0, 0, 0);
  inside->setSpacing(0);
  layout->addWidget(folded_);
  options_ = new QStackedWidget(folded_);
  const auto page = [this] {
    auto* w = new QWidget(options_);
    auto* l = row_layout();
    w->setLayout(l);
    options_->addWidget(w);
    return l;
  };
  {
    QHBoxLayout* l = page();
    format_ = new QComboBox(this);
    for (search::ByteFormat f : {search::ByteFormat::Hex, search::ByteFormat::Binary, search::ByteFormat::Value, search::ByteFormat::Float, search::ByteFormat::Double,
                                 search::ByteFormat::String, search::ByteFormat::Regex}) {
      static const QStringList names = {tr("Hex"), tr("Binary"), tr("Value"), tr("Float"), tr("Double"), tr("String"), tr("Regex")};
      format_->addItem(names[static_cast<int>(f)], QString::fromUtf8(search::format_name(f)));
    }
    size_ = new QComboBox(this);
    for (int s : {1, 2, 4, 8, 16}) size_->addItem(tr("%n byte(s)", nullptr, s), s);
    size_->setCurrentIndex(2);
    unsigned_ = new QCheckBox(tr("Unsigned"), this);
    endian_ = new QComboBox(this);
    endian_->addItem(tr("Program's order"), QString());
    endian_->addItem(tr("Little-endian"), QStringLiteral("little"));
    endian_->addItem(tr("Big-endian"), QStringLiteral("big"));
    charset_ = new QComboBox(this);
    for (const std::string& n : program::charset_names()) charset_->addItem(QString::fromStdString(n));
    bytes_case_ = new QCheckBox(tr("Match case"), this);
    escapes_ = new QCheckBox(tr("Escapes"), this);
    escapes_->setToolTip(tr("\\n, \\t, \\xHH, \\uHHHH and the like"));
    auto* align_label = new QLabel(tr("Align"), this);
    align_ = new QSpinBox(this);
    align_->setRange(1, 4096);
    in_instructions_ = new QCheckBox(tr("Instructions"), this);
    in_defined_ = new QCheckBox(tr("Defined data"), this);
    in_undefined_ = new QCheckBox(tr("Undefined"), this);
    for (QCheckBox* c : {in_instructions_, in_defined_, in_undefined_}) c->setChecked(true);
    preview_ = new QLabel(this);
    preview_->setObjectName(QStringLiteral("PanelCount"));
    preview_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    for (QWidget* w : std::initializer_list<QWidget*>{format_, size_, unsigned_, endian_, charset_, bytes_case_, escapes_, align_label, align_, in_instructions_, in_defined_,
                                                      in_undefined_}) {
      l->addWidget(w);
    }
    l->addWidget(preview_, 1);
    for (QComboBox* c : {format_, size_, endian_, charset_}) connect(c, &QComboBox::currentIndexChanged, this, &SearchPanel::update_form);
    for (QCheckBox* c : {unsigned_, bytes_case_, escapes_}) connect(c, &QCheckBox::toggled, this, &SearchPanel::update_preview);
  }
  {
    QHBoxLayout* l = page();
    match_ = new QComboBox(this);
    match_->addItem(tr("Wildcards"), QStringLiteral("glob"));
    match_->addItem(tr("Contains"), QStringLiteral("contains"));
    match_->addItem(tr("Starts with"), QStringLiteral("starts_with"));
    match_->addItem(tr("Exact"), QStringLiteral("exact"));
    match_->addItem(tr("Regex"), QStringLiteral("regex"));
    text_case_ = new QCheckBox(tr("Match case"), this);
    whole_word_ = new QCheckBox(tr("Whole word"), this);
    source_ = new QComboBox(this);
    source_->addItem(tr("Fields"));
    source_->addItem(tr("As displayed"));
    source_->setToolTip(tr("Fields: the fields chosen, each as the listing shows it. As displayed: every field the listing lays out."));
    l->addWidget(match_);
    l->addWidget(text_case_);
    l->addWidget(whole_word_);
    l->addWidget(source_);
    const std::pair<QString, std::string> names[] = {{tr("Comments"), "comments"}, {tr("Labels"), "labels"}, {tr("Functions"), "functions"},
                                                     {tr("Mnemonics"), "mnemonics"}, {tr("Operands"), "operands"}, {tr("Data"), "data"}};
    for (const auto& [title, id] : names) {
      ChipButton* b = chip(title, this, id == "comments");
      fields_.emplace_back(b, id);
      l->addWidget(b);
    }
    l->addStretch(1);
    replace_toggle_ = chip(tr("Replace"), this);
    replace_toggle_->setToolTip(tr("Rename or rewrite what's found: previewed as rows, applied as one step"));
    l->addWidget(replace_toggle_);
    connect(source_, &QComboBox::currentIndexChanged, this, &SearchPanel::update_form);
    connect(replace_toggle_, &QToolButton::toggled, this, &SearchPanel::update_form);
  }
  {
    QHBoxLayout* l = page();
    instruction_kind_ = new QComboBox(this);
    instruction_kind_->addItem(tr("Instruction text"));
    instruction_kind_->addItem(tr("Code like the selection"));
    instruction_kind_->addItem(tr("Assembly with wildcards"));
    instruction_kind_->setItemData(2, tr("Instructions by their assembly, with `Q1` where any operand goes: each line's every encoding is looked for in memory"),
                                   Qt::ToolTipRole);
    l->addWidget(instruction_kind_);
    sequence_options_ = new QWidget(this);
    auto* sl = new QHBoxLayout(sequence_options_);
    sl->setContentsMargins(0, 0, 0, 0);
    sl->setSpacing(metrics::bar_spacing);
    line_match_ = new QComboBox(this);
    line_match_->addItem(tr("Wildcards"), QStringLiteral("glob"));
    line_match_->addItem(tr("Contains"), QStringLiteral("contains"));
    line_match_->addItem(tr("Regex"), QStringLiteral("regex"));
    auto* gap_label = new QLabel(tr("\"...\" lets in"), this);
    gap_ = new QSpinBox(this);
    gap_->setRange(1, 64);
    gap_->setValue(8);
    sl->addWidget(line_match_);
    sl->addWidget(gap_label);
    sl->addWidget(gap_);
    sl->addStretch(1);
    similar_options_ = new QWidget(this);
    auto* ml = new QHBoxLayout(similar_options_);
    ml->setContentsMargins(0, 0, 0, 0);
    ml->setSpacing(metrics::bar_spacing);
    auto* from = new QPushButton(tr("From selection"), this);
    connect(from, &QPushButton::clicked, this, &SearchPanel::similar_to_selection);
    ml->addWidget(from);
    auto* mask_label = new QLabel(tr("Mask"), this);
    ml->addWidget(mask_label);
    const std::pair<QString, search::PatternMask> kinds[] = {{tr("Operands"), search::PatternMask::Operands}, {tr("Scalars"), search::PatternMask::Scalars},
                                                             {tr("Addresses"), search::PatternMask::Addresses}, {tr("Data"), search::PatternMask::Data}};
    for (const auto& [title, kind] : kinds) {
      ChipButton* b = chip(title, this);
      masks_.emplace_back(b, kind);
      ml->addWidget(b);
      connect(b, &QToolButton::toggled, this, &SearchPanel::set_mask_from_chips);
    }
    instructions_only_ = new QCheckBox(tr("Instructions only"), this);
    connect(instructions_only_, &QCheckBox::toggled, this, [this] {
      if (pattern_) similar_to_selection();
    });
    ml->addWidget(instructions_only_);
    auto* copy = new ChipButton(tr("Copy"), {}, this);
    auto* copy_menu = new ItemMenu(copy);
    const auto copier = [this](int which) {
      return [this, which] {
        if (!pattern_) return;
        const search::BytePattern p = search::combined(*pattern_);
        const std::string text = which == 0 ? p.text() : which == 1 ? search::ghidra_binary(p) : which == 2 ? search::ghidra_hex(p) : which == 3 ? search::yara_string(p)
                                                                                                                                         : search::yara_rule(p, "name");
        QApplication::clipboard()->setText(QString::fromStdString(text));
      };
    };
    copy_menu->addAction(tr("As Hex with [Bits]"), this, copier(0));
    copy_menu->addAction(tr("As Ghidra's Binary String"), this, copier(1));
    copy_menu->addAction(tr("As Ghidra's Hex String"), this, copier(2));
    copy_menu->addAction(tr("As a YARA String"), this, copier(3));
    copy_menu->addAction(tr("As a YARA Rule"), this, copier(4));
    copy->set_menu(copy_menu);
    ml->addWidget(copy);
    pattern_preview_ = new QLabel(this);
    pattern_preview_->setObjectName(QStringLiteral("PanelCount"));
    pattern_preview_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    ml->addWidget(pattern_preview_, 1);
    assembly_options_ = new QWidget(this);
    auto* al = new QHBoxLayout(assembly_options_);
    al->setContentsMargins(0, 0, 0, 0);
    al->setSpacing(metrics::bar_spacing);
    code_only_ = new QCheckBox(tr("Only where instructions start"), this);
    code_only_->setToolTip(tr("Off: in any bytes, code not disassembled yet too"));
    al->addWidget(code_only_);
    auto* wild_hint = new QLabel(tr("`Q1` any operand · `Q1[0..0x10]` a number in a range · `Q1/R.X` a register by name · `!Q1` an operand in any form"), this);
    wild_hint->setObjectName(QStringLiteral("PanelCount"));
    wild_hint->setWordWrap(true);  // a narrow dock wraps it rather than widening the panel
    wild_hint->setToolTip(tr("Lines are assembled as if at the cursor: a branch's target is a distance from there, so leave it a wildcard to find it anywhere"));
    al->addWidget(wild_hint, 1);
    l->addWidget(sequence_options_, 1);
    l->addWidget(similar_options_, 1);
    l->addWidget(assembly_options_, 1);
    connect(instruction_kind_, &QComboBox::currentIndexChanged, this, &SearchPanel::update_form);
  }
  {
    QHBoxLayout* l = page();
    scalars_in_code_ = new QCheckBox(tr("Instructions"), this);
    scalars_in_data_ = new QCheckBox(tr("Data"), this);
    scalars_referenced_ = new QCheckBox(tr("Operands with references"), this);
    scalars_referenced_->setToolTip(tr("Ghidra leaves out an operand with a reference: most are addresses"));
    scalars_in_code_->setChecked(true);
    scalars_in_data_->setChecked(true);
    l->addWidget(scalars_in_code_);
    l->addWidget(scalars_in_data_);
    l->addWidget(scalars_referenced_);
    l->addStretch(1);
  }
  {
    QHBoxLayout* l = page();
    ref_pointers_ = new QCheckBox(tr("Pointers"), this);
    ref_pointers_->setChecked(true);
    ref_image_ = new QCheckBox(tr("Image-relative (RVAs)"), this);
    auto* label = new QLabel(tr("Align"), this);
    ref_align_ = new QSpinBox(this);
    ref_align_->setRange(0, 64);
    ref_align_->setSpecialValueText(tr("Language's"));
    auto* here = new QPushButton(tr("Cursor or selection"), this);
    here->setToolTip(tr("What's pointed to: the code unit at the cursor, or the selection"));
    connect(here, &QPushButton::clicked, this, &SearchPanel::references_to_cursor);
    l->addWidget(here);
    l->addWidget(ref_pointers_);
    l->addWidget(ref_image_);
    l->addWidget(label);
    l->addWidget(ref_align_);
    l->addStretch(1);
  }
  {
    QHBoxLayout* l = page();
    table_min_ = new QSpinBox(this);
    table_min_->setRange(2, 100000);
    table_min_->setValue(3);
    table_align_ = new QSpinBox(this);
    table_align_->setRange(0, 8);
    table_align_->setSpecialValueText(tr("Language's"));
    table_skip_ = new QSpinBox(this);
    table_skip_->setRange(0, 64);
    l->addWidget(new QLabel(tr("Entries at least"), this));
    l->addWidget(table_min_);
    l->addWidget(new QLabel(tr("Align"), this));
    l->addWidget(table_align_);
    l->addWidget(new QLabel(tr("Bytes between"), this));
    l->addWidget(table_skip_);
    auto* make = new QPushButton(tr("Make table"), this);
    auto* disassemble = new QPushButton(tr("Disassemble"), this);
    make->setToolTip(tr("Pointers, the index after a table and AddrTable labels, at the tables selected"));
    disassemble->setToolTip(tr("Disassembles at each entry of the tables selected"));
    connect(make, &QPushButton::clicked, this, [this] { table_action(true); });
    connect(disassemble, &QPushButton::clicked, this, [this] { table_action(false); });
    l->addWidget(make);
    l->addWidget(disassemble);
    l->addStretch(1);
  }
  {
    QHBoxLayout* l = page();
    decompiled_case_ = new QCheckBox(tr("Match case"), this);
    l->addWidget(decompiled_case_);
    l->addWidget(new QLabel(tr("Every function is decompiled in the background"), this));
    l->addStretch(1);
  }
  // Number boxes as wide as their numbers, not the row.
  for (QSpinBox* box : {align_, gap_, ref_align_, table_min_, table_align_, table_skip_}) {
    box->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    box->setMinimumWidth(box->fontMetrics().horizontalAdvance(QStringLiteral("Language's")) + 36);
  }
  inside->addWidget(options_);
  // Replace: what replaces, and the kinds of thing it looks in.
  replace_row_ = new QWidget(this);
  {
    auto* l = row_layout();
    replace_row_->setLayout(l);
    replace_text_ = new QLineEdit(replace_row_);
    replace_text_->setObjectName(QStringLiteral("PanelFilter"));
    replace_text_->setPlaceholderText(tr("Replace with ($1 for a regex group)"));
    replace_text_->setClearButtonEnabled(true);
    l->addWidget(replace_text_, 1);
    using K = changeset::ReplaceKind;
    const std::pair<QString, std::vector<K>> kinds[] = {
        {tr("Labels"), {K::Labels}},
        {tr("Functions"), {K::Functions}},
        {tr("Namespaces"), {K::Namespaces, K::Classes}},
        {tr("Variables"), {K::Parameters, K::LocalVariables}},
        {tr("Comments"), {K::Comments}},
        {tr("Types"), {K::Datatypes}},
        {tr("Fields"), {K::DatatypeFields}},
        {tr("Enum values"), {K::EnumValues}},
        {tr("Type comments"), {K::DatatypeComments}},
        {tr("Categories"), {K::DatatypeCategories}},
        {tr("Blocks"), {K::MemoryBlocks}},
        {tr("Trees"), {K::ProgramTrees}},
    };
    for (const auto& [title, ks] : kinds) {
      ChipButton* b = chip(title, replace_row_, ks.front() == K::Labels || ks.front() == K::Functions);
      replace_kinds_.emplace_back(b, ks);
      l->addWidget(b);
    }
    connect(replace_text_, &QLineEdit::returnPressed, this, &SearchPanel::search);
  }
  layout->addWidget(replace_row_);

  // The scope and the status.
  auto* scope = row_layout();
  regions_ = new QComboBox(this);
  regions_->addItem(tr("Loaded blocks"), static_cast<int>(search::Regions::Loaded));
  regions_->addItem(tr("Other blocks"), static_cast<int>(search::Regions::Other));
  regions_->addItem(tr("All blocks"), static_cast<int>(search::Regions::All));
  regions_->setToolTip(tr("Loaded: the program's own memory. Other: file headers, debug sections, comments."));
  within_ = new QComboBox(this);
  within_->addItem(tr("Everywhere"), static_cast<int>(Everything));
  within_->addItem(tr("In the selection"), static_cast<int>(InSelection));
  within_->addItem(tr("In the cursor's block"), static_cast<int>(InBlock));
  within_->addItem(tr("In the cursor's function"), static_cast<int>(InFunction));
  within_->addItem(tr("In the front tab's matches"), static_cast<int>(InTab));
  // What found the results under it, and what the search has to say beside how many they are.
  heading_ = new PanelAbout(store_, this);
  heading_->setObjectName(QStringLiteral("SearchHeading"));
  status_ = new QLabel(this);
  status_->setObjectName(QStringLiteral("PanelCount"));
  connect(status_, &QLabel::linkActivated, this, &SearchPanel::show_more);
  scope->addWidget(regions_);
  scope->addWidget(within_);
  scope->addStretch(1);
  inside->addLayout(scope);

  // The results.
  tabs_ = new QTabBar(this);
  tabs_->setTabsClosable(true);
  tabs_->setMovable(false);
  tabs_->setExpanding(false);
  tabs_->setDocumentMode(true);
  tabs_->setContextMenuPolicy(Qt::CustomContextMenu);
  pages_ = new QStackedWidget(this);
  empty_ = new TablePanel(store_, "search", tr("Search the program"), this);
  empty_->set_bare_when_empty(true);
  pages_->addWidget(empty_);
  // The tabs, once there's more than one to choose from, and what the search has to say.
  apply_all_ = new QPushButton(tr("Apply all"), this);
  apply_chosen_ = new QPushButton(tr("Apply selected"), this);
  for (QPushButton* b : {apply_all_, apply_chosen_}) {
    b->setAutoDefault(false);
    b->hide();
  }
  apply_all_->setObjectName(QStringLiteral("SearchApplyAll"));
  connect(apply_all_, &QPushButton::clicked, this, [this] { (void)apply_replacements(false); });
  connect(apply_chosen_, &QPushButton::clicked, this, [this] { (void)apply_replacements(true); });
  auto* said = row_layout();
  said->addWidget(tabs_);
  said->addWidget(heading_);
  said->addWidget(status_, 1);
  said->addWidget(apply_chosen_);
  said->addWidget(apply_all_);
  layout->addLayout(said);
  layout->addWidget(pages_, 1);
  // What can be done about finding nothing.
  everywhere_ = new QAction(tr("Search All Memory"), this);
  connect(everywhere_, &QAction::triggered, this, [this] {
    regions_->setCurrentIndex(regions_->findData(static_cast<int>(search::Regions::All)));
    within_->setCurrentIndex(0);
    search();
  });
  usual_ = new QAction(tr("Clear the Options"), this);
  connect(usual_, &QAction::triggered, this, [this] {
    reset_options();
    search();
  });
  connect(fold_, &QAbstractButton::toggled, folded_, &QWidget::setVisible);
  folded_->hide();
  for (QWidget* w : folded_->findChildren<QWidget*>()) {
    // Each as it starts is the usual.
    if (auto* box = qobject_cast<QComboBox*>(w)) {
      w->setProperty("usual", box->currentIndex());
      connect(box, &QComboBox::currentIndexChanged, this, &SearchPanel::count_options);
    } else if (auto* tick = qobject_cast<QAbstractButton*>(w); tick != nullptr && tick->isCheckable()) {
      w->setProperty("usual", tick->isChecked());
      connect(tick, &QAbstractButton::toggled, this, &SearchPanel::count_options);
    } else if (auto* number = qobject_cast<QSpinBox*>(w)) {
      w->setProperty("usual", number->value());
      connect(number, &QSpinBox::valueChanged, this, &SearchPanel::count_options);
    }
  }
  connect(tabs_, &QTabBar::currentChanged, this, &SearchPanel::show_tab);
  connect(tabs_, &QTabBar::tabCloseRequested, this, &SearchPanel::close_tab);
  connect(tabs_, &QTabBar::customContextMenuRequested, this, [this](const QPoint& at) {
    const int tab = tabs_->tabAt(at);
    if (tab >= 0) tab_menu(tab, tabs_->mapToGlobal(at));
  });

  connect(mode_, &ChoiceChip::current_changed, this, &SearchPanel::update_form);
  connect(mode_, &ChoiceChip::picked, this, &SearchPanel::focus_query);
  connect(lines_, &QPlainTextEdit::textChanged, this, &SearchPanel::update_stale);
  connect(text_, &QLineEdit::returnPressed, this, &SearchPanel::search);
  connect(text_, &QLineEdit::textChanged, this, &SearchPanel::update_preview);
  connect(go_, &QPushButton::clicked, this, [this] { running_ ? cancel() : search(); });
}

void SearchPanel::count_options() {
  // Of the mode's own page and the scope: another mode's don't count.
  int n = 0;
  const QWidget* page = options_->currentWidget();
  for (const QWidget* w : folded_->findChildren<QWidget*>()) {
    const QVariant usual = w->property("usual");
    if (!usual.isValid() || (options_->isAncestorOf(w) && (page == nullptr || !page->isAncestorOf(w)))) continue;
    if (const auto* box = qobject_cast<const QComboBox*>(w)) {
      n += box->currentIndex() != usual.toInt() ? 1 : 0;
    } else if (const auto* tick = qobject_cast<const QAbstractButton*>(w)) {
      n += tick->isChecked() != usual.toBool() ? 1 : 0;
    } else if (const auto* number = qobject_cast<const QSpinBox*>(w)) {
      n += number->value() != usual.toInt() ? 1 : 0;
    }
  }
  fold_->setText(n == 0 ? tr("Options") : tr("Options (%1)").arg(n));
  fold_->updateGeometry();
  update_stale();
}

QString SearchPanel::asked() const {
  const bool by_line = lines_->isVisibleTo(this);
  QStringList out{QString::number(static_cast<int>(mode())), by_line ? lines_->toPlainText() : text_->isVisibleTo(this) ? text_->text() : QString()};
  const QWidget* page = options_->currentWidget();
  for (const QWidget* w : folded_->findChildren<QWidget*>()) {
    if (!w->property("usual").isValid() || (options_->isAncestorOf(w) && (page == nullptr || !page->isAncestorOf(w)))) continue;
    if (const auto* box = qobject_cast<const QComboBox*>(w)) out << QString::number(box->currentIndex());
    else if (const auto* tick = qobject_cast<const QAbstractButton*>(w)) out << QString::number(tick->isChecked() ? 1 : 0);
    else if (const auto* number = qobject_cast<const QSpinBox*>(w)) out << QString::number(number->value());
  }
  return out.join(QLatin1Char('\n'));
}

void SearchPanel::update_stale() {
  const int tab = tabs_ != nullptr ? tabs_->currentIndex() : -1;
  if (tab < 0 || static_cast<std::size_t>(tab) >= tab_data_.size()) return;
  // While a search runs its own rows are on their way.
  const bool stale = !running_ && asked() != shown_for_;
  QTreeView* rows = tab_data_[static_cast<std::size_t>(tab)]->table->view();
  if (rows->property("stale").toBool() == stale) return;
  rows->setProperty("stale", stale);
  rows->viewport()->update();
}

bool SearchPanel::eventFilter(QObject* watched, QEvent* event) {
  if (watched == lines_ && (event->type() == QEvent::ShortcutOverride || event->type() == QEvent::KeyPress)) {
    const auto* key = static_cast<QKeyEvent*>(event);
    if ((key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter) && (key->modifiers() & ~Qt::KeypadModifier) == Qt::ControlModifier) {
      if (event->type() == QEvent::KeyPress) search();
      event->accept();
      return true;
    }
  }
  return QWidget::eventFilter(watched, event);
}

void SearchPanel::say(const QString& text) {
  said_ = text;
  const int tab = tabs_->currentIndex();
  const Tab* t = tab >= 0 && static_cast<std::size_t>(tab) < tab_data_.size() ? tab_data_[static_cast<std::size_t>(tab)].get() : nullptr;
  // How many there are is said at the table's foot, and that there are none in its place.
  const bool counted = t != nullptr && t->counted && text == t->status;
  status_->setText(!counted ? text : t->more ? tr("There are more · <a href=\"more\">Show more</a>") : QString());
}

void SearchPanel::show_heading() {
  const int tab = tabs_->currentIndex();
  const Tab* t = tab >= 0 && static_cast<std::size_t>(tab) < tab_data_.size() ? tab_data_[static_cast<std::size_t>(tab)].get() : nullptr;
  heading_->setVisible(t != nullptr && (t->ran || t->foreign));
  if (t == nullptr) return;
  if (t->foreign) return heading_->set(t->title);
  QString of = t->query.text.simplified();
  constexpr qsizetype kMost = 60;
  if (of.size() > kMost) of = of.left(kMost) + QStringLiteral("…");
  if (t->query.replace) return heading_->set(tr("Replacing"), of);
  switch (t->query.mode) {
    case Mode::Bytes: return heading_->set({}, of, tr("in bytes"));
    case Mode::Text: return heading_->set({}, of, tr("in text"));
    case Mode::Instructions: return heading_->set({}, of, tr("in instructions"));
    case Mode::Scalars: return heading_->set({}, of, tr("among scalars"));
    case Mode::References: return heading_->set(tr("References to"), of);
    case Mode::Tables: return heading_->set(tr("Address tables"));
    case Mode::Decompiled: return heading_->set({}, of, tr("in decompiled C"));
  }
}

void SearchPanel::reset_options() {
  for (QWidget* w : folded_->findChildren<QWidget*>()) {
    const QVariant usual = w->property("usual");
    if (!usual.isValid()) continue;
    if (auto* box = qobject_cast<QComboBox*>(w)) {
      box->setCurrentIndex(usual.toInt());
    } else if (auto* tick = qobject_cast<QAbstractButton*>(w)) {
      tick->setChecked(usual.toBool());
    } else if (auto* number = qobject_cast<QSpinBox*>(w)) {
      number->setValue(usual.toInt());
    }
  }
}

void SearchPanel::update_results_row() {
  // One tab that isn't pinned is just the results.
  const bool one = tabs_->count() == 0 || (tabs_->count() == 1 && !tab_data_.front()->pinned);
  tabs_->setVisible(!one);
  const int front = tabs_->currentIndex();
  const bool replacing = front >= 0 && static_cast<std::size_t>(front) < tab_data_.size() && !tab_data_[static_cast<std::size_t>(front)]->replacements.empty();
  apply_all_->setVisible(replacing);
  apply_chosen_->setVisible(replacing);
}

void SearchPanel::update_form() {
  // The keyboard stays in the form when what it was in goes.
  const QWidget* had = QApplication::focusWidget();
  const bool typing = had != nullptr && (had == text_ || had == lines_);
  const Mode m = mode();
  options_->setCurrentIndex(static_cast<int>(m));
  const int kind = m == Mode::Instructions ? instruction_kind_->currentIndex() : -1;
  const bool sequence = kind == 0, similar = kind == 1, wild = kind == 2;
  lines_->setVisible(sequence || wild);
  lines_hint_->setVisible(sequence || wild);
  lines_->setPlaceholderText(wild ? tr("An instruction a line, as the listing writes it: PUSH RBP, then MOV RBP,`Q1`")
                                  : tr("An instruction a line: push rbp, then mov rbp*rsp; a line of ... lets others come between"));
  text_->setVisible(kind < 0 && m != Mode::Tables);
  setFocusProxy(query_field());  // opened from the rail, the keys go to what's searched for, wherever the bar rides
  if (typing && had != query_field()) query_field()->setFocus(Qt::OtherFocusReason);
  sequence_options_->setVisible(sequence);
  similar_options_->setVisible(similar);
  assembly_options_->setVisible(wild);
  const QString format = format_->currentData().toString();
  const bool value = format == QLatin1String("value");
  const bool number = value || format == QLatin1String("float") || format == QLatin1String("double");
  const bool string = format == QLatin1String("string");
  size_->setVisible(value);
  unsigned_->setVisible(value);
  const QString charset = charset_->currentText();
  endian_->setVisible(number || (string && (charset.startsWith(QLatin1String("UTF-16")) || charset.startsWith(QLatin1String("UTF-32")))));
  charset_->setVisible(string);
  escapes_->setVisible(string);
  bytes_case_->setVisible(string || format == QLatin1String("regex"));
  const bool replacing = m == Mode::Text && replace_toggle_->isChecked();
  replace_row_->setVisible(replacing);
  for (const auto& [b, id] : fields_) b->setEnabled(source_->currentIndex() == 0 && !replacing);
  source_->setEnabled(!replacing);
  go_->setText(running_ ? tr("Cancel") : replacing ? tr("Find") : tr("Search"));
  switch (m) {
    case Mode::Bytes: {
      static const QStringList hints = {tr("Bytes as written: 48 8b ?? 24 (? any nibble, [0100..11] bits)"), tr("A byte a group: 0100 1000 10xx (x any bit)"),
                                        tr("Numbers: 1, -2, 0x1000"), tr("Floats: 3.14, 1e-5"), tr("Doubles: 3.14, 1e-5"), tr("Text"),
                                        tr("A regular expression over the bytes: \\x48\\x8b.\\x24")};
      text_->setPlaceholderText(hints.value(format_->currentIndex()));
      break;
    }
    case Mode::Text: text_->setPlaceholderText(tr("Words in the fields chosen, as shown: * any run, ? any character")); break;
    case Mode::Scalars: text_->setPlaceholderText(tr("Values and ranges: 0x5a827999, -1, 0x10..0xff")); break;
    case Mode::References: text_->setPlaceholderText(tr("What's pointed to: an address, a range (0x401000..0x40100f), by commas")); break;
    case Mode::Decompiled: text_->setPlaceholderText(tr("C as shown, or a regular expression")); break;
    default: break;
  }
  count_options();
  update_preview();
}

QWidget* SearchPanel::query_field() const {
  if (mode() == Mode::Instructions) return instruction_kind_->currentIndex() == 1 ? static_cast<QWidget*>(go_) : lines_;
  return mode() == Mode::Tables ? static_cast<QWidget*>(go_) : text_;
}

void SearchPanel::update_preview() {
  update_stale();
  preview_->clear();
  if (mode() != Mode::Bytes || text_->text().isEmpty() || view_ == nullptr) return;
  QString error;
  const std::optional<Query> q = query_from_form(error);
  if (!q) {
    preview_->setText(error);
    return;
  }
  if (auto p = search::parse(q->bytes, view_->model().program().big_endian())) {
    preview_->setText(QString::fromStdString(p->text()));
  } else if (p.error().code == Errc::Parse) {
    preview_->setText(QString::fromStdString(p.error().message));
  }
}

SearchPanel::Mode SearchPanel::mode() const { return static_cast<Mode>(mode_->current_data().toInt()); }

void SearchPanel::set_mode(Mode m) { mode_->set_current(mode_->find(static_cast<int>(m))); }

void SearchPanel::set_text(const QString& text) {
  text_->setText(text);
  lines_->setPlainText(text);
}

void SearchPanel::set_query(Kind kind, const QString& text, Scope scope) {
  switch (kind) {
    case Kind::Hex:
    case Kind::Binary:
    case Kind::String:
    case Kind::Regex: {
      set_mode(Mode::Bytes);
      static const char* formats[] = {"hex", "binary", "string", "regex"};
      format_->setCurrentIndex(format_->findData(QString::fromLatin1(formats[static_cast<int>(kind)])));
      break;
    }
    case Kind::Instruction:
      set_mode(Mode::Instructions);
      instruction_kind_->setCurrentIndex(0);
      line_match_->setCurrentIndex(line_match_->findData(QStringLiteral("regex")));
      break;
    case Kind::Decompiled: set_mode(Mode::Decompiled); break;
    case Kind::Assembly:
      set_mode(Mode::Instructions);
      instruction_kind_->setCurrentIndex(2);
      break;
  }
  set_text(text);
  regions_->setCurrentIndex(regions_->findData(static_cast<int>(scope == Scope::All ? search::Regions::All : search::Regions::Loaded)));
  within_->setCurrentIndex(within_->findData(static_cast<int>(scope == Scope::Block ? InBlock : scope == Scope::Selection ? InSelection : Everything)));
}

QString SearchPanel::status() const { return said_; }

void SearchPanel::focus_query() {
  // A search with nothing to type has only its button.
  QWidget* field = query_field();
  field->setFocus(Qt::ShortcutFocusReason);
  if (field == lines_) lines_->selectAll();
  if (field == text_) text_->selectAll();
}

TablePanel& SearchPanel::results() const {
  const int t = tabs_->currentIndex();
  if (t < 0 || static_cast<std::size_t>(t) >= tab_data_.size()) return *empty_;
  return *tab_data_[static_cast<std::size_t>(t)]->table;
}

int SearchPanel::tab_count() const { return tabs_->count(); }

bool SearchPanel::pinned(int tab) const { return tab >= 0 && static_cast<std::size_t>(tab) < tab_data_.size() && tab_data_[static_cast<std::size_t>(tab)]->pinned; }

void SearchPanel::set_pinned(int tab, bool on) {
  if (tab < 0 || static_cast<std::size_t>(tab) >= tab_data_.size()) return;
  Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  t.pinned = on;
  tabs_->setTabIcon(tab, on ? icon("pin") : QIcon());
  // A pinned query is kept as such, and comes back when the program opens again.
  if (!t.foreign) {
    for (Kept& k : kept_) {
      if (k.mode == t.query.mode && k.text == t.query.text) k.pinned = on;
    }
    save_history();
  }
  update_results_row();
}

const AddressSet& SearchPanel::hits() const {
  static const AddressSet none;
  const int t = tabs_->currentIndex();
  if (t < 0 || static_cast<std::size_t>(t) >= tab_data_.size()) return none;
  return tab_data_[static_cast<std::size_t>(t)]->hits;
}

void SearchPanel::set_view(ListingView* view, std::shared_ptr<ProgramDocument> document) {
  if (view == view_) return;
  const bool other_program = document != document_;
  cancel();
  view_ = view;
  document_ = std::move(document);
  show_form();
  // Another program's results don't go with this one: its tabs close, pinned ones kept as queries.
  if (other_program) {
    while (tabs_->count() > 0) close_tab(tabs_->count() - 1);
    say({});
    pattern_.reset();
    pattern_preview_->clear();
    restore_pinned();
  }
  update_preview();
}

void SearchPanel::show_form() {
  const bool open = document_ != nullptr;
  for (QWidget* w : std::initializer_list<QWidget*>{mode_, text_, lines_, fold_, history_, go_, folded_, replace_row_}) w->setEnabled(open);
  show_heading();
  empty_->set_empty(open ? TablePanel::Empty{tr("Search the program"), tr("Choose what to look for, type it above and press Enter."), {}}
                         : TablePanel::Empty{tr("No program open"), tr("Open a program to search it."), {}},
                    {}, EmptyPicture::Search);
}

void SearchPanel::set_sidecar(const std::string& dir) {
  if (dir == sidecar_) return;
  sidecar_ = dir;
  load_history();
}

std::vector<std::pair<SearchPanel::Mode, QString>> SearchPanel::history() const {
  std::vector<std::pair<Mode, QString>> out;
  for (const Kept& k : kept_) out.emplace_back(k.mode, k.text);
  return out;
}

void SearchPanel::set_running(bool on) {
  running_ = on;
  update_stale();
  go_->setText(on ? tr("Cancel") : tr("Search"));
  go_->set_progress(on ? std::optional<double>(-1.0) : std::nullopt);
  if (!on) Q_EMIT finished();
}

void SearchPanel::cancel() {
  if (decompiling_ && document_ != nullptr) document_->cancel_decompile_all();
  if (run_) {
    step_timer_->stop();
    finish_search(true);
  }
}

std::optional<SearchPanel::Query> SearchPanel::query_from_form(QString& error) {
  Query q;
  q.mode = mode();
  q.text = q.mode == Mode::Instructions && instruction_kind_->currentIndex() != 1 ? lines_->toPlainText() : text_->text();
  q.regions = static_cast<search::Regions>(regions_->currentData().toInt());
  q.within = within_->currentData().toInt();
  switch (q.mode) {
    case Mode::Bytes: {
      search::ByteQuery& b = q.bytes;
      b.format = search::format_named(format_->currentData().toString().toStdString()).value_or(search::ByteFormat::Hex);
      b.text = q.text.toStdString();
      b.size = size_->currentData().toInt();
      b.is_signed = !unsigned_->isChecked();
      if (const QString e = endian_->currentData().toString(); !e.isEmpty()) b.big_endian = e == QLatin1String("big");
      b.charset = charset_->currentText().toStdString();
      b.case_sensitive = bytes_case_->isChecked();
      b.escapes = escapes_->isChecked();
      b.alignment = static_cast<std::uint64_t>(align_->value());
      b.instructions = in_instructions_->isChecked();
      b.defined_data = in_defined_->isChecked();
      b.undefined_data = in_undefined_->isChecked();
      break;
    }
    case Mode::Text: {
      if (replace_toggle_->isChecked()) {
        q.replace = true;
        changeset::ReplaceQuery& r = q.replacement;
        r.find = q.text.toStdString();
        r.replace = replace_text_->text().toStdString();
        r.regex = match_->currentData().toString() == QLatin1String("regex");
        r.case_sensitive = text_case_->isChecked();
        r.whole_word = whole_word_->isChecked();
        for (const auto& [b, ks] : replace_kinds_) {
          if (b->isChecked()) r.kinds.insert(ks.begin(), ks.end());
        }
        if (r.kinds.empty()) {
          error = tr("Choose at least one kind of thing to replace in");
          return std::nullopt;
        }
        q.text = QStringLiteral("%1 → %2").arg(q.text, replace_text_->text());
        break;
      }
      search::TextQuery& t = q.words;
      t.text = q.text.toStdString();
      t.match = search::match_named(match_->currentData().toString().toStdString()).value_or(search::TextMatch::Glob);
      t.case_sensitive = text_case_->isChecked();
      t.whole_word = whole_word_->isChecked();
      t.source = source_->currentIndex() == 0 ? search::TextSource::Fields : search::TextSource::Displayed;
      search::TextFields f{false, false, false, false, false};
      for (const auto& [b, id] : fields_) {
        if (!b->isChecked()) continue;
        if (id == "comments") f.plate = f.pre = f.eol = f.repeatable = f.post = true;
        if (id == "labels") f.labels = true;
        if (id == "functions") f.functions = true;
        if (id == "mnemonics") f.instruction_mnemonics = true;
        if (id == "operands") f.instruction_operands = true;
        if (id == "data") f.data_mnemonics = f.data_values = true;
      }
      t.fields = f;
      if (auto ok = search::check(t); !ok) {
        error = QString::fromStdString(ok.error().message);
        return std::nullopt;
      }
      break;
    }
    case Mode::Instructions:
      if (instruction_kind_->currentIndex() == 0) {
        q.sequence.lines.clear();
        for (const QString& line : q.text.split(QLatin1Char('\n'))) q.sequence.lines.push_back(line.toStdString());
        q.sequence.match = search::match_named(line_match_->currentData().toString().toStdString()).value_or(search::TextMatch::Glob);
        q.sequence.gap = gap_->value();
      } else if (instruction_kind_->currentIndex() == 2) {
        q.wild = true;
        q.assembly.lines.clear();
        for (const QString& line : q.text.split(QLatin1Char('\n'))) q.assembly.lines.push_back(line.toStdString());
        if (view_ != nullptr) q.assembly.at = view_->cursor_address();
        q.assembly.code_only = code_only_->isChecked();
      } else {
        if (!pattern_) {
          error = tr("Select some code, then From Selection");
          return std::nullopt;
        }
        q.similar = true;
        q.pattern = *pattern_;
        q.text = QString::fromStdString(search::combined(q.pattern).text());
      }
      break;
    case Mode::Scalars: {
      auto s = search::parse_scalars(q.text.toStdString());
      if (!s) {
        error = QString::fromStdString(s.error().message);
        return std::nullopt;
      }
      q.scalars = *s;
      q.scalars.instructions = scalars_in_code_->isChecked();
      q.scalars.data = scalars_in_data_->isChecked();
      q.scalars.include_referenced = scalars_referenced_->isChecked();
      break;
    }
    case Mode::References: {
      if (view_ == nullptr) return std::nullopt;
      const program::Program& p = view_->model().program();
      for (const QString& part : q.text.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        const QString t = part.trimmed();
        const qsizetype dots = t.indexOf(QStringLiteral(".."));
        const std::optional<Address> first = p.addresses().parse((dots < 0 ? t : t.left(dots)).toStdString());
        const std::optional<Address> last = p.addresses().parse((dots < 0 ? t : t.mid(dots + 2)).toStdString());
        if (!first || !last || *last < *first) {
          error = tr("Not an address or a range: %1").arg(t);
          return std::nullopt;
        }
        q.references.targets.add(*first, *last);
      }
      q.references.alignment = static_cast<std::uint64_t>(ref_align_->value());
      q.references.pointers = ref_pointers_->isChecked();
      q.references.image_relative = ref_image_->isChecked();
      q.text = q.text.trimmed();
      break;
    }
    case Mode::Tables:
      q.tables.minimum_length = table_min_->value();
      q.tables.alignment = table_align_->value();
      q.tables.skip = table_skip_->value();
      q.text = tr("tables of %1+").arg(q.tables.minimum_length);
      break;
    case Mode::Decompiled: q.decompiled_case = decompiled_case_->isChecked(); break;
  }
  if (q.text.isEmpty() && q.mode != Mode::Tables) {
    error = QString();
    return std::nullopt;
  }
  return q;
}

void SearchPanel::search() {
  if (running_) return;
  if (view_ == nullptr) return say(tr("Open a program to search it"));
  used_last_ = true;
  QString error;
  std::optional<Query> q = query_from_form(error);
  if (!q) {
    say(error);
    return;
  }
  // The scope's set, as things are now.
  ListingView& v = *view_;
  const program::Program& p = v.model().program();
  switch (q->within) {
    case InSelection:
      q->within_set = v.selection();
      if (q->within_set->empty()) {
        say(tr("Nothing is selected"));
        return;
      }
      break;
    case InBlock:
      if (const program::MemoryBlock* b = p.block_at(v.cursor_address())) {
        q->within_set.emplace();
        q->within_set->add(b->start, b->end());
      }
      break;
    case InFunction:
      if (const program::Function* f = v.model().function_containing(v.cursor_address())) {
        q->within_set.emplace();
        for (const auto& [first, last] : f->body) q->within_set->add(first, last);
      } else {
        say(tr("The cursor isn't in a function"));
        return;
      }
      break;
    case InTab: {
      const int t = tabs_->currentIndex();
      if (t < 0) {
        say(tr("There's no tab of matches to search within"));
        return;
      }
      q->within_set = tab_data_[static_cast<std::size_t>(t)]->hits;
      break;
    }
    default: break;
  }
  remember(*q);
  start(std::move(*q), tab_for_new_search());
}

int SearchPanel::tab_for_new_search() {
  // The unpinned tab, else a new one; the oldest unpinned ones go past search.tabs.max.
  for (int t = 0; t < tabs_->count(); ++t) {
    if (!tab_data_[static_cast<std::size_t>(t)]->pinned) return t;
  }
  const auto most = static_cast<int>(store_.get(keys::search_tabs_max));
  while (tabs_->count() >= most) {
    int victim = -1;
    for (int t = 0; t < tabs_->count() && victim < 0; ++t) {
      if (!tab_data_[static_cast<std::size_t>(t)]->pinned) victim = t;
    }
    if (victim < 0) victim = 0;
    close_tab(victim);
  }
  return add_tab(tr("Search"));
}

int SearchPanel::add_tab(const QString& title) {
  auto tab = std::make_unique<Tab>();
  tab->title = title;
  tab->table = new TablePanel(store_, "search", tr("Searching…"), this);
  tab->table->set_noun(tr("matches"), tr("match"));
  tab->table->set_bare_when_empty(true);
  tab->table->set_filter_in_footer();
  tab->table->set_empty({tr("No program open"), tr("Open a program to search it."), {}},
                        {tr("No matches"), tr("Nothing in the program matches. Another mode or a wider scope may find it."), {everywhere_, usual_}}, EmptyPicture::Search);
  connect(tab->table, &TablePanel::activated, this, [this](Address a) {
    used_last_ = true;
    Q_EMIT activated(a);
  });
  connect(tab->table, &TablePanel::picked, this, &SearchPanel::picked);
  connect(tab->table, &TablePanel::context_requested, this, [this](QPoint at) { tab_menu(tabs_->currentIndex(), at); });
  pages_->addWidget(tab->table);
  tab_data_.push_back(std::move(tab));
  // Not shown yet: whoever adds it brings it to the front when it's ready.
  const QSignalBlocker quiet(tabs_);
  const int at = tabs_->addTab(title);
  update_results_row();
  return at;
}

void SearchPanel::bring_front(int tab) {
  if (tab < 0 || static_cast<std::size_t>(tab) >= tab_data_.size()) return;
  {
    const QSignalBlocker quiet(tabs_);
    tabs_->setCurrentIndex(tab);
  }
  Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  pages_->setCurrentWidget(t.table);
  show_heading();
  say(t.status);
  shown_for_ = asked();
  update_stale();
  update_results_row();
  Q_EMIT hits_changed();
}

void SearchPanel::close_tab(int tab) {
  if (tab < 0 || static_cast<std::size_t>(tab) >= tab_data_.size()) return;
  if (running_ && tab == run_tab_) cancel();
  if (run_tab_ > tab) --run_tab_;
  std::unique_ptr<Tab> gone = std::move(tab_data_[static_cast<std::size_t>(tab)]);
  tab_data_.erase(tab_data_.begin() + tab);
  {
    const QSignalBlocker quiet(tabs_);
    tabs_->removeTab(tab);
  }
  pages_->removeWidget(gone->table);
  gone->table->deleteLater();
  update_results_row();
  if (tabs_->count() == 0) {
    pages_->setCurrentWidget(empty_);
    show_heading();
    Q_EMIT hits_changed();
  } else {
    bring_front(tabs_->currentIndex());
  }
}

void SearchPanel::show_tab(int tab) {
  if (tab < 0 || static_cast<std::size_t>(tab) >= tab_data_.size()) {
    pages_->setCurrentWidget(empty_);
    Q_EMIT hits_changed();
    return;
  }
  bring_front(tab);
  Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  // A kept query comes back as a tab and runs when it's looked at.
  if (t.pending && !running_ && view_ != nullptr) {
    const QJsonObject o = *t.pending;
    t.pending.reset();
    if (const std::optional<Mode> m = mode_named(o.value(QStringLiteral("mode")).toString())) set_mode(*m);
    set_text(o.value(QStringLiteral("text")).toString());
    QString error;
    if (std::optional<Query> q = query_from_form(error)) start(std::move(*q), tab);
  }
}

void SearchPanel::start(Query query, int tab) {
  if (view_ == nullptr || tab < 0) return;
  Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  t.query = query;
  t.title = query.text.left(40).replace(QLatin1Char('\n'), QStringLiteral("; "));
  if (t.title.isEmpty()) t.title = tr("Search");
  tabs_->setTabText(tab, t.title);
  tabs_->setTabToolTip(tab, mode_->text_of(mode_->find(static_cast<int>(query.mode))) + QStringLiteral(": ") + query.text);
  t.matches.clear();
  t.more = false;
  t.most = std::exchange(next_most_, 0);
  t.ran = true;
  t.counted = false;
  t.status.clear();
  t.foreign = false;
  t.document = document_;
  t.table->show_loading(tr("Searching…"));
  bring_front(tab);
  const std::size_t max = most_of(t);
  if (query.mode == Mode::Decompiled) {
    search_decompiled(std::move(query), tab);
    return;
  }
  if (query.replace) {
    auto found = changeset::find_replacements(view_->model(), query.replacement, max);
    t.replacements.clear();
    if (!found) {
      t.status = QString::fromStdString(found.error().message);
      say(t.status);
      t.table->clear(t.status);
      return;
    }
    t.replacements = std::move(found->rows);
    t.more = found->more;
    for (const changeset::ReplaceRow& r : t.replacements) {
      search::Match m;
      m.address = r.address.value_or(Address{});
      t.matches.push_back(std::move(m));
    }
    int errors = 0;
    for (const changeset::ReplaceRow& r : t.replacements) errors += r.status == changeset::ReplaceRow::Status::Error ? 1 : 0;
    const auto n = static_cast<int>(t.replacements.size());
    t.status = n == 0 ? tr("Nothing to replace")
                      : tr("%1 to replace%2%3")
                            .arg(number_text(n - errors))
                            .arg(errors > 0 ? tr(", %1 can't be").arg(number_text(errors)) : QString())
                            .arg(t.more ? tr(", the first of more") : QString());
    fill_table(t);
    say(t.status);
    update_results_row();
    Q_EMIT finished();
    Q_EMIT hits_changed();
    return;
  }
  search::Scope scope;
  scope.regions = query.regions;
  scope.within = query.within_set;
  listing::ListingModel& model = view_->model();
  Result<std::unique_ptr<search::Search>> made = fail(Errc::Internal, "no search");
  switch (query.mode) {
    case Mode::Bytes: made = search::find_bytes(model.program(), &model, query.bytes, scope, max); break;
    case Mode::Text: made = search::find_text(model, query.words, scope, max); break;
    case Mode::Instructions:
      if (query.similar) {
        search::ByteQuery b;
        b.text = query.text.toStdString();
        made = search::find_bytes(model.program(), &model, b, scope, max);
      } else if (query.wild) {
        made = search::find_assembly(model, query.assembly, scope, max);
      } else {
        made = search::find_sequence(model, query.sequence, scope, max);
      }
      break;
    case Mode::Scalars: made = search::find_scalars(model, query.scalars, scope, max); break;
    case Mode::References: made = search::find_references(model, query.references, scope, max); break;
    case Mode::Tables: made = analysis::find_address_tables(model, query.tables, scope, max); break;
    case Mode::Decompiled: break;
  }
  if (!made) {
    // Said once, under the field; the table has nothing to add.
    t.status = reason_text(made.error());
    say(t.status);
    t.table->clear(tr("Nothing to search for"));
    return;
  }
  run_ = std::move(*made);
  run_tab_ = tab;
  say(tr("Searching…"));
  set_running(true);
  step_search();
}

std::size_t SearchPanel::most_of(const Tab& tab) const { return std::max(tab.most, static_cast<std::size_t>(store_.get(keys::search_max_results))); }

void SearchPanel::show_more() {
  const int tab = tabs_->currentIndex();
  if (running_ || tab < 0 || static_cast<std::size_t>(tab) >= tab_data_.size()) return;
  const Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  if (!t.more || t.foreign) return;
  next_most_ = t.matches.size() * 4;
  start(t.query, tab);
}

void SearchPanel::step_search() {
  if (!run_) return;
  if (run_->step(std::chrono::milliseconds(kSlice))) {
    const std::string doing = run_->activity();
    say(doing.empty() ? tr("Searching… %1%").arg(run_->percent()) : QString::fromStdString(doing));
    go_->set_progress(doing.empty() ? run_->percent() / 100.0 : -1.0);
    if (run_tab_ >= 0 && static_cast<std::size_t>(run_tab_) < tab_data_.size() && tab_data_[static_cast<std::size_t>(run_tab_)]->table->loading()) {
      tab_data_[static_cast<std::size_t>(run_tab_)]->table->show_loading(said_);
    }
    step_timer_->start(0);
    return;
  }
  finish_search(false);
}

void SearchPanel::finish_search(bool canceled) {
  std::unique_ptr<search::Search> run = std::move(run_);
  const int tab = run_tab_;
  run_tab_ = -1;
  if (run == nullptr || tab < 0 || static_cast<std::size_t>(tab) >= tab_data_.size()) {
    set_running(false);
    return;
  }
  Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  // What a canceled search found so far stays.
  t.matches = run->results().matches;
  t.more = run->results().more;
  const std::size_t n = t.matches.size();
  if (!run->results().problem.empty()) {
    t.status = QString::fromStdString(run->results().problem);
  } else if (canceled) {
    t.status = tr("Canceled: %n match(es) so far", nullptr, static_cast<int>(n));
  } else if (n == 0) {
    t.status = tr("No matches");
    t.counted = true;
  } else {
    t.status = found_text(n, t.more);
    t.counted = true;
  }
  fill_table(t);
  if (tabs_->currentIndex() == tab) say(t.status);
  set_running(false);
  if (tabs_->currentIndex() == tab) Q_EMIT hits_changed();
}

void SearchPanel::search_decompiled(Query query, int tab) {
  if (document_ == nullptr) {
    say(tr("The program isn't open"));
    return;
  }
  const QRegularExpression regex(query.text, query.decompiled_case ? QRegularExpression::NoPatternOption : QRegularExpression::CaseInsensitiveOption);
  if (!regex.isValid()) {
    say(regex.errorString());
    return;
  }
  const std::size_t max = most_of(*tab_data_[static_cast<std::size_t>(tab)]);
  const std::optional<AddressSet> scope = query.within_set;
  auto found = std::make_shared<std::vector<search::Match>>();
  const QPointer<SearchPanel> self(this);
  say(tr("Decompiling…"));
  set_running(true);
  decompiling_ = true;
  run_tab_ = tab;
  document_->decompile_all([self, found, regex, scope, max](const program::Function& f, const DecompiledResult& result, std::size_t done, std::size_t total) {
    if (self == nullptr || result.function == nullptr || (scope && !scope->contains(f.entry))) return;
    const decomp::HighTree* tree = result.function->tree ? &*result.function->tree : nullptr;
    for (const decomp::CLine& line : result.function->lines) {
      std::string text;
      Address at = f.entry;
      for (const decomp::CToken& token : line.tokens) {
        text += token.text;
        if (tree != nullptr && token.op >= 0 && at == f.entry) {
          if (const int op = tree->op(static_cast<std::uint32_t>(token.op)); op >= 0) at = tree->ops[static_cast<std::size_t>(op)].address;
        }
      }
      const QString shown = QString::fromStdString(text);
      if (!regex.match(shown).hasMatch()) continue;
      search::Match m;
      m.address = at;
      m.text = shown.trimmed().toStdString();
      found->push_back(std::move(m));
    }
    self->say(tr("Decompiled %1 of %2: %3").arg(number_text(static_cast<std::int64_t>(done)), number_text(static_cast<std::int64_t>(total)), found_text(found->size(), false)));
    if (found->size() >= max) self->document_->cancel_decompile_all();
  }, [self, found, max, tab](bool complete) {
    if (self == nullptr) return;
    self->decompiling_ = false;
    self->run_tab_ = -1;
    if (tab >= static_cast<int>(self->tab_data_.size())) {
      self->set_running(false);
      return;
    }
    Tab& t = *self->tab_data_[static_cast<std::size_t>(tab)];
    t.more = found->size() >= max;
    t.matches = std::move(*found);
    const auto n = static_cast<int>(t.matches.size());
    t.status = !complete && !t.more ? tr("Stopped before every function was decompiled: %n match(es) so far", nullptr, n)
               : n == 0             ? tr("No matches")
                                    : found_text(t.matches.size(), t.more);
    t.counted = complete || t.more;
    self->fill_table(t);
    if (self->tabs_->currentIndex() == tab) self->say(t.status);
    self->set_running(false);
    if (self->tabs_->currentIndex() == tab) Q_EMIT self->hits_changed();
  });
}

void SearchPanel::fill_table(Tab& tab) {
  tab.hits.clear();
  for (const search::Match& m : tab.matches) {
    if (m.address.valid()) tab.hits.add(m.address, Address{m.address.space, m.address.offset + std::max<std::uint64_t>(m.length, 1) - 1});
  }
  if (view_ == nullptr) return;
  listing::ListingModel* model = &view_->model();
  auto rows = std::make_shared<std::vector<search::Match>>(tab.matches);
  const auto row = [rows](int r) -> const search::Match& { return (*rows)[static_cast<std::size_t>(r)]; };
  const auto cached = [n = static_cast<int>(rows->size())](std::function<QString(int)> make) {
    auto texts = std::make_shared<std::vector<std::optional<QString>>>(static_cast<std::size_t>(n));
    return [texts, make = std::move(make)](int r) {
      auto& t = (*texts)[static_cast<std::size_t>(r)];
      if (!t) t = make(r);
      return *t;
    };
  };
  const auto by_address = [row](int a, int b) { return row(a).address < row(b).address; };
  const auto location = [row](int r) { return QString::fromStdString(program::ghidra_address_string(row(r).address)); };
  const auto label = cached([model, row](int r) {
    if (const program::Symbol* s = model->primary_symbol(row(r).address)) return QString::fromStdString(model->symbols().shown_name(*s));
    return model->has_dynamic_symbol(row(r).address) ? QString::fromStdString(model->dynamic_name(row(r).address)) : QString();
  });
  const auto code_unit = cached([model, row](int r) {
    const Address at = model->containing(row(r).address).value_or(row(r).address);
    return QString::fromStdString(model->code_unit_text(at));
  });
  const auto function = cached([model, row](int r) {
    const program::Function* f = model->function_containing(row(r).address);
    return f == nullptr ? QString() : QString::fromStdString(model->symbols().shown_name(*f->symbol));
  });
  if (tab.query.replace) {
    auto replacements = std::make_shared<std::vector<changeset::ReplaceRow>>(tab.replacements);
    const auto rep = [replacements](int r) -> const changeset::ReplaceRow& { return (*replacements)[static_cast<std::size_t>(r)]; };
    TableRows t;
    t.count = static_cast<int>(replacements->size());
    t.address = [rep](int r) { return rep(r).address; };
    t.columns.emplace_back("original", tr("Original"), [rep](int r) { return QString::fromStdString(rep(r).original); });
    t.columns.emplace_back("preview", tr("Preview"), [rep](int r) { return QString::fromStdString(rep(r).preview); });
    t.columns.emplace_back("action", tr("Action"), [rep](int r) { return QString::fromStdString(rep(r).action); });
    t.columns.emplace_back("type", tr("Type"), [rep](int r) { return QString::fromStdString(rep(r).type); });
    t.columns.emplace_back("path", tr("Path"), [rep](int r) { return QString::fromStdString(rep(r).path); });
    t.columns.emplace_back("location", tr("Location"), [rep](int r) {
      return rep(r).address ? QString::fromStdString(program::ghidra_address_string(*rep(r).address)) : QString();
    }, std::function<bool(int, int)>{}, false, true);
    t.columns.emplace_back("status", tr("Status"), [rep](int r) {
      const changeset::ReplaceRow& x = rep(r);
      if (x.status == changeset::ReplaceRow::Status::Ok) return QString();
      return (x.status == changeset::ReplaceRow::Status::Error ? tr("Can't: ") : tr("Note: ")) + QString::fromStdString(x.message);
    });
    t.tinted = "status";
    t.tint = [rep](int r) -> std::string_view {
      const changeset::ReplaceRow& x = rep(r);
      return x.status == changeset::ReplaceRow::Status::Error ? "ui.error" : x.status == changeset::ReplaceRow::Status::Warning ? "ui.warning" : "";
    };
    t.stretch = "status";
    t.all_columns = true;
    tab.table->set_rows(std::move(t));
    return;
  }
  TableRows t;
  t.count = static_cast<int>(rows->size());
  t.address = [row](int r) { return std::optional<Address>(row(r).address); };
  t.columns.emplace_back("location", tr("Location"), location, by_address, false, true);
  switch (tab.query.mode) {
    case Mode::Bytes:
    case Mode::Instructions:
      if (tab.query.mode == Mode::Instructions && !tab.query.similar) {
        t.columns.emplace_back("label", tr("Label"), label);
        t.columns.emplace_back("match", tr("Instructions"), [row](int r) { return QString::fromStdString(row(r).text); }, std::function<bool(int, int)>{}, false, true);
        if (tab.query.wild) {
          t.columns.emplace_back("bytes", tr("Match Bytes"), [row](int r) { return hex_of(row(r).bytes); }, std::function<bool(int, int)>{}, false, true);
        }
        t.columns.emplace_back("function", tr("Function"), function);
        t.stretch = "match";
        break;
      }
      t.columns.emplace_back("label", tr("Label"), label);
      t.columns.emplace_back("bytes", tr("Match Bytes"), [row](int r) { return hex_of(row(r).bytes); }, std::function<bool(int, int)>{}, false, true);
      t.columns.emplace_back("value", tr("Match Value"), [row](int r) { return QString::fromStdString(row(r).text); });
      t.columns.emplace_back("code_unit", tr("Code Unit"), code_unit, std::function<bool(int, int)>{}, false, true);
      t.stretch = "code_unit";
      break;
    case Mode::Text:
    case Mode::Decompiled:
      t.columns.emplace_back("field", tr("Field"), [row](int r) { return QString::fromStdString(row(r).field); });
      t.columns.emplace_back("match", tr("Match"), [row](int r) { return QString::fromStdString(row(r).text); }, std::function<bool(int, int)>{}, false, true);
      t.columns.emplace_back("function", tr("Function"), function);
      t.stretch = "match";
      break;
    case Mode::Scalars:
      t.columns.emplace_back("code_unit", tr("Preview"), [row](int r) { return QString::fromStdString(row(r).text); }, std::function<bool(int, int)>{}, false, true);
      t.columns.emplace_back("hex", tr("Hex"), [row](int r) {
        const search::Match& m = row(r);
        const int bits = m.bits <= 0 || m.bits > 64 ? 64 : m.bits;
        const std::uint64_t mask = bits == 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << bits) - 1;
        return QStringLiteral("0x%1").arg(static_cast<std::uint64_t>(m.value.value_or(0)) & mask, 0, 16);
      }, [row](int a, int b) { return static_cast<std::uint64_t>(row(a).value.value_or(0)) < static_cast<std::uint64_t>(row(b).value.value_or(0)); }, true, true);
      t.columns.emplace_back("decimal", tr("Decimal"), [row](int r) { return QString::number(row(r).value.value_or(0)); },
                             [row](int a, int b) { return row(a).value.value_or(0) < row(b).value.value_or(0); }, true);
      t.columns.emplace_back("bits", tr("Bits"), [row](int r) { return QString::number(row(r).bits); }, [row](int a, int b) { return row(a).bits < row(b).bits; }, true);
      t.columns.emplace_back("function", tr("Function"), function);
      t.stretch = "code_unit";
      break;
    case Mode::References:
      t.columns.emplace_back("label", tr("Label"), label);
      t.columns.emplace_back("code_unit", tr("From Preview"), code_unit, std::function<bool(int, int)>{}, false, true);
      t.columns.emplace_back("to", tr("To"), [row](int r) { return row(r).to ? QString::fromStdString(program::ghidra_address_string(*row(r).to)) : QString(); },
                             [row](int a, int b) { return row(a).to < row(b).to; }, false, true);
      t.columns.emplace_back("kind", tr("Kind"), [row](int r) { return reference_words(row(r).field); });
      t.columns.emplace_back("stored", tr("Referenced"), [row](int r) { return row(r).value.value_or(0) != 0 ? tr("yes") : QString(); });
      t.stretch = "code_unit";
      break;
    case Mode::Tables:
      t.columns.emplace_back("label", tr("Label"), label);
      t.columns.emplace_back("data", tr("First Entry's Bytes"), [row](int r) { return QString::fromStdString(row(r).text); }, std::function<bool(int, int)>{}, false, true);
      t.columns.emplace_back("entries", tr("Entries"), [row](int r) { return QString::number(row(r).value.value_or(0)); },
                             [row](int a, int b) { return row(a).value.value_or(0) < row(b).value.value_or(0); }, true);
      t.stretch = "data";
      break;
  }
  t.all_columns = true;
  tab.table->set_rows(std::move(t));
}

bool SearchPanel::step(bool forward) {
  const int tab = tabs_->currentIndex();
  if (tab < 0 || view_ == nullptr) return false;
  const Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  if (t.matches.empty()) return false;
  const Address cursor = view_->cursor_address();
  const search::Match* to = nullptr;
  for (const search::Match& m : t.matches) {
    if (forward && m.address > cursor && (to == nullptr || m.address < to->address)) to = &m;
    if (!forward && m.address < cursor && (to == nullptr || m.address > to->address)) to = &m;
  }
  if (to == nullptr) {
    say(forward ? tr("No match after the cursor") : tr("No match before the cursor"));
    return true;
  }
  Q_EMIT activated(to->address);
  return true;
}

void SearchPanel::show_rows(TableRows rows, const QString& status, const QString& title, program::AddressSet hits) {
  cancel();
  const QString name = title.isEmpty() ? tr("Found") : title;
  int tab = -1;
  for (int i = 0; i < tabs_->count(); ++i) {
    if (tab_data_[static_cast<std::size_t>(i)]->foreign && !tab_data_[static_cast<std::size_t>(i)]->pinned) tab = i;
  }
  if (tab < 0) tab = add_tab(name);
  Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  t.foreign = true;
  t.counted = false;
  t.title = name;
  tabs_->setTabText(tab, name);
  t.matches.clear();
  t.hits = std::move(hits);
  t.document = document_;
  t.status = status;
  t.table->set_rows(std::move(rows));
  bring_front(tab);
  set_running(false);
}

void SearchPanel::tab_menu(int tab, const QPoint& global) {
  if (tab < 0 || static_cast<std::size_t>(tab) >= tab_data_.size()) return;
  Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  ItemMenu menu(this);
  menu.addAction(t.pinned ? tr("Unpin") : tr("Pin"), this, [this, tab, on = !t.pinned] { set_pinned(tab, on); });
  if (!t.foreign) {
    menu.addAction(tr("Search Again"), this, [this, tab] {
      if (!running_) start(tab_data_[static_cast<std::size_t>(tab)]->query, tab);
    });
  }
  if (t.query.replace) {
    menu.addAction(tr("Apply All"), this, [this, tab] {
      bring_front(tab);
      (void)apply_replacements(false);
    });
    menu.addAction(tr("Apply Selected"), this, [this, tab] {
      bring_front(tab);
      (void)apply_replacements(true);
    });
    menu.addSeparator();
  }
  if (t.query.mode == Mode::Scalars) {
    menu.addAction(tr("Set Equate…"), this, [this, tab] {
      bring_front(tab);
      set_equate();
    });
    menu.addSeparator();
  }
  if (t.query.mode == Mode::References) {
    menu.addAction(tr("Create Reference"), this, [this, tab] {
      bring_front(tab);
      reference_action(false);
    });
    menu.addAction(tr("Make Pointer"), this, [this, tab] {
      bring_front(tab);
      reference_action(true);
    });
    menu.addSeparator();
  }
  menu.addAction(tr("Select in Listing"), this, [this, tab] { select_in_listing(tab); });
  menu.addAction(tr("Select Functions"), this, [this, tab] { select_in_listing(tab, true); });
  menu.addAction(tr("Copy Rows"), this, [this, tab] { QApplication::clipboard()->setText(tab_data_[static_cast<std::size_t>(tab)]->table->selected_text()); });
  if (!t.foreign) {
    menu.addAction(tr("Export as CSV…"), this, [this, tab] { export_tab(tab, false); });
    menu.addAction(tr("Export as JSON…"), this, [this, tab] { export_tab(tab, true); });
  }
  // Combining with another tab, by where each match starts (Ghidra's combiners).
  ItemMenu* with = menu.addMenu(tr("Combine With"));
  for (int other = 0; other < tabs_->count(); ++other) {
    if (other == tab || tab_data_[static_cast<std::size_t>(other)]->foreign || t.foreign) continue;
    ItemMenu* ops = with->addMenu(tabs_->tabText(other));
    ops->addAction(tr("Union (either)"), this, [this, tab, other] { combine(tab, other, search::Combine::Union); });
    ops->addAction(tr("Intersection (both)"), this, [this, tab, other] { combine(tab, other, search::Combine::Intersect); });
    ops->addAction(tr("Difference (this, not that)"), this, [this, tab, other] { combine(tab, other, search::Combine::AMinusB); });
    ops->addAction(tr("Difference (that, not this)"), this, [this, tab, other] { combine(tab, other, search::Combine::BMinusA); });
    ops->addAction(tr("Either, not both"), this, [this, tab, other] { combine(tab, other, search::Combine::Xor); });
  }
  with->setEnabled(!with->isEmpty());
  menu.addSeparator();
  add_table_actions(menu, *t.table->view(), t.table->menu_column(), store_, t.title);
  menu.addSeparator();
  menu.addAction(tr("Close"), this, [this, tab] { close_tab(tab); });
  menu.exec(global);
}

void SearchPanel::combine(int a, int b, search::Combine how) {
  if (running_) return;
  const Tab& x = *tab_data_[static_cast<std::size_t>(a)];
  const Tab& y = *tab_data_[static_cast<std::size_t>(b)];
  std::vector<search::Match> together = search::combine(x.matches, y.matches, how);
  static const QStringList ops = {QString(), QStringLiteral("|"), QStringLiteral("&"), QStringLiteral("^"), QStringLiteral("-"), QStringLiteral("−")};
  const QString title = QStringLiteral("%1 %2 %3").arg(tabs_->tabText(a), how == search::Combine::BMinusA ? QStringLiteral("←") : ops.value(static_cast<int>(how)), tabs_->tabText(b));
  const int tab = add_tab(title);
  Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  t.query = x.query;
  t.query.text = title;
  t.matches = std::move(together);
  t.ran = true;
  t.document = document_;
  t.status = found_text(t.matches.size(), false);
  fill_table(t);
  bring_front(tab);
  set_pinned(tab, true);  // a combination isn't a search to take over
}

void SearchPanel::export_tab(int tab, bool json) {
  const Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  const QString path = QFileDialog::getSaveFileName(this, json ? tr("Export as JSON") : tr("Export as CSV"), QString(),
                                                    json ? tr("JSON lines (*.jsonl *.json)") : tr("CSV (*.csv)"));
  if (path.isEmpty()) return;
  QFile out(path);
  if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
    say(tr("Couldn't write %1").arg(path));
    return;
  }
  const auto csv = [](QString s) {
    if (s.contains(QLatin1Char(',')) || s.contains(QLatin1Char('"')) || s.contains(QLatin1Char('\n'))) s = QLatin1Char('"') + s.replace(QLatin1Char('"'), QStringLiteral("\"\"")) + QLatin1Char('"');
    return s;
  };
  if (!json) out.write("address,length,field,text,bytes,value,to\n");
  for (const search::Match& m : t.matches) {
    const QString address = QString::fromStdString(program::ghidra_address_string(m.address));
    const QString to = m.to ? QString::fromStdString(program::ghidra_address_string(*m.to)) : QString();
    if (json) {
      QJsonObject o{{QStringLiteral("address"), address}, {QStringLiteral("length"), static_cast<qint64>(m.length)}};
      if (!m.field.empty()) o.insert(QStringLiteral("field"), QString::fromStdString(m.field));
      if (!m.text.empty()) o.insert(QStringLiteral("text"), QString::fromStdString(m.text));
      if (!m.bytes.empty()) o.insert(QStringLiteral("bytes"), hex_of(m.bytes, m.bytes.size()).remove(QLatin1Char(' ')));
      if (m.value) o.insert(QStringLiteral("value"), static_cast<qint64>(*m.value));
      if (m.to) o.insert(QStringLiteral("to"), to);
      out.write(QJsonDocument(o).toJson(QJsonDocument::Compact) + "\n");
    } else {
      out.write(QStringLiteral("%1,%2,%3,%4,%5,%6,%7\n")
                    .arg(address)
                    .arg(m.length)
                    .arg(csv(QString::fromStdString(m.field)), csv(QString::fromStdString(m.text)), hex_of(m.bytes, m.bytes.size()).remove(QLatin1Char(' ')),
                         m.value ? QString::number(*m.value) : QString(), to)
                    .toUtf8());
    }
  }
  say(tr("%1 written to %2").arg(found_text(t.matches.size(), false), path));
}

void SearchPanel::select_in_listing(int tab, bool functions) {
  if (view_ == nullptr) return;
  const Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  AddressSet chosen;
  const std::vector<Address> picked = t.table->selected_addresses();
  if (picked.size() > 1) {
    for (const search::Match& m : t.matches) {
      if (std::ranges::find(picked, m.address) != picked.end()) chosen.add(m.address, Address{m.address.space, m.address.offset + std::max<std::uint64_t>(m.length, 1) - 1});
    }
  } else {
    chosen = t.hits;
  }
  // Select Functions: the bodies of the functions the matches are in, not the matches.
  if (functions) {
    AddressSet bodies;
    std::set<const program::Function*> seen;
    for (const auto& [first, last] : chosen.ranges()) {
      for (std::uint64_t o = first.offset;; ++o) {
        const program::Function* f = view_->model().function_containing(Address{first.space, o});
        if (f != nullptr && seen.insert(f).second) {
          for (const auto& [a, b] : f->body) bodies.add(a, b);
        }
        if (o >= last.offset || o - first.offset > 0x10000) break;  // a long match: its first part
      }
    }
    chosen = bodies;
  }
  view_->set_selection(chosen);
}

void SearchPanel::table_action(bool make) {
  const int tab = tabs_->currentIndex();
  if (tab < 0 || document_ == nullptr || view_ == nullptr) return;
  const Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  if (t.query.mode != Mode::Tables) {
    say(tr("Search for address tables first"));
    return;
  }
  std::vector<Address> tops = t.table->selected_addresses();
  if (tops.empty()) {
    say(tr("Select the tables in the results"));
    return;
  }
  const analysis::TableQuery query = t.query.tables;
  // One ChangeSet item, so it's one step of undo and the same as a script's or the AI's.
  nlohmann::json item = {{"op", make ? "address_table_make" : "address_table_disassemble"}, {"tops", nlohmann::json::array()},
                         {"minimum_length", query.minimum_length}, {"alignment", query.alignment}, {"skip", query.skip}, {"shifted", query.shifted}};
  for (const Address& a : tops) item["tops"].push_back({{"address", a.str()}});
  if (make) item["auto_label"] = true;
  const nlohmann::json set = {{"changeset", 1}, {"label", make ? "Make Address Table" : "Disassemble Address Tables"}, {"items", nlohmann::json::array({item})}};
  auto cs = changeset::from_json(set.dump());
  if (!cs) {
    say(QString::fromStdString(cs.error().message));
    return;
  }
  listing::ListingModel& model = document_->listing();
  const auto defined_at = [&](const Address& a) { return model.defined_unit(a).has_value(); };
  std::size_t before = 0;
  for (const Address& a : tops) before += defined_at(a) ? 1 : 0;
  if (auto done = document_->apply_changeset(*cs); !done) {
    say(QString::fromStdString(done.error().message));
    return;
  }
  if (!make) {
    say(tr("Disassembled from the tables' targets"));
    return;
  }
  std::size_t now = 0;
  for (const Address& a : tops) now += defined_at(a) ? 1 : 0;
  const int made = static_cast<int>(now - std::min(now, before));
  say(made == static_cast<int>(tops.size()) ? tr("%n table(s) made", nullptr, made)
                                                          : tr("%1 of %2 made; the rest are in the way of code or other data, or no longer tables").arg(made).arg(tops.size()));
}

void SearchPanel::similar_to_selection() {
  if (view_ == nullptr) return;
  set_mode(Mode::Instructions);
  instruction_kind_->setCurrentIndex(1);
  const AddressSet selection = view_->selection();
  Address first = view_->cursor_address(), last = first;
  if (!selection.empty()) {
    if (selection.ranges().size() > 1) {
      say(tr("Select one range of code"));
      return;
    }
    first = selection.first();
    last = selection.last();
  }
  auto pattern = search::instruction_pattern(view_->model(), first, last, instructions_only_->isChecked());
  if (!pattern) {
    say(QString::fromStdString(pattern.error().message));
    return;
  }
  pattern_ = std::move(*pattern);
  set_mask_from_chips();
  say(tr("%n row(s) from the selection", nullptr, static_cast<int>(pattern_->rows.size())));
}

void SearchPanel::set_mask_from_chips() {
  if (!pattern_) return;
  search::unmask_all(*pattern_);
  for (const auto& [b, kind] : masks_) {
    if (b->isChecked()) search::mask(*pattern_, kind);
  }
  const QString text = QString::fromStdString(search::combined(*pattern_).text());
  pattern_preview_->setText(text.left(160) + (text.size() > 160 ? QStringLiteral(" …") : QString()));
  pattern_preview_->setToolTip(text);
}

void SearchPanel::scalar_at_cursor() {
  if (view_ == nullptr) return;
  const Address at = view_->cursor_address();
  const std::vector<listing::ListingModel::ScalarOperand> scalars = view_->model().scalar_operands(at);
  if (scalars.empty()) {
    say(tr("There's no scalar at the cursor"));
    return;
  }
  // The scalar the cursor's text is, else the instruction's first.
  const listing::ListingModel::ScalarOperand* s = &scalars.front();
  const QString word = view_->cursor_text().trimmed();
  if (auto wanted = search::parse_scalars(word.toStdString()); wanted && wanted->ranges.size() == 1) {
    for (const auto& each : scalars) {
      const auto v = static_cast<search::ScalarQuery::Wide>(each.value);
      if (v == wanted->ranges.front().first) s = &each;
    }
  }
  set_mode(Mode::Scalars);
  set_text(s->value < 0 ? QString::number(s->value) : QStringLiteral("0x%1").arg(static_cast<std::uint64_t>(s->value), 0, 16));
  scalars_referenced_->setChecked(true);
  search();
}

void SearchPanel::find_scalar(const QString& text) {
  const auto wanted = search::parse_scalars(text.trimmed().toStdString());
  if (!wanted || wanted->ranges.size() != 1 || wanted->ranges.front().first != wanted->ranges.front().second) {
    say(tr("%1 isn't a value to look for").arg(text.trimmed()));
    return;
  }
  set_mode(Mode::Scalars);
  set_text(text.trimmed());
  scalars_referenced_->setChecked(true);
  search();
}

void SearchPanel::references_to_cursor() {
  if (view_ == nullptr) return;
  set_mode(Mode::References);
  const AddressSet selection = view_->selection();
  QStringList parts;
  if (!selection.empty()) {
    for (const AddressSet::Range& r : selection.ranges()) {
      parts << QString::fromStdString(r.first.str() + (r.first == r.last ? std::string() : ".." + r.last.str()));
    }
  } else {
    // The code unit at the cursor (Ghidra's), a single address when it's a byte.
    const Address at = view_->model().containing(view_->cursor_address()).value_or(view_->cursor_address());
    const Address end = view_->model().unit_end(at);
    parts << QString::fromStdString(at.str() + (end == at ? std::string() : ".." + end.str()));
  }
  set_text(parts.join(QStringLiteral(", ")));
}

void SearchPanel::set_replace(bool on, const QString& with, const std::vector<changeset::ReplaceKind>& kinds) {
  set_mode(Mode::Text);
  replace_toggle_->setChecked(on);
  replace_text_->setText(with);
  if (!kinds.empty()) {
    for (const auto& [b, ks] : replace_kinds_) {
      b->setChecked(std::ranges::any_of(ks, [&](changeset::ReplaceKind k) { return std::ranges::find(kinds, k) != kinds.end(); }));
    }
  }
  update_form();
}

bool SearchPanel::apply_replacements(bool selected_only) {
  const int tab = tabs_->currentIndex();
  if (tab < 0 || document_ == nullptr || view_ == nullptr) return false;
  Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  if (!t.query.replace) {
    say(tr("This tab isn't a replacement's"));
    return false;
  }
  std::vector<changeset::ReplaceRow> rows;
  if (selected_only) {
    // The rows selected, by the table's selection model (several may share an address, or have none).
    const QModelIndexList picked = t.table->view()->selectionModel()->selectedRows();
    for (const QModelIndex& index : picked) {
      const QString original = index.siblingAtColumn(0).data().toString();
      const QString preview = index.siblingAtColumn(1).data().toString();
      const QString path = index.siblingAtColumn(4).data().toString();
      for (const changeset::ReplaceRow& r : t.replacements) {
        if (QString::fromStdString(r.original) == original && QString::fromStdString(r.preview) == preview && QString::fromStdString(r.path) == path) {
          rows.push_back(r);
          break;
        }
      }
    }
    if (rows.empty()) {
      say(tr("Select the rows to apply"));
      return false;
    }
  } else {
    rows = t.replacements;
  }
  const changeset::ReplaceQuery& q = t.query.replacement;
  const changeset::ChangeSet cs = changeset::replacement_changeset(rows, "Replace \"" + q.find + "\" with \"" + q.replace + "\"");
  if (cs.items.empty()) {
    say(tr("Nothing there can be applied"));
    return false;
  }
  if (auto done = document_->apply_changeset(cs); !done) {
    say(QString::fromStdString(done.error().message));
    return false;
  }
  const QString said = tr("Replaced: %n change(s), one step of undo", nullptr, static_cast<int>(rows.size()));
  // What's left to replace, found again.
  start(t.query, tab);
  t.status = said;
  say(said);
  return true;
}

std::vector<const search::Match*> SearchPanel::selected_matches() const {
  std::vector<const search::Match*> out;
  const int tab = tabs_->currentIndex();
  if (tab < 0) return out;
  const Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
  const std::vector<Address> picked = t.table->selected_addresses();
  for (const search::Match& m : t.matches) {
    if (std::ranges::find(picked, m.address) != picked.end()) out.push_back(&m);
  }
  return out;
}

bool SearchPanel::set_equate(const QString& given) {
  if (document_ == nullptr) return false;
  std::vector<const search::Match*> rows = selected_matches();
  std::erase_if(rows, [](const search::Match* m) { return !m->field.starts_with("Operand "); });
  if (rows.empty()) {
    say(tr("Select scalars in instructions' operands: equates are set on operands"));
    return false;
  }
  QString name = given;
  if (name.isEmpty()) {
    // The scalars' value when they share one; a name an equate of another value has is refused.
    const auto value_text = [](std::int64_t v) -> QString {
      return v < 0 ? QStringLiteral("-0x") + QString::number(static_cast<std::uint64_t>(-v), 16) : QStringLiteral("0x") + QString::number(v, 16);
    };
    std::set<std::int64_t> values;
    for (const search::Match* m : rows) values.insert(m->value.value_or(0));
    std::map<std::string, std::int64_t> named;
    if (auto all = document_->program().equates()) {
      for (const program::Equate& e : *all) named.emplace(e.name, e.value);
    }
    const QString operands = tr("%n operand(s)", nullptr, static_cast<int>(rows.size()));
    Prompt p;
    p.title = values.size() == 1 ? tr("Set an equate for %1 on %2?").arg(value_text(*values.begin()), operands) : tr("Set an equate on %1?").arg(operands);
    p.accept = tr("Set equate");
    p.hint = tr("The name the operand shows in place of the value");
    if (values.size() == 1) {
      for (const auto& [n, v] : named) {
        if (v == *values.begin()) p.completions << QString::fromStdString(n);
      }
      p.suggestions = true;
    }
    p.check = [named = std::move(named), values, value_text](const QString& typed) {
      const auto it = named.find(typed.trimmed().toStdString());
      if (it == named.end() || (values.size() == 1 && *values.begin() == it->second)) return QString();
      return tr("An equate named %1 already exists, for %2").arg(typed.trimmed(), value_text(it->second));
    };
    const std::optional<QString> typed = prompt(this, p);
    if (!typed || typed->trimmed().isEmpty()) return false;
    name = *typed;
  }
  changeset::ChangeSet cs;
  cs.label = "Set Equate " + name.trimmed().toStdString();
  for (const search::Match* m : rows) {
    changeset::Item it;
    it.op = "equate_set";
    it.fields = {{"address", changeset::Value::text(m->address.str())},
                 {"op_index", changeset::Value::integer(std::stoi(m->field.substr(8)))},
                 {"value", changeset::Value::integer(m->value.value_or(0))},
                 {"name", changeset::Value::text(name.trimmed().toStdString())}};
    cs.items.push_back(std::move(it));
  }
  if (auto done = document_->apply_changeset(cs); !done) {
    say(QString::fromStdString(done.error().message));
    return false;
  }
  say(tr("Equate %1 set on %n operand(s)", nullptr, static_cast<int>(rows.size())).arg(name.trimmed()));
  return true;
}

bool SearchPanel::reference_action(bool pointer) {
  if (document_ == nullptr) return false;
  const std::vector<const search::Match*> rows = selected_matches();
  if (rows.empty()) {
    say(tr("Select the possible references"));
    return false;
  }
  changeset::ChangeSet cs;
  cs.label = pointer ? "Make Pointer" : "Create Reference";
  for (const search::Match* m : rows) {
    if (!m->to) continue;
    changeset::Item it;
    if (pointer) {
      // A pointer, or an image-base offset (Ghidra's ImageBaseOffset32), where undefined bytes are.
      it.op = "create_data";
      it.fields = {{"address", changeset::Value::text(m->address.str())},
                   {"type", changeset::Value::text(m->field == "Image-relative" ? "ImageBaseOffset32" : "pointer")},
                   {"clear", changeset::Value::text("undefined")}};
    } else {
      if (m->value.value_or(0) != 0) continue;  // there already
      it.op = "ref_memory";
      it.fields = {{"from", changeset::Value::text(m->address.str())},
                   {"to", changeset::Value::text(m->to->str())},
                   {"op_index", changeset::Value::integer(0)},
                   {"type", changeset::Value::text("DATA")}};
    }
    cs.items.push_back(std::move(it));
  }
  if (cs.items.empty()) {
    say(tr("They're referenced already"));
    return false;
  }
  if (auto done = document_->apply_changeset(cs); !done) {
    say(QString::fromStdString(done.error().message));
    return false;
  }
  say(pointer ? tr("%n pointer(s) made", nullptr, static_cast<int>(cs.items.size())) : tr("%n reference(s) made", nullptr, static_cast<int>(cs.items.size())));
  return true;
}

// --- kept queries: per project, in the sidecar; results aren't kept.

void SearchPanel::remember(const Query& q) {
  if (q.mode == Mode::Instructions && q.similar) return;  // a selection's pattern isn't a query to type again
  Kept k;
  k.mode = q.mode;
  k.text = q.text;
  k.program = document_ != nullptr ? document_->path().toStdString() : std::string();
  QJsonObject o;
  if (q.mode == Mode::Bytes) o.insert(QStringLiteral("format"), QString::fromUtf8(search::format_name(q.bytes.format)));
  if (q.mode == Mode::Text) o.insert(QStringLiteral("match"), QString::fromUtf8(search::match_name(q.words.match)));
  if (q.mode == Mode::Instructions && q.wild) o.insert(QStringLiteral("kind"), QStringLiteral("assembly"));
  k.options = QJsonDocument(o).toJson(QJsonDocument::Compact).toStdString();
  for (auto it = kept_.begin(); it != kept_.end(); ++it) {
    if (it->mode == k.mode && it->text == k.text) {
      k.pinned = it->pinned;
      kept_.erase(it);
      break;
    }
  }
  kept_.insert(kept_.begin(), std::move(k));
  // The oldest go, unless pinned.
  while (kept_.size() > kKept) {
    auto victim = std::find_if(kept_.rbegin(), kept_.rend(), [](const Kept& x) { return !x.pinned; });
    if (victim == kept_.rend()) break;
    kept_.erase(std::next(victim).base());
  }
  save_history();
}

void SearchPanel::load_history() {
  kept_.clear();
  if (sidecar_.empty()) return;
  QFile in(QString::fromStdString((std::filesystem::path(sidecar_) / "search.json").string()));
  if (!in.open(QIODevice::ReadOnly)) return;
  for (const QJsonValue& v : QJsonDocument::fromJson(in.readAll()).object().value(QStringLiteral("queries")).toArray()) {
    const QJsonObject o = v.toObject();
    const std::optional<Mode> m = mode_named(o.value(QStringLiteral("mode")).toString());
    if (!m) continue;
    Kept k;
    k.mode = *m;
    k.text = o.value(QStringLiteral("text")).toString();
    k.program = o.value(QStringLiteral("program")).toString().toStdString();
    k.pinned = o.value(QStringLiteral("pinned")).toBool();
    k.options = QJsonDocument(o.value(QStringLiteral("options")).toObject()).toJson(QJsonDocument::Compact).toStdString();
    kept_.push_back(std::move(k));
  }
}

void SearchPanel::save_history() {
  if (sidecar_.empty()) return;
  QJsonArray queries;
  for (const Kept& k : kept_) {
    queries.append(QJsonObject{{QStringLiteral("mode"), QString::fromLatin1(mode_id(k.mode))},
                               {QStringLiteral("text"), k.text},
                               {QStringLiteral("program"), QString::fromStdString(k.program)},
                               {QStringLiteral("pinned"), k.pinned},
                               {QStringLiteral("options"), QJsonDocument::fromJson(QByteArray::fromStdString(k.options)).object()}});
  }
  std::error_code ec;
  std::filesystem::create_directories(sidecar_, ec);
  QFile out(QString::fromStdString((std::filesystem::path(sidecar_) / "search.json").string()));
  if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) return;
  out.write(QJsonDocument(QJsonObject{{QStringLiteral("version"), 1}, {QStringLiteral("queries"), queries}}).toJson());
}

void SearchPanel::restore_pinned() {
  if (document_ == nullptr) return;
  const std::string program = document_->path().toStdString();
  for (const Kept& k : kept_) {
    if (!k.pinned || k.program != program) continue;
    const int tab = add_tab(k.text.left(40));
    Tab& t = *tab_data_[static_cast<std::size_t>(tab)];
    t.pinned = true;
    tabs_->setTabIcon(tab, icon("pin"));
    QJsonObject o = QJsonDocument::fromJson(QByteArray::fromStdString(k.options)).object();
    o.insert(QStringLiteral("mode"), QString::fromLatin1(mode_id(k.mode)));
    o.insert(QStringLiteral("text"), k.text);
    t.pending = o;
    t.query.mode = k.mode;
    t.query.text = k.text;
    t.status = tr("Pinned: searched when you look at it");
    t.table->clear(t.status);
  }
  if (tabs_->count() == 0) return;
  bring_front(0);
  // The front one is looked at already if the panel's showing.
  if (isVisible()) {
    QTimer::singleShot(0, this, [self = QPointer<SearchPanel>(this)] {
      if (self != nullptr && self->tabs_->count() > 0) self->show_tab(self->tabs_->currentIndex());
    });
  }
}

void SearchPanel::showEvent(QShowEvent* e) {
  QWidget::showEvent(e);
  const int tab = tabs_->currentIndex();
  if (tab >= 0 && tab_data_[static_cast<std::size_t>(tab)]->pending) show_tab(tab);
}

}  // namespace geryon::ui
