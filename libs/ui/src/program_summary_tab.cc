#include "geryon/ui/program_summary_tab.hh"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QHeaderView>
#include <QLabel>
#include <QListWidget>
#include <QStackedWidget>
#include <QPushButton>
#include <QTabWidget>
#include <QTableWidget>
#include <QHBoxLayout>
#include <QJsonObject>
#include <QTextBrowser>
#include <QTextDocument>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>
#include <algorithm>
#include <map>
#include <set>

#include "geryon/changeset/changeset.hh"
#include "geryon/compat/compat.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

QString esc(const std::string& s) { return QString::fromStdString(s).toHtmlEscaped(); }

}  // namespace

ProgramSummaryTab::ProgramSummaryTab(settings::Store& store, std::shared_ptr<ProgramDocument> document, QWidget* parent)
    : EditorTab(parent), store_(store), document_(std::move(document)) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  auto* bar = new QHBoxLayout;
  bar->setContentsMargins(space(Space::S), space(Space::XS), space(Space::S), space(Space::XS));
  const auto button = [&](const QString& text, std::string_view icon_name) {
    auto* b = new QToolButton(this);
    b->setText(text);
    b->setIcon(icon(icon_name));
    b->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    bar->addWidget(b);
    return b;
  };
  connect(button(tr("Run Checks"), "list-checks"), &QToolButton::clicked, this, [this] { refresh(true); });
  connect(button(tr("Copy as Text"), "copy"), &QToolButton::clicked, this, [this] { QApplication::clipboard()->setText(text()); });
  connect(button(tr("Copy as Markdown"), "copy"), &QToolButton::clicked, this, [this] { QApplication::clipboard()->setText(markdown()); });
  bar->addStretch(1);
  view_ = new QTextBrowser(this);
  view_->setOpenLinks(false);
  view_->setFrameShape(QFrame::NoFrame);
  connect(view_, &QTextBrowser::anchorClicked, this, [this](const QUrl& url) {
    if (url.scheme() == QLatin1String("panel")) Q_EMIT panel_wanted(url.path());
    if (url.scheme() != QLatin1String("address")) return;
    if (const std::size_t at = url.path().toULong(); at < addresses_.size()) Q_EMIT address_wanted(addresses_[at]);
  });
  pages_ = new QTabWidget(this);
  pages_->setDocumentMode(true);
  auto* summary = new QWidget(pages_);
  auto* summary_layout = new QVBoxLayout(summary);
  summary_layout->setContentsMargins(0, 0, 0, 0);
  summary_layout->addLayout(bar);
  summary_layout->addWidget(view_, 1);
  pages_->addTab(summary, tr("Summary"));
  // Program Options: the program's option lists, as Ghidra's Program Options edits
  // them, and Ghidra's Processor Options, kept with the program's settings.
  auto* options = new QWidget(pages_);
  options->setObjectName(QStringLiteral("ProgramOptions"));
  auto* options_layout = new QVBoxLayout(options);
  auto* split = new QHBoxLayout;
  lists_ = new QListWidget(options);
  lists_->setObjectName(QStringLiteral("ProgramOptionLists"));
  lists_->setMaximumWidth(240);
  split->addWidget(lists_);
  option_pages_ = new QStackedWidget(options);
  split->addWidget(option_pages_, 1);
  options_layout->addLayout(split, 1);
  auto* processor = new QWidget(option_pages_);
  auto* processor_layout = new QVBoxLayout(processor);
  processor_layout->setContentsMargins(0, 0, 0, 0);
  auto* about = new QLabel(tr("The processor context the disassembler starts from where the language's specs and the program's stored values say "
                              "nothing (Ghidra's Processor Options). An empty value leaves the language's default."),
                           processor);
  about->setWordWrap(true);
  processor_layout->addWidget(about);
  options_ = new QTableWidget(0, 4, processor);
  options_->setObjectName(QStringLiteral("ProgramOptionsTable"));
  options_->setHorizontalHeaderLabels({tr("Field"), tr("Bits"), tr("Value"), tr("Language default")});
  options_->horizontalHeader()->setStretchLastSection(true);
  options_->verticalHeader()->hide();
  processor_layout->addWidget(options_, 1);
  option_pages_->addWidget(processor);
  connect(lists_, &QListWidget::currentRowChanged, option_pages_, &QStackedWidget::setCurrentIndex);
  auto* options_bar = new QHBoxLayout;
  radix_ = new QComboBox(options);
  radix_->addItems({tr("Hex"), tr("Decimal")});
  connect(radix_, &QComboBox::currentIndexChanged, this, [this] { fill_program_options(); });
  options_bar->addWidget(radix_);
  options_status_ = new QLabel(options);
  options_bar->addWidget(options_status_, 1);
  auto* restore = new QPushButton(tr("Restore defaults"), options);
  connect(restore, &QPushButton::clicked, this, [this] { options_status_->setText(restore_program_options()); });
  options_bar->addWidget(restore);
  auto* apply = new QPushButton(tr("Apply"), options);
  connect(apply, &QPushButton::clicked, this, [this] {
    QString error = apply_program_options();
    if (error.isEmpty()) error = apply_stored_options();
    options_status_->setText(error.isEmpty() ? tr("Kept for this program") : error);
  });
  options_bar->addWidget(apply);
  options_layout->addLayout(options_bar);
  pages_->addTab(options, tr("Program Options"));
  layout->addWidget(pages_, 1);
  refresh(store_.get(keys::checks_after_analysis) && document_ != nullptr && document_->loaded());
  fill_program_options();
}

void ProgramSummaryTab::show_program_options() {
  fill_program_options();
  pages_->setCurrentIndex(1);
}

QTableWidget* ProgramSummaryTab::option_table(const QString& list) const {
  const auto it = list_tables_.find(list);
  return it != list_tables_.end() ? it->second : nullptr;
}

void ProgramSummaryTab::show_option_list(const QString& list) {
  for (int row = 0; row < lists_->count(); ++row) {
    if (lists_->item(row)->text() == list) lists_->setCurrentRow(row);
  }
}

namespace {

/// OptionType's stored ordinal as option_set names it ("STRING_TYPE" is "string").
QString option_type_name(const compat::Profile& profile, int type) {
  for (const compat::IdEntry& e : profile.option_types) {
    if (e.id != type) continue;
    QString name = QString::fromUtf8(e.name.data(), static_cast<qsizetype>(e.name.size())).toLower();
    if (name.endsWith(QLatin1String("_type"))) name.chop(5);
    return name;
  }
  return {};
}

/// A stored option's value as it's read: a date is stored in milliseconds.
QString shown_option(const QString& type, const std::string& value) {
  const QString text = QString::fromStdString(value);
  bool ok = false;
  const qint64 ms = type == QLatin1String("date") ? text.toLongLong(&ok) : 0;
  return ok ? date_text(QDateTime::fromMSecsSinceEpoch(ms)) : text;
}

/// The types a value is typed in as text; the rest are shown as they're stored.
bool typed_in(const QString& type) {
  return type == QLatin1String("int") || type == QLatin1String("long") || type == QLatin1String("string") || type == QLatin1String("double") ||
         type == QLatin1String("float") || type == QLatin1String("boolean") || type == QLatin1String("file");
}

}  // namespace

void ProgramSummaryTab::fill_stored_options() {
  // A page for each list the program stores, after the Processor page: its options by name.
  while (option_pages_->count() > 1) {
    QWidget* page = option_pages_->widget(1);
    option_pages_->removeWidget(page);
    page->deleteLater();
  }
  list_tables_.clear();
  const QString shown = lists_->currentItem() != nullptr ? lists_->currentItem()->text() : QString();
  lists_->clear();
  lists_->addItem(tr("Processor"));
  if (document_ == nullptr || !document_->loaded()) return;
  const program::Program& p = document_->program();
  const bool read_only = !document_->read_only_reason().isEmpty();
  std::map<QString, std::vector<const program::StoredOption*>> by_list;
  for (const program::StoredOption& o : p.options()) by_list[QString::fromStdString(o.list)].push_back(&o);
  for (auto& [list, options] : by_list) {
    std::ranges::sort(options, {}, &program::StoredOption::name);
    auto* table = new QTableWidget(static_cast<int>(options.size()), 3, option_pages_);
    table->setObjectName(QStringLiteral("ProgramOptionList"));
    table->setHorizontalHeaderLabels({tr("Option"), tr("Type"), tr("Value")});
    table->horizontalHeader()->setStretchLastSection(true);
    table->verticalHeader()->hide();
    for (int row = 0; row < static_cast<int>(options.size()); ++row) {
      const program::StoredOption& o = *options[static_cast<std::size_t>(row)];
      const QString type = option_type_name(p.profile(), o.type);
      auto* name = new QTableWidgetItem(QString::fromStdString(o.name));
      name->setFlags(name->flags() & ~Qt::ItemIsEditable);
      auto* kind = new QTableWidgetItem(type);
      kind->setFlags(kind->flags() & ~Qt::ItemIsEditable);
      auto* value = new QTableWidgetItem(shown_option(type, o.value));
      value->setData(Qt::UserRole, value->text());  // as shown, to see what's changed
      if (read_only || !typed_in(type)) value->setFlags(value->flags() & ~Qt::ItemIsEditable);
      table->setItem(row, 0, name);
      table->setItem(row, 1, kind);
      table->setItem(row, 2, value);
    }
    table->resizeColumnsToContents();
    option_pages_->addWidget(table);
    lists_->addItem(list);
    list_tables_[list] = table;
  }
  show_option_list(shown.isEmpty() ? tr("Processor") : shown);
}

QString ProgramSummaryTab::apply_stored_options() {
  if (document_ == nullptr || !document_->loaded()) return tr("The program is still opening");
  changeset::ChangeSet cs;
  cs.label = "Program Options";
  for (const auto& [list, table] : list_tables_) {
    for (int row = 0; row < table->rowCount(); ++row) {
      const QTableWidgetItem* value = table->item(row, 2);
      const QString text = value->text(), type = table->item(row, 1)->text(), name = table->item(row, 0)->text();
      if (text == value->data(Qt::UserRole).toString()) continue;
      // What the type reads (Options' setters refuse the rest).
      bool ok = true;
      if (type == QLatin1String("int")) (void)text.toInt(&ok);
      if (type == QLatin1String("long")) (void)text.toLongLong(&ok);
      if (type == QLatin1String("double") || type == QLatin1String("float")) (void)text.toDouble(&ok);
      if (type == QLatin1String("boolean")) ok = text == QLatin1String("true") || text == QLatin1String("false");
      if (!ok) return tr("%1: %2 isn't a %3").arg(name, text, type);
      changeset::Item item;
      item.op = "option_set";
      item.fields = {{"list", changeset::Value::text(list.toStdString())},
                     {"name", changeset::Value::text(name.toStdString())},
                     {"type", changeset::Value::text(type.toStdString())},
                     {"value", changeset::Value::text(text.toStdString())}};
      cs.items.push_back(std::move(item));
    }
  }
  if (cs.items.empty()) return {};
  if (auto done = document_->apply_changeset(cs); !done) return QString::fromStdString(done.error().message);
  fill_stored_options();
  refresh();
  return {};
}

void ProgramSummaryTab::fill_program_options() {
  fill_stored_options();
  options_->setRowCount(0);
  if (document_ == nullptr || !document_->loaded()) return;
  const program::Program& p = document_->program();
  const program::RegisterModel& registers = p.registers();
  // The values set, by field.
  std::map<std::string, std::uint64_t> set;
  const auto kept = program::processor_options_context(registers, store_.get(keys::processor_options, document_->settings_context()));
  const bool hex = radix_->currentIndex() == 0;
  const auto shown = [&](std::uint64_t v) { return hex ? QStringLiteral("0x%1").arg(v, 0, 16) : QString::number(v); };
  const program::Address at = p.image_base();
  for (const program::Register& r : registers.all()) {
    if (!r.context || registers.is_base(r)) continue;
    const int row = options_->rowCount();
    options_->insertRow(row);
    auto* name = new QTableWidgetItem(QString::fromStdString(r.name));
    name->setFlags(name->flags() & ~Qt::ItemIsEditable);
    auto* bits = new QTableWidgetItem(QString::number(r.bit_length));
    bits->setFlags(bits->flags() & ~Qt::ItemIsEditable);
    QString value;
    if (kept) {
      const program::RegisterValue mine = kept->as(r);
      if (mine.has_value()) value = shown(mine.unsigned_value());
    }
    QString fallback;
    if (const auto d = p.default_context(r, at)) {
      const program::RegisterValue theirs = d->as(r);
      if (theirs.has_value()) fallback = shown(theirs.unsigned_value());
    }
    auto* language = new QTableWidgetItem(fallback);
    language->setFlags(language->flags() & ~Qt::ItemIsEditable);
    options_->setItem(row, 0, name);
    options_->setItem(row, 1, bits);
    options_->setItem(row, 2, new QTableWidgetItem(value));
    options_->setItem(row, 3, language);
  }
  options_->resizeColumnsToContents();
}

QString ProgramSummaryTab::apply_program_options() {
  if (document_ == nullptr || !document_->loaded()) return tr("The program is still opening");
  const program::RegisterModel& registers = document_->program().registers();
  settings::StringList values;
  for (int row = 0; row < options_->rowCount(); ++row) {
    const QString name = options_->item(row, 0)->text();
    QString text = options_->item(row, 2) != nullptr ? options_->item(row, 2)->text().trimmed() : QString();
    if (text.isEmpty()) continue;
    bool ok = false;
    const std::uint64_t v = text.startsWith(QLatin1String("0x"), Qt::CaseInsensitive) ? text.mid(2).toULongLong(&ok, 16) : text.toULongLong(&ok, radix_->currentIndex() == 0 ? 16 : 10);
    const program::Register* r = registers.find(name.toStdString());
    if (!ok || r == nullptr) return tr("%1: %2 isn't a value").arg(name, text);
    if (r->bit_length < 64 && v >= (std::uint64_t{1} << r->bit_length)) return tr("%1 has %n bit(s): %2 doesn't fit", nullptr, r->bit_length).arg(name, text);
    values.push_back(name.toStdString() + "=0x" + QString::number(v, 16).toStdString());
  }
  const std::string& program = document_->settings_context().program;
  if (program.empty()) return tr("The program's settings have nowhere to be kept");
  if (auto r = store_.set(keys::processor_options.name, values, settings::Scope::Program, program); !r) return QString::fromStdString(r.error().message);
  if (save_program_settings_) {
    if (auto r = save_program_settings_(); !r) return QString::fromStdString(r.error().message);
  }
  fill_program_options();
  return {};
}

QString ProgramSummaryTab::restore_program_options() {
  if (document_ == nullptr) return {};
  const std::string& program = document_->settings_context().program;
  if (program.empty()) return {};
  if (auto r = store_.reset(keys::processor_options.name, settings::Scope::Program, program); !r) return QString::fromStdString(r.error().message);
  if (save_program_settings_) {
    if (auto r = save_program_settings_(); !r) return QString::fromStdString(r.error().message);
  }
  fill_program_options();
  return {};
}

QString ProgramSummaryTab::title() const { return tr("Summary: %1").arg(document_ != nullptr ? document_->path().section(QLatin1Char('/'), -1) : QString()); }
QString ProgramSummaryTab::short_title() const { return document_ != nullptr ? document_->path().section(QLatin1Char('/'), -1) : title(); }
QString ProgramSummaryTab::kind_word() const { return tr("summary"); }
QString ProgramSummaryTab::tip() const { return document_ != nullptr ? document_->path() : QString(); }
QJsonObject ProgramSummaryTab::save() const { return {{QStringLiteral("kind"), QStringLiteral("summary")}, {QStringLiteral("program"), document_ != nullptr ? document_->path() : QString()}}; }
QString ProgramSummaryTab::text() const { return view_->document()->toPlainText(); }
QString ProgramSummaryTab::markdown() const { return view_->document()->toMarkdown(); }

void ProgramSummaryTab::refresh(bool checks) {
  if (document_ == nullptr || !document_->loaded()) {
    view_->setHtml(tr("<p>The program is still opening.</p>"));
    return;
  }
  const listing::ListingModel& m = document_->listing();
  const program::Program& p = m.program();
  const auto option = [&](const char* name) { return p.option("Program Information", name).value_or(""); };
  const ThemeManager* tm = ThemeManager::instance();
  const auto color = [&](const char* token) { return tm != nullptr ? tm->color(token).name() : palette().color(QPalette::Text).name(); };
  const QFont code = code_font();
  const QString code_span = QStringLiteral("<span style=\"font-family:'%1'\">%2</span>").arg(code.family());
  const auto in_code = [&](const QString& text) { return code_span.arg(text.toHtmlEscaped()); };
  addresses_.clear();
  const auto address = [&](program::Address a) {
    addresses_.push_back(a);
    return QStringLiteral("<a href=\"address:%1\">%2</a>").arg(addresses_.size() - 1).arg(in_code(QString::fromStdString(program::ghidra_address_string(a))));
  };
  // Every list's names in a column of one width, flush with the headings.
  constexpr int kNames = 200;
  const QString cell = QStringLiteral("<td style=\"padding:%1px %2px %1px 0\"").arg(space(Space::XS) / 2).arg(space(Space::M));
  const QString list = QStringLiteral("<table cellspacing=\"0\" cellpadding=\"0\">"), end = QStringLiteral("</table>");
  QString html;
  const auto row = [&](const QString& key, const QString& value) {
    html += QStringLiteral("<tr>") + cell + QStringLiteral(" width=\"%1\"><b>%2</b></td>").arg(kNames).arg(key) + cell + QStringLiteral(">%1</td></tr>").arg(value);
  };
  html += QStringLiteral("<h2>%1</h2>").arg(esc(p.name()));
  // Identity.
  html += QStringLiteral("<h3>%1</h3>").arg(tr("Identity")) + list;
  row(tr("Format"), esc(option("Executable Format")));
  row(tr("Language"), esc(p.language_id()));
  row(tr("Compiler"), esc(p.compiler_spec_id()));
  row(tr("Endian"), p.big_endian() ? tr("big") : tr("little"));
  row(tr("Address size"), tr("%n bit(s)", nullptr, p.addresses().default_space() != nullptr ? static_cast<int>(p.addresses().default_space()->bits) : 0));
  row(tr("Image base"), address(p.image_base()));
  html += end;
  // Origin, and what else the program's own list has, each once.
  std::set<std::string, std::less<>> said{"Executable Format"};
  const auto option_row = [&](const program::StoredOption& o) {
    const bool hash = o.name.ends_with("MD5") || o.name.ends_with("SHA256");
    row(esc(o.name), hash ? in_code(QString::fromStdString(o.value)) : shown_option(option_type_name(p.profile(), o.type), o.value).toHtmlEscaped());
  };
  html += QStringLiteral("<h3>%1</h3>").arg(tr("Origin")) + list;
  for (const char* name : {"Executable Location", "FSRL", "Executable MD5", "Executable SHA256", "Created With Ghidra Version", "Date Created"}) {
    for (const program::StoredOption& o : p.options()) {
      if (o.list != "Program Information" || o.name != name || o.value.empty()) continue;
      option_row(o);
      said.insert(o.name);
    }
  }
  html += end;
  // What's in it: each count opens its panel.
  std::uint64_t instructions = 0, data = 0, functions = 0;
  for (const program::MemoryBlock& b : p.blocks()) {
    for (const auto& u : m.defined_units(b.start, b.end())) (u.instruction ? instructions : data) += 1;
  }
  for (const program::Function& f : m.functions().all()) {
    if (!f.external) ++functions;
  }
  html += QStringLiteral("<h3>%1</h3>").arg(tr("Contents")) + list;
  const auto counted = [&](const QString& what, std::uint64_t n, const char* panel) { row(what, QStringLiteral("<a href=\"panel:%1\">%2</a>").arg(QLatin1String(panel), number_text(static_cast<std::int64_t>(n)))); };
  counted(tr("Memory blocks"), p.blocks().size(), "memory_map");
  counted(tr("Functions"), functions, "functions");
  counted(tr("Instructions"), instructions, "functions");
  counted(tr("Defined data"), data, "data");
  counted(tr("Symbols"), m.symbols().all().size(), "symbol_table");
  html += end;
  // Memory, and how much of each block is code or data. In a narrow tab names and an overlay's
  // addresses wrap; titles, numbers and plain addresses are whole.
  const QString whole = QString(cell).replace(QStringLiteral("style=\""), QStringLiteral("style=\"white-space:nowrap; "));
  const QString last = QStringLiteral("<td align=\"right\" style=\"white-space:nowrap; padding:%1px 0\">").arg(space(Space::XS) / 2);
  const auto head = [&](const QString& text, bool number = false) { return whole + QStringLiteral(" align=\"%1\"><b>%2</b></td>").arg(number ? QStringLiteral("right") : QStringLiteral("left"), text); };
  html += QStringLiteral("<h3>%1</h3>").arg(tr("Memory")) + list + QStringLiteral("<tr>") + cell + QStringLiteral(" width=\"%1\"><b>%2</b></td>").arg(kNames).arg(tr("Block")) +
          head(tr("Start")) + head(tr("Size"), true) + head(tr("Permissions")) + last + QStringLiteral("<b>%1</b></td></tr>").arg(tr("Defined"));
  for (const program::MemoryBlock& b : p.blocks()) {
    std::uint64_t defined = 0;
    for (const auto& u : m.defined_units(b.start, b.end())) defined += u.last.offset - u.first.offset + 1;
    // MemoryBlockDB's flags: read 4, write 2, execute 1.
    QString perm = QStringLiteral("rwx");
    if ((b.flags & 4) == 0) perm[0] = QLatin1Char('-');
    if ((b.flags & 2) == 0) perm[1] = QLatin1Char('-');
    if ((b.flags & 1) == 0) perm[2] = QLatin1Char('-');
    const double share = b.length > 0 ? static_cast<double>(defined) / static_cast<double>(b.length) : 0;
    const auto number = [&](const QString& text) { return whole + QStringLiteral(" align=\"right\">%1</td>").arg(text); };
    html += QStringLiteral("<tr>") + cell + QStringLiteral(">%1</td>").arg(esc(b.name)) + (b.start.space == p.addresses().default_space() ? whole : cell) + QStringLiteral(">%1</td>").arg(address(b.start)) +
            number(count_text(static_cast<std::int64_t>(b.length), "byte(s)")) + whole + QStringLiteral(">%1</td>").arg(in_code(perm)) + last + percent_text(share) + QStringLiteral("</td></tr>");
  }
  html += end;
  // Ghidra's Validate Program checks, and Geryon's, when asked.
  findings_.clear();
  if (checks) {
    // Offcut references into code (OffcutReferencesValidator): to inside an instruction, at most 100.
    int offcut = 0;
    for (const auto& [from, refs] : m.references().from()) {
      for (const program::Reference& r : refs) {
        if (offcut >= 100) break;
        const auto u = m.defined_unit(r.to);
        if (u && u->instruction && u->first != r.to) ++offcut;
      }
    }
    findings_ << (offcut > 0 ? tr("warn: %n offcut reference(s) into code", nullptr, offcut) : tr("pass: no offcut references into code"));
    // Percent analyzed (PercentAnalyzedValidator), its threshold a setting.
    std::uint64_t exec = 0, defined = 0;
    for (const program::MemoryBlock& b : p.blocks()) {
      if ((b.flags & 1) == 0 || !b.initialized()) continue;
      exec += b.length;
      for (const auto& u : m.defined_units(b.start, b.end())) defined += u.last.offset - u.first.offset + 1;
    }
    const double share = exec > 0 ? static_cast<double>(defined) / static_cast<double>(exec) : 1.0;
    const double threshold = store_.get(keys::checks_analyzed_threshold);
    findings_ << (share < threshold ? tr("warn: %1 of executable memory is analyzed, under %2").arg(percent_text(share), percent_text(threshold))
                                    : tr("pass: %1 of executable memory is analyzed").arg(percent_text(share)));
    // Red flags (RedFlagsValidator): Error bookmarks; and Geryon's: bad instructions.
    int errors = 0, bad = 0;
    if (auto marks = p.bookmarks()) {
      for (const program::Bookmark& b : *marks) {
        if (b.type == "Error") ++errors;
        if (b.category == "Bad Instruction") ++bad;
      }
    }
    findings_ << (errors > 0 ? tr("error: %n Error bookmark(s)", nullptr, errors) : tr("pass: no Error bookmarks"));
    if (bad > 0) findings_ << tr("warn: %n bad instruction(s) flagged", nullptr, bad);
    // Overlapping functions: two whose bodies share an address.
    int overlapping = 0;
    program::AddressSet seen;
    for (const program::Function& f : m.functions().all()) {
      if (f.external) continue;
      bool clash = false;
      for (const auto& [first, last] : f.body) {
        if (seen.intersects(first, last)) clash = true;
      }
      for (const auto& [first, last] : f.body) seen.add(first, last);
      overlapping += clash ? 1 : 0;
    }
    findings_ << (overlapping > 0 ? tr("warn: %n function(s) overlap another", nullptr, overlapping) : tr("pass: no functions overlap"));
    // Externals no library holds a path for.
    int unresolved = 0;
    for (const program::Function& f : m.functions().all()) {
      if (!f.external || f.symbol == nullptr) continue;
      const std::string path = m.symbols().path(*f.symbol);
      if (path.find("::") == std::string::npos || path.starts_with("<EXTERNAL>::")) ++unresolved;
    }
    if (unresolved > 0) findings_ << tr("warn: %n external function(s) in no library", nullptr, unresolved);
    html += tr("<h3>Checks</h3><ul>");
    for (const QString& f : findings_) {
      const char* tone = f.startsWith(QLatin1String("pass")) ? "ui.success" : f.startsWith(QLatin1String("warn")) ? "ui.warning" : "ui.error";
      html += QStringLiteral("<li><span style=\"color:%1\">%2</span></li>").arg(color(tone), f.toHtmlEscaped());
    }
    html += QStringLiteral("</ul>");
  } else {
    html += tr("<p><i>Run Checks for Ghidra's Validate Program checks and Geryon's own.</i></p>");
  }
  // The rest of the program's own list.
  html += QStringLiteral("<h3>%1</h3>").arg(tr("Program Information")) + list;
  for (const program::StoredOption& o : p.options()) {
    if (o.list == "Program Information" && !said.contains(o.name)) option_row(o);
  }
  html += end;
  view_->setHtml(html);
}

}  // namespace geryon::ui
