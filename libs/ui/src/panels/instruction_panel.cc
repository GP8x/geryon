#include "geryon/ui/instruction_panel.hh"

#include <QDesktopServices>
#include <QDir>
#include <QLabel>
#include <QProcess>
#include <QStandardPaths>
#include <QTextBrowser>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

#include <filesystem>
#include <functional>

#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/context_flow.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

using program::Address;

QString qs(const std::string& s) { return QString::fromStdString(s); }
QString esc(const std::string& s) { return qs(s).toHtmlEscaped(); }

QString hex_bytes(const std::vector<std::uint8_t>& bytes) {
  QStringList out;
  for (const std::uint8_t b : bytes) out << QStringLiteral("%1").arg(b, 2, 16, QLatin1Char('0'));
  return out.join(QLatin1Char(' '));
}

/// A theme token's color, for the HTML.
QString token(std::string_view name) {
  const ThemeManager* themes = ThemeManager::instance();
  return themes != nullptr ? themes->color(name).name() : QString();
}

/// The operands' own colors in the bit grid, in turn: the script layers' six.
QString operand_color(std::size_t i) {
  static constexpr std::string_view kTokens[] = {"overlay.script_1", "overlay.script_2", "overlay.script_3", "overlay.script_4", "overlay.script_5", "overlay.script_6"};
  return token(kTokens[i % std::size(kTokens)]);
}

QString section(const QString& title) {
  return QStringLiteral("<h4 style='margin:%2px 0 %3px 0'>%1</h4>").arg(title.toHtmlEscaped()).arg(space(Space::S)).arg(metrics::tight);
}

}  // namespace

InstructionPanel::InstructionPanel(settings::Store& store, QWidget* parent) : QWidget(parent), store_(store) {
  setObjectName(QStringLiteral("InstructionPanel"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  QHBoxLayout* bar = bar_layout();
  title_ = new PanelAbout(store_, this);
  pin_ = title_->add_pin(tr("Pin this instruction (Ghidra's Dynamic Update off)"));
  bar->addWidget(title_);
  QToolButton* manual = bar_icon("book-open", tr("Processor Manual"), tr("the mnemonic's page"), this);
  bar->addWidget(manual);
  QToolButton* pcode = bar_icon("binary", tr("P-code"), tr("the panel with this instruction's p-code"), this);
  bar->addWidget(pcode);
  layout->addLayout(bar);
  text_ = new QTextBrowser(this);
  text_->setOpenLinks(false);
  text_->setOpenExternalLinks(false);
  stack_ = new EmptyStack(text_, this);
  layout->addWidget(stack_, 1);
  connect(pin_, &QToolButton::toggled, this, [this](bool on) { set_pinned(on); });
  connect(manual, &QToolButton::clicked, this, [this] {
    if (const QString said = open_manual(); !said.isEmpty()) Q_EMIT message(said);
  });
  connect(pcode, &QToolButton::clicked, this, &InstructionPanel::pcode_wanted);
  connect(text_, &QTextBrowser::anchorClicked, this, &InstructionPanel::link);
}

void InstructionPanel::set_view(ListingView* view, std::shared_ptr<ProgramDocument> document) {
  if (document != document_) {
    pinned_ = false;
    pin_->setChecked(false);
    address_.reset();
  }
  view_ = view;
  document_ = std::move(document);
  refresh();
}

void InstructionPanel::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  refresh();
}

void InstructionPanel::set_pinned(bool pinned) {
  pinned_ = pinned;
  if (pin_->isChecked() != pinned) pin_->setChecked(pinned);
  if (!pinned) refresh();
}

void InstructionPanel::refresh() {
  if (pinned_ && address_) return show_at(*address_);
  if (view_ == nullptr || document_ == nullptr || !document_->loaded()) {
    address_.reset();
    title_->set({});
    text_->clear();
    if (!opening_.isEmpty()) return stack_->show_working(tr("Opening %1").arg(opening_), tr("Reading the program"));
    stack_->show_empty(EmptyPicture::Code, tr("No program open"), tr("Open a program to see how its instructions are made."));
    return;
  }
  listing::ListingModel& model = document_->listing();
  const Address at = model.containing(view_->cursor_address()).value_or(view_->cursor_address());
  address_ = at;
  show_at(at);
}

QString InstructionPanel::html() const { return text_->toHtml(); }

void InstructionPanel::show_at(Address a) {
  if (document_ == nullptr || !isVisible()) return;
  listing::ListingModel& model = document_->listing();
  program::InstructionReader& reader = model.instruction_reader();
  const program::InstructionReader::Stored* stored = reader.find(a);
  if (stored == nullptr) {
    title_->set(tr("no instruction at"), qs(program::ghidra_address_string(a)));
    text_->clear();
    stack_->show_empty(EmptyPicture::Code, tr("No instruction here"), tr("Put the cursor on an instruction to see its operands, encoding and constructors."));
    return;
  }
  auto got = reader.view(*stored);
  if (!got) {
    text_->clear();
    stack_->show_empty(EmptyPicture::Code, tr("Can't read the instruction"), qs(got.error().message));
    return;
  }
  const program::Instruction& insn = **got;
  title_->set({}, QStringLiteral("%1  %2").arg(qs(program::ghidra_address_string(a)), qs(insn.text())));
  const std::vector<std::uint32_t> words = reader.context_at(a);
  QString h;
  // Summary.
  h += section(tr("Summary"));
  h += QStringLiteral("<table cellspacing=2>");
  const auto row = [&h](const QString& name, const QString& value) {
    h += QStringLiteral("<tr><td style='padding-right:14px'><i>%1</i></td><td>%2</td></tr>").arg(name.toHtmlEscaped(), value);
  };
  row(tr("Mnemonic"), tr("<code>%1</code> (%n operand(s))", nullptr, static_cast<int>(insn.operands.size())).arg(esc(insn.mnemonic)));
  row(tr("Address"), QStringLiteral("<code>%1</code>").arg(esc(program::ghidra_address_string(a))));
  QString flow = esc(insn.flow_type());
  if (insn.flow_override() != 0) flow += QStringLiteral(" <b>%1</b>").arg(tr("(flow override; the prototype's is %1)").arg(esc(insn.proto_flow)));
  row(tr("Flow"), flow);
  QString fall = insn.proto_falls ? tr("falls through") : tr("doesn't fall through");
  if (insn.fallthrough_overridden()) fall += QStringLiteral(" <b>%1</b>").arg(tr("(fall-through override)"));
  row(tr("Fall-through"), fall);
  if (insn.delay_slot_bytes > 0) row(tr("Delay slot"), tr("%n byte(s)", nullptr, insn.delay_slot_bytes));
  if (insn.in_delay_slot) row(tr("In a delay slot"), tr("yes"));
  QString length = QString::number(insn.length);
  if (insn.length != insn.proto_length) length += QStringLiteral(" <b>%1</b>").arg(tr("(length override; parsed %1)").arg(insn.proto_length));
  row(tr("Length"), length);
  row(tr("Prototype"), QStringLiteral("<code>%1</code>").arg(QString::number(insn.shape, 16)));
  if (const program::Function* f = model.function_containing(a)) {
    row(tr("Function"), esc(model.symbols().shown_name(*f->symbol)));
  }
  h += QStringLiteral("</table>");

  // Context: each field, those off the language's default marked.
  const program::Register* base = reader.context_register();
  if (base != nullptr) {
    const program::Program& p = model.program();
    program::ContextFlow flow_ctx(p, base, model.register_context());
    const program::ContextValue defaults = flow_ctx.default_value(a);
    QString rows;
    for (const program::Register& r : p.registers().all()) {
      if (!r.context || &r == base || &p.registers().base(r) != base) continue;
      const auto value = model.register_context().value(r, a);
      const std::uint64_t now = value ? value->unsigned_value() : program::RegisterValue::of(r, *base, defaults.value).unsigned_value();
      const std::uint64_t by_default = program::RegisterValue::of(r, *base, defaults.value).unsigned_value();
      const bool off = now != by_default;
      rows += QStringLiteral("<tr><td style='padding-right:14px'>%1</td><td><code>%2</code></td><td>%3</td></tr>")
                  .arg(esc(r.name), QStringLiteral("0x%1").arg(now, 0, 16), off ? QStringLiteral("<b>%1</b>").arg(tr("not the default (0x%1)").arg(by_default, 0, 16)) : QString());
    }
    if (!rows.isEmpty()) h += section(tr("Context")) + QStringLiteral("<table cellspacing=2>") + rows + QStringLiteral("</table>");
  }

  // Operands, and the masks the encoding grid draws.
  const auto masks = reader.masks_at(a, words);
  h += section(tr("Operands"));
  h += QStringLiteral("<table cellspacing=2 border=0><tr><th align=left>#</th><th align=left>%1</th><th align=left>%2</th><th align=left>%3</th><th align=left>%4</th><th align=left>%5</th></tr>")
           .arg(tr("Operand"), tr("Scalar"), tr("Address"), tr("Register"), tr("Mask"));
  for (std::size_t i = 0; i < insn.operands.size(); ++i) {
    const QString scalar = i < insn.op_scalar.size() && insn.op_scalar[i] ? QStringLiteral("0x%1").arg(insn.op_scalar[i]->value, 0, 16) : QString();
    const QString address = i < insn.op_address.size() && insn.op_address[i] ? qs(program::ghidra_address_string(*insn.op_address[i])) : QString();
    const QString reg = i < insn.op_register.size() && insn.op_register[i] != nullptr ? qs(insn.op_register[i]->name) : QString();
    const QString mask = masks && i < masks->operands.size() ? hex_bytes(masks->operands[i]) : QString();
    h += QStringLiteral("<tr><td><span style='color:%1'>■</span> %2</td><td><code>%3</code></td><td><code>%4</code></td><td><code>%5</code></td><td>%6</td><td><code>%7</code></td></tr>")
             .arg(operand_color(i))
             .arg(i)
             .arg(esc(insn.default_operand(i)), scalar.toHtmlEscaped(), address.toHtmlEscaped(), reg.toHtmlEscaped(), mask);
  }
  h += QStringLiteral("</table>");

  // Encoding: every bit, an operand's in its color, what picks the constructors shaded.
  const std::vector<std::uint8_t> bytes = model.bytes(a, insn.length);
  h += section(tr("Encoding"));
  h += QStringLiteral("<p><code>%1</code></p>").arg(hex_bytes(bytes));
  if (masks) {
    h += QStringLiteral("<table cellspacing=0 cellpadding=2 style='border-collapse:collapse'>");
    for (std::size_t b = 0; b < bytes.size(); ++b) {
      h += QStringLiteral("<tr><td style='padding-right:8px'><code>+%1</code></td>").arg(b);
      for (int bit = 7; bit >= 0; --bit) {
        const bool set = ((bytes[b] >> bit) & 1) != 0;
        QString style = QStringLiteral("border:1px solid %1;").arg(token("ui.border"));
        for (std::size_t o = 0; o < masks->operands.size(); ++o) {
          if (b < masks->operands[o].size() && ((masks->operands[o][b] >> bit) & 1) != 0) style += QStringLiteral("background:%1;color:%2;").arg(operand_color(o), token("ui.bright_text"));
        }
        if (b < masks->pattern.size() && ((masks->pattern[b] >> bit) & 1) != 0) style += QStringLiteral("font-weight:bold;background:%1;").arg(token("ui.mid"));
        h += QStringLiteral("<td align=center style='%1'><code>%2</code></td>").arg(style, set ? QStringLiteral("1") : QStringLiteral("0"));
      }
      h += QStringLiteral("</tr>");
    }
    h += QStringLiteral("</table><p><i>%1</i> <code>%2</code></p>").arg(tr("Instruction mask:"), hex_bytes(masks->instruction));
  }

  // Constructors: SLEIGH's choices, each to its source line.
  if (auto tree = reader.constructors_at(a, words)) {
    const std::filesystem::path sla_dir = reader.language_description().sla_file.parent_path();
    QString list;
    std::function<void(const lang::ConstructorNode&, int)> walk = [&](const lang::ConstructorNode& n, int depth) {
      if (n.constructor < 0) return;
      std::filesystem::path file = n.file;
      if (!file.empty() && file.is_relative()) file = sla_dir / file;
      const QString where = n.file.empty() ? QString() : QStringLiteral("%1:%2").arg(qs(std::filesystem::path(n.file).filename().string())).arg(n.line);
      const QString shown = where.isEmpty() ? tr("(no source line)") : QStringLiteral("<a href='source:%1#%2'>%3</a>").arg(QString::fromUtf8(QUrl::toPercentEncoding(qs(file.string())))).arg(n.line).arg(where.toHtmlEscaped());
      list += QStringLiteral("<div style='margin-left:%1px'><code>%2</code> %3</div>").arg(depth * 16).arg(esc(n.table_name), shown);
      for (const lang::ConstructorNode& c : n.operands) walk(c, depth + 1);
    };
    walk(*tree, 0);
    if (!list.isEmpty()) h += section(tr("Constructors")) + list;
  }
  h += QStringLiteral("<p><a href='pcode:'>%1</a></p>").arg(tr("Its p-code, in the P-code panel"));
  text_->setHtml(with_code_font(h));
  stack_->show_content();
}

void InstructionPanel::link(const QUrl& url) {
  const QString text = url.toString();
  if (text.startsWith(QLatin1String("source:"))) {
    const QString rest = text.mid(7);
    const qsizetype hash = rest.lastIndexOf(QLatin1Char('#'));
    Q_EMIT source_wanted(QUrl::fromPercentEncoding(rest.left(hash).toUtf8()), rest.mid(hash + 1).toInt());
  } else if (text.startsWith(QLatin1String("pcode:"))) {
    Q_EMIT pcode_wanted();
  }
}

QString InstructionPanel::open_manual() {
  if (document_ == nullptr || !address_) return tr("No instruction");
  listing::ListingModel& model = document_->listing();
  program::InstructionReader& reader = model.instruction_reader();
  const program::InstructionReader::Stored* stored = reader.find(*address_);
  if (stored == nullptr) return tr("The cursor isn't on an instruction");
  auto insn = reader.view(*stored);
  if (!insn) return qs(insn.error().message);
  const std::filesystem::path index = reader.language_description().manual_index;
  if (index.empty()) return tr("The language names no processor manual");
  const auto page = lang::manual_page(index, (*insn)->mnemonic);
  if (!page) return tr("The language's manual index %1 can't be read").arg(qs(index.string()));
  // The PDF beside the index, else in one of instruction.manual.dirs (the install is often
  // read-only).
  std::filesystem::path pdf = page->pdf;
  std::error_code ec;
  if (!std::filesystem::exists(pdf, ec)) {
    for (const std::string& dir : store_.get(keys::instruction_manual_dirs)) {
      QString folder = qs(dir);
      if (folder.startsWith(QLatin1String("~/"))) folder = QDir::homePath() + folder.mid(1);
      const std::filesystem::path there = std::filesystem::path(folder.toStdString()) / page->pdf.filename();
      if (std::filesystem::exists(there, ec)) {
        pdf = there;
        break;
      }
    }
  }
  if (!std::filesystem::exists(pdf, ec)) {
    return tr("%1 isn't installed (Ghidra ships no manuals): put %2 in %3 or a folder of instruction.manual.dirs, then try again.")
        .arg(qs(page->description), qs(page->pdf.filename().string()), qs(page->pdf.parent_path().string()));
  }
  std::string viewer = store_.get(keys::instruction_manual_viewer);
  const QString file = qs(pdf.string()), at = qs(page->page.empty() ? std::string("1") : page->page);
  if (viewer == "auto") {
    // A viewer that opens at a page, else the desktop's for PDFs.
    if (!QStandardPaths::findExecutable(QStringLiteral("evince")).isEmpty()) {
      viewer = "evince -i {page} {file}";
    } else if (!QStandardPaths::findExecutable(QStringLiteral("okular")).isEmpty()) {
      viewer = "okular -p {page} {file}";
    } else if (!QStandardPaths::findExecutable(QStringLiteral("zathura")).isEmpty()) {
      viewer = "zathura -P {page} {file}";
    } else {
      QDesktopServices::openUrl(QUrl::fromLocalFile(file));
      return tr("Opened %1 (page %2: the desktop's viewer may not go to it)").arg(file, at);
    }
  }
  QStringList args = QProcess::splitCommand(qs(viewer));
  if (args.isEmpty()) return tr("instruction.manual.viewer is empty");
  for (QString& arg : args) arg.replace(QLatin1String("{file}"), file).replace(QLatin1String("{page}"), at);
  const QString program = args.takeFirst();
  if (!QProcess::startDetached(program, args)) return tr("%1 couldn't be started").arg(program);
  return tr("Opened %1 at page %2").arg(file, at);
}

}  // namespace geryon::ui
