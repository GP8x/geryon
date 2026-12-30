#include "geryon/ui/pcode_panel.hh"
#include "geryon/ui/item_menu.hh"

#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QMenu>
#include <QTextBrowser>
#include <QToolButton>
#include <QVBoxLayout>

#include "geryon/decomp/markup.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "../rows_filter.hh"

namespace geryon::ui {

namespace {

/// How many instructions the panel shows from the cursor.
constexpr int kInstructions = 200;

QString span(const QString& text, listing::Style style) {
  const ThemeManager* tm = ThemeManager::instance();
  const QString color = tm != nullptr ? tm->color(style_token(style)).name() : QString();
  return QStringLiteral("<span style='color:%1'>%2</span>").arg(color, text.toHtmlEscaped());
}

QString runs_html(const std::vector<listing::Run>& runs) {
  QString out;
  for (const listing::Run& r : runs) out += span(QString::fromStdString(r.text), r.style);
  return out;
}

}  // namespace

PcodePanel::PcodePanel(settings::Store& store, QWidget* parent) : QWidget(parent), store_(store) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  QHBoxLayout* bar = bar_layout();
  about_ = new PanelAbout(store_, this);
  variant_ = new ChoiceChip(tr("Which p-code: as the listing has it, or after a stage of the decompiler"), this);
  variant_->add(tr("Raw: as the listing (with overrides)"), QStringLiteral("listing"), tr("Raw"));
  variant_->add(tr("Raw: pure Sleigh"), QStringLiteral("sleigh"), tr("Raw, pure Sleigh"));
  variant_->add(tr("Raw: as the decompiler sees it"), QStringLiteral("decompiler"), tr("Raw, for the decompiler"));
  for (const auto& [style, label] : {std::pair{"decompile", tr("High: decompile (full)")}, {"normalize", tr("High: normalize (no type recovery)")},
                                     {"paramid", tr("High: paramid")}, {"register", tr("High: register")}, {"firstpass", tr("High: firstpass (SSA only)")}}) {
    variant_->add(label, QStringLiteral("high-") + QLatin1String(style), tr("High: %1").arg(QLatin1String(style)));
  }
  raw_ = bar_chip(tr("Raw varnodes"), tr("Varnodes by their space, offset and size, not by a register's or symbol's name"), false, this);
  filter_ = panel_filter(this);
  filter_->setToolTip(tr("By opcode"));
  compare_ = new ChoiceChip(tr("Another stage's p-code beside this one's, their differences marked"), this);
  compare_->add(tr("Nothing"), QString(), tr("Compare with"));
  for (const char* style : {"decompile", "normalize", "paramid", "register", "firstpass"}) compare_->add(QLatin1String(style), QLatin1String(style), tr("With %1").arg(QLatin1String(style)));
  compare_->set_plain(0);
  forward_ = bar_icon("arrow-right", tr("Forward"), tr("mark what the selected varnode flows into"), this);
  backward_ = bar_icon("arrow-left", tr("Backward"), tr("mark what flows into the selected varnode"), this);
  export_ = bar_icon("file-output", tr("Export"), tr("save the high p-code as text or JSON"), this);
  // The p-code graphs of the function shown, in its style.
  graph_ = bar_icon("workflow", tr("Graph"), tr("graph the high p-code: its control flow, its data flow, or a slice from the selected varnode"), this);
  graph_->setPopupMode(QToolButton::InstantPopup);
  auto* graphs = new ItemMenu(graph_);
  for (const auto& [kind, label] : {std::pair{"control_flow", tr("Control Flow")}, {"data_flow", tr("Data Flow")}, {"combined", tr("Data and Control Flow")},
                                    {"stages", tr("Stage Graphs")}, {"slice_forward", tr("Forward Slice of the Selected Varnode")},
                                    {"slice_backward", tr("Backward Slice of the Selected Varnode")}}) {
    const QString id = QLatin1String(kind);
    graphs->addAction(label, this, [this, id] { Q_EMIT graph_requested(id, QString::fromStdString(style_), selected_varnode_ref()); });
  }
  graph_->setMenu(graphs);
  for (QWidget* part : std::initializer_list<QWidget*>{about_, filter_, variant_, raw_, compare_, forward_, backward_, graph_, export_}) bar->addWidget(part);
  layout->addLayout(bar);
  text_ = new QTextBrowser(this);
  text_->setOpenLinks(false);
  text_->setFrameShape(QFrame::NoFrame);
  text_->setFont(code_font(store_));
  stack_ = new EmptyStack(text_, this);
  layout->addWidget(stack_, 1);

  const auto sync = [this] {
    variant_->set_current(std::max(0, variant_->find(QString::fromStdString(store_.get(keys::pcode_panel_variant)))));
    raw_->setChecked(store_.get(keys::pcode_panel_raw));
  };
  sync();
  const auto save = [this](std::string_view key, const settings::Value& v) {
    if (store_.set(key, v, settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  };
  connect(variant_, &ChoiceChip::picked, this, [this, save] {
    save(keys::pcode_panel_variant.name, variant_->current_data().toString().toStdString());
  });
  connect(raw_, &QAbstractButton::clicked, this, [save](bool on) { save(keys::pcode_panel_raw.name, on); });
  connect(text_, &QTextBrowser::anchorClicked, this, [this](const QUrl& url) {
    if (view_ == nullptr) return;
    if (url.scheme() == QLatin1String("varnode")) {
      const int picked = url.path().toInt();
      selected_ = picked == selected_ ? -1 : picked;
      slice_ = {};
      render_high();
      if (selected_ >= 0 && result_ != nullptr && result_->function != nullptr && result_->function->tree) {
        const decomp::HighTree& tree = *result_->function->tree;
        const decomp::HighVarnode& v = tree.varnodes[static_cast<std::size_t>(selected_)];
        const int def = v.def >= 0 ? static_cast<int>(tree.ops[static_cast<std::size_t>(v.def)].uniq) : -1;
        Q_EMIT high_selected(QString::fromStdString(style_), def, v.ref);
      }
      return;
    }
    if (auto a = view_->model().find(url.path().toStdString())) Q_EMIT activated(*a);
  });
  filtering_ = new RowsFilter(store_, filter_, nullptr, [this](const TextFilter&) {
    render_high();
    return 0;  // the blocks stay, whatever's in them
  });
  connect(compare_, &ChoiceChip::picked, this, &PcodePanel::refresh);
  connect(forward_, &QToolButton::clicked, this, [this] { slice(true); });
  connect(backward_, &QToolButton::clicked, this, [this] { slice(false); });
  connect(export_, &QToolButton::clicked, this, &PcodePanel::export_high);
  subscription_ = store_.subscribe([this, sync](const std::vector<std::string>& changed) {
    for (const std::string& k : changed) {
      if (k.starts_with("panels.pcode.") || k.starts_with("appearance.")) {
        QMetaObject::invokeMethod(this, [this, sync] {
          sync();
          text_->setFont(code_font(store_));
          refresh();
        }, Qt::QueuedConnection);
        return;
      }
    }
  });
  if (auto* themes = ThemeManager::instance()) connect(themes, &ThemeManager::changed, this, &PcodePanel::refresh);
  refresh();
}

void PcodePanel::set_view(ListingView* view, std::shared_ptr<ProgramDocument> document) {
  if (view != view_) seen_.reset();
  view_ = view;
  document_ = std::move(document);
  function_ = nullptr;
  result_ = other_ = nullptr;
  selected_ = -1;
  slice_ = {};
  ++request_;
  disconnect(document_connection_);
  if (document_ != nullptr) {
    document_connection_ = connect(document_.get(), &ProgramDocument::decompiler_changed, this, [this] {
      function_ = nullptr;
      result_ = other_ = nullptr;
      refresh();
    });
  }
  refresh();
}

void PcodePanel::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  refresh();
}

QString PcodePanel::text() const { return text_->toPlainText(); }

void PcodePanel::refresh() {
  if (!isVisible()) return;
  const std::string variant = store_.get(keys::pcode_panel_variant);
  const bool high = variant.starts_with("high-");
  for (QWidget* w : {static_cast<QWidget*>(filter_), static_cast<QWidget*>(compare_), static_cast<QWidget*>(forward_), static_cast<QWidget*>(backward_), static_cast<QWidget*>(export_),
                     static_cast<QWidget*>(graph_)}) {
    w->setVisible(high);
  }
  // Whose p-code it is.
  const program::Function* about = view_ != nullptr ? view_->model().function_containing(view_->cursor_address()) : nullptr;
  about_->set({}, about != nullptr && about->symbol != nullptr ? QString::fromStdString(view_->model().symbols().shown_name(*about->symbol)) : QString());
  if (view_ == nullptr) {
    text_->clear();
    if (!opening_.isEmpty()) return stack_->show_working(tr("Opening %1").arg(opening_), tr("Reading the program"));
    stack_->show_empty(EmptyPicture::Code, tr("No program open"), tr("Open a program to see its p-code."));
    return;
  }
  if (high) {
    refresh_high(variant.substr(5));
  } else {
    refresh_raw(variant != "sleigh", variant == "decompiler");
  }
}

void PcodePanel::refresh_raw(bool overrides, bool seen) {
  listing::ListingModel& m = view_->model();
  const bool raw = store_.get(keys::pcode_panel_raw);
  if (seen && seen_ == nullptr) {
    if (auto opened = decomp::SeenPcode::open(m)) seen_ = std::move(*opened);
  }
  // From the cursor's instruction to the end of its function's body range (or 200 on).
  std::optional<program::Address> at = m.containing(view_->cursor_address());
  const program::Function* function = at ? m.function_containing(*at) : nullptr;
  QString html = QStringLiteral("<pre style='margin:0'>");
  int shown = 0, steps = 0;
  for (; at && shown < kInstructions && steps < 4 * kInstructions; at = m.after(*at), ++steps) {
    if (function != nullptr && m.function_containing(*at) != function) break;
    if (!m.is_instruction(*at)) {
      if (function == nullptr && shown > 0) break;  // outside functions: the run of instructions
      continue;
    }
    const QString where = QString::fromStdString(program::ghidra_address_string(*at));
    html += QStringLiteral("<a href='addr:%1' style='text-decoration:none'>%2</a>  %3\n")
                .arg(where.toHtmlEscaped(), span(where, listing::Style::Address),
                     span(QString::fromStdString(m.code_unit_text(*at)), listing::Style::Mnemonic));
    std::vector<listing::Element> lines;
    if (seen && seen_ != nullptr) {
      if (auto ops = m.pcode_ops(*at, true)) lines = m.format_ops(seen_->of(*at, std::move(*ops)), raw);
    } else {
      lines = m.pcode(*at, overrides, raw);
    }
    for (const listing::Element& e : lines) html += QStringLiteral("    ") + runs_html(e.runs) + QLatin1Char('\n');
    ++shown;
  }
  if (shown == 0) {
    text_->clear();
    stack_->show_empty(EmptyPicture::Code, tr("No instruction here"), tr("Put the cursor on an instruction to see its p-code."));
    return;
  }
  html += QStringLiteral("</pre>");
  text_->setHtml(html);
  stack_->show_content();
}

decomp::HighFormat PcodePanel::high_format() const {
  decomp::HighFormat format;
  const listing::ListingModel* m = &view_->model();
  format.register_name = [m](program::Address a, int size) {
    const program::Register* reg = m->program().registers().at(a.space, a.offset, size);
    return reg != nullptr ? reg->name : std::string();
  };
  format.symbol_name = [m](std::uint64_t id) {
    const program::Symbol* symbol = m->symbols().find(static_cast<std::int64_t>(id));
    return symbol != nullptr ? m->symbols().shown_name(*symbol) : std::string();
  };
  format.raw = store_.get(keys::pcode_panel_raw);
  return format;
}

void PcodePanel::refresh_high(const std::string& style) {
  if (document_ == nullptr) return;
  const listing::ListingModel& m = view_->model();
  const program::Function* function = m.function_containing(view_->cursor_address());
  if (function == nullptr) {
    function_ = nullptr;
    result_ = other_ = nullptr;
    text_->clear();
    stack_->show_empty(EmptyPicture::Code, tr("No function here"), tr("Put the cursor in a function to see its p-code."));
    return;
  }
  const std::string against = compare_->current_data().toString().toStdString();
  if (function == function_ && style == style_ && result_ != nullptr && against.empty()) {
    text_->scrollToAnchor(QString::fromStdString(view_->cursor_address().str()));
    return;
  }
  const bool same_function = function == function_ && style == style_;
  function_ = function;
  style_ = style;
  if (!same_function) {
    selected_ = -1;
    slice_ = {};
  }
  result_ = other_ = nullptr;
  const std::uint64_t request = ++request_;
  const QPointer<PcodePanel> self(this);
  text_->clear();
  stack_->show_working(function->symbol != nullptr ? tr("Decompiling %1").arg(QString::fromStdString(m.symbols().shown_name(*function->symbol))) : tr("Decompiling"));
  document_->decompile_style(*function, style, [self, request, against](std::shared_ptr<const DecompiledResult> result) {
    if (self == nullptr || request != self->request_) return;
    self->result_ = std::move(result);
    if (against.empty()) {
      self->render_high();
      return;
    }
    self->document_->decompile_style(*self->function_, against, [self, request](std::shared_ptr<const DecompiledResult> other) {
      if (self == nullptr || request != self->request_) return;
      self->other_ = std::move(other);
      self->render_diff();
    });
  });
}

QString PcodePanel::varnode_html(const decomp::HighTree& tree, int varnode, const decomp::HighFormat& format) const {
  const ThemeManager* tm = ThemeManager::instance();
  QString style = QStringLiteral("text-decoration:none");
  if (tm != nullptr) {
    style += QStringLiteral(";color:%1").arg(tm->color("decompiler.variable").name());
    if (varnode == selected_) {
      style += QStringLiteral(";background-color:%1").arg(tm->color("decompiler.linked").name());
    } else if (slice_.varnodes.contains(varnode)) {
      style += QStringLiteral(";background-color:%1").arg(tm->color("decompiler.slice").name());
    }
  }
  return QStringLiteral("<a href='varnode:%1' style='%2'>%3</a>").arg(varnode).arg(style, QString::fromStdString(decomp::high_varnode(tree, varnode, format)).toHtmlEscaped());
}

void PcodePanel::render_high() {
  if (result_ == nullptr || view_ == nullptr) return;
  if (result_->function == nullptr || !result_->function->tree) {
    text_->clear();
    stack_->show_empty(EmptyPicture::Code, tr("No p-code"), result_->error.isEmpty() ? tr("The decompiler gave no syntax tree.") : result_->error);
    return;
  }
  const decomp::HighTree& tree = *result_->function->tree;
  const decomp::HighFormat format = high_format();
  const TextFilter filter = filtering_->filter();
  QString html = QStringLiteral("<pre style='margin:0'>");
  for (std::size_t b = 0; b < tree.blocks.size(); ++b) {
    const decomp::HighBlock& block = tree.blocks[b];
    QString head = tr("block %1").arg(b);
    if (!block.in.empty()) {
      head += tr(" from");
      for (const int i : block.in) head += QLatin1Char(' ') + QString::number(i);
    }
    if (!block.out.empty()) {
      head += tr(" to");
      for (const int i : block.out) head += QLatin1Char(' ') + QString::number(i);
    }
    html += span(head, listing::Style::Comment) + QLatin1Char('\n');
    for (const int index : block.ops) {
      const decomp::HighOp& op = tree.ops[static_cast<std::size_t>(index)];
      const QString opcode = QString::fromStdString(std::string(lang::pcode_op_name(op.code)));
      if (!filter.matches(opcode)) continue;
      const QString where = QString::fromStdString(program::ghidra_address_string(op.address));
      html += QStringLiteral("  <a name='%1'></a><a href='addr:%2' style='text-decoration:none'>%3</a>  ")
                  .arg(QString::fromStdString(op.address.str()).toHtmlEscaped(), where.toHtmlEscaped(), span(where, listing::Style::Address));
      if (op.output >= 0) html += varnode_html(tree, op.output, format) + QStringLiteral(" = ");
      html += span(opcode, slice_.ops.contains(index) ? listing::Style::Error : listing::Style::Mnemonic);
      for (std::size_t i = 0; i < op.inputs.size(); ++i) {
        html += i == 0 ? QStringLiteral(" ") : QStringLiteral(", ");
        html += op.inputs[i] >= 0 ? varnode_html(tree, op.inputs[i], format) : QStringLiteral("&lt;none&gt;");
      }
      html += QLatin1Char('\n');
    }
  }
  html += QStringLiteral("</pre>");
  text_->setHtml(html);
  stack_->show_content();
}

void PcodePanel::render_diff() {
  const auto lines = [&](const std::shared_ptr<const DecompiledResult>& result) {
    std::vector<std::string> out;
    if (result == nullptr || result->function == nullptr || !result->function->tree) return out;
    const decomp::HighTree& tree = *result->function->tree;
    const decomp::HighFormat format = high_format();
    for (const decomp::HighBlock& block : tree.blocks) {
      for (const int op : block.ops) out.push_back(decomp::high_op(tree, op, format));
    }
    return out;
  };
  const ThemeManager* tm = ThemeManager::instance();
  const auto colored = [this, tm](const char* token) { return tm != nullptr ? tm->color(token).name() : palette().text().color().name(); };
  QString html = QStringLiteral("<pre style='margin:0'>");
  for (const decomp::DiffLine& line : decomp::diff_lines(lines(result_), lines(other_))) {
    const QString text = QString::fromStdString(line.text).toHtmlEscaped();
    switch (line.kind) {
      case decomp::DiffLine::Kind::Same: html += QStringLiteral("  ") + text; break;
      case decomp::DiffLine::Kind::Removed: html += QStringLiteral("<span style='color:%1'>- %2</span>").arg(colored("decompiler.keyword"), text); break;
      case decomp::DiffLine::Kind::Added: html += QStringLiteral("<span style='color:%1'>+ %2</span>").arg(colored("decompiler.function"), text); break;
    }
    html += QLatin1Char('\n');
  }
  html += QStringLiteral("</pre>");
  text_->setHtml(html);
  stack_->show_content();
}

void PcodePanel::slice(bool forward) {
  if (selected_ < 0 || result_ == nullptr || result_->function == nullptr || !result_->function->tree) return;
  slice_ = decomp::high_slice(*result_->function->tree, selected_, forward);
  render_high();
}

void PcodePanel::select_token(int op_uniq, int varnode_ref) { select_in_style("decompile", op_uniq, varnode_ref); }

int PcodePanel::selected_varnode_ref() const {
  if (selected_ < 0 || result_ == nullptr || result_->function == nullptr || !result_->function->tree) return -1;
  return result_->function->tree->varnodes[static_cast<std::size_t>(selected_)].ref;
}

void PcodePanel::select_in_style(const std::string& style, int op_uniq, int varnode_ref) {
  if (style_ != style || result_ == nullptr || result_->function == nullptr || !result_->function->tree) return;
  const decomp::HighTree& tree = *result_->function->tree;
  const int varnode = varnode_ref >= 0 ? tree.varnode(varnode_ref) : -1;
  const int op = op_uniq >= 0 ? tree.op(static_cast<std::uint32_t>(op_uniq)) : -1;
  if (varnode < 0 && op < 0) return;
  selected_ = varnode;
  slice_ = {};
  if (op >= 0) slice_.ops.insert(op);
  render_high();
  if (op >= 0) text_->scrollToAnchor(QString::fromStdString(tree.ops[static_cast<std::size_t>(op)].address.str()));
}

void PcodePanel::export_high() {
  if (result_ == nullptr || result_->function == nullptr || !result_->function->tree) return;
  QString chosen;
  const QString path = QFileDialog::getSaveFileName(this, tr("Export High P-code"), QString(), tr("Text (*.txt);;JSON (*.json)"), &chosen);
  if (path.isEmpty()) return;
  const decomp::HighFormat format = high_format();
  const decomp::HighTree& tree = *result_->function->tree;
  const std::string text = path.endsWith(QLatin1String(".json")) ? decomp::high_json(tree, format) : decomp::high_text(tree, format);
  QFile file(path);
  if (!file.open(QIODevice::WriteOnly) || file.write(text.data(), static_cast<qint64>(text.size())) != static_cast<qint64>(text.size())) {
    Note note;
    note.action = tr("Choose another file");
    note.act = [self = QPointer<PcodePanel>(this)] {
      if (self != nullptr) self->export_high();
    };
    const QString raw = tr("%1: %2").arg(path, file.errorString());
    notify_failure(this, tr("Couldn't export the high P-code to %1").arg(QFileInfo(path).fileName()), write_cause(raw, path), raw, std::move(note));
  }
}

}  // namespace geryon::ui
