#include "geryon/ui/decompiler_compare.hh"

#include <QComboBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QScrollBar>
#include <QSplitter>
#include <QTextBlockFormat>
#include <QTextBrowser>
#include <QTextCursor>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>

#include "geryon/compat/compat.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/high_text.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_settings.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"

namespace geryon::ui {

namespace {

std::shared_ptr<decomp::DecompileSetup> setup_with(const ProgramDocument& document, const std::string& root, const std::vector<std::string>& off,
                                                   std::optional<std::chrono::milliseconds> timeout = std::nullopt) {
  auto setup = std::make_shared<decomp::DecompileSetup>();
  setup->timeout = timeout;
  setup->options = document.standing_options();
  const auto at = setup->options.empty() ? setup->options.end() : setup->options.end() - 1;
  std::vector<decomp::DecompileOption> extra;
  if (root != "decompile") extra.push_back({"setaction", root, "", ""});
  for (const std::string& rule : off) extra.push_back({"togglerule", rule, "off", ""});
  setup->options.insert(at, extra.begin(), extra.end());
  return setup;
}

std::vector<std::string> c_lines(const std::shared_ptr<const DecompiledResult>& result) {
  std::vector<std::string> out;
  if (result == nullptr || result->function == nullptr) return out;
  std::string text = decomp::c_text(result->function->lines);
  std::size_t start = 0;
  for (std::size_t end = text.find('\n'); end != std::string::npos; end = text.find('\n', start)) {
    out.push_back(text.substr(start, end - start));
    start = end + 1;
  }
  if (start < text.size()) out.push_back(text.substr(start));
  return out;
}

std::vector<std::string> high_lines(const std::shared_ptr<const DecompiledResult>& result) {
  std::vector<std::string> out;
  if (result == nullptr || result->function == nullptr || !result->function->tree) return out;
  const decomp::HighTree& tree = *result->function->tree;
  const decomp::HighFormat format;
  for (const decomp::HighBlock& block : tree.blocks) {
    for (const int op : block.ops) out.push_back(decomp::high_op(tree, op, format));
  }
  return out;
}

QString normal(QString text) { return text.simplified(); }

/// The function's name as the views show it, else its address.
QString shown_name(const ProgramDocument& document, const program::Function& function) {
  if (function.symbol != nullptr && document.loaded()) return QString::fromStdString(document.listing().symbols().shown_name(*function.symbol));
  return QString::fromStdString(program::ghidra_address_string(function.entry));
}

}  // namespace

DecompilerCompare::DecompilerCompare(Workspace& workspace, std::shared_ptr<ProgramDocument> document, const program::Function& function, QWidget* parent)
    : FormDialog(parent, QStringLiteral("decompiler_compare"), QSize(1080, 680)), workspace_(workspace), document_(std::move(document)), function_(function) {
  set_beside();
  set_title(tr("Compare decompiler options for %1").arg(shown_name(*document_, function_)));
  set_state(tr("Turn a rule off, or choose another style, to see what it changes"));
  set_icon("git-compare");
  const compat::Profile& catalog = document_->program().profile();
  root_ = new QComboBox(this);
  for (const compat::DecompilerRoot& root : catalog.decompiler_roots) root_->addItem(QString::fromUtf8(root.name.data(), static_cast<int>(root.name.size())));
  root_->setCurrentText(QStringLiteral("decompile"));
  // Each rule with what it does beside it: its name alone says little.
  rules_ = new QTreeWidget(this);
  rules_->setObjectName(QStringLiteral("CompareRules"));
  rules_->setRootIsDecorated(false);
  rules_->setHeaderLabels({tr("Turn off"), tr("What it does")});
  rules_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
  for (const compat::DecompilerRule& rule : catalog.decompiler_rules) {
    auto* item = new QTreeWidgetItem(rules_, {QString::fromUtf8(rule.name.data(), static_cast<int>(rule.name.size())), QString::fromUtf8(rule.doc.data(), static_cast<int>(rule.doc.size()))});
    item->setCheckState(0, Qt::Unchecked);
    item->setToolTip(1, item->text(1));
  }
  diff_ = new QTextBrowser(this);
  diff_->setFont(code_font(workspace_.store()));

  auto* side = new QWidget(this);
  auto* side_layout = new QVBoxLayout(side);
  side_layout->setContentsMargins(0, 0, space(Space::S), 0);
  side_layout->setSpacing(space(Space::M));
  form_rows(side_layout)->addRow(tr("Simplification style"), root_);
  side_layout->addWidget(form_filter(side, tr("Filter rules"), rules_));
  side_layout->addWidget(rules_, 1);
  auto* pane = new QWidget(this);
  auto* pane_layout = new QVBoxLayout(pane);
  pane_layout->setContentsMargins(space(Space::S), 0, 0, 0);
  pane_layout->setSpacing(space(Space::M));
  form_rows(pane_layout)->addRow(tr("Show"), choice_control({tr("C"), tr("High p-code")}, 0, pane, [this](int i) {
                                   high_ = i == 1;
                                   show_diff();
                                 }));
  pane_layout->addWidget(diff_, 1);
  auto* split = new QSplitter(this);
  split->setChildrenCollapsible(false);
  split->addWidget(side);
  split->addWidget(pane);
  split->setStretchFactor(1, 1);
  split->setSizes({420, 620});
  body()->addWidget(split, 1);

  set_accept(tr("Apply to this function"));
  set_accept_check([this] { return apply(); });
  // A function's options are kept by its project's settings: with none open comparing still
  // works, and the foot says why there's no applying.
  keeps_ = workspace_.program_settings(document_->path()) != nullptr;
  if (!keeps_) set_waiting(tr("A function's options are kept in its project, and this program has none open"));
  changed();

  // Compared again once the ticks have settled.
  later_ = new QTimer(this);
  later_->setSingleShot(true);
  later_->setInterval(250);
  connect(later_, &QTimer::timeout, this, &DecompilerCompare::run);
  connect(rules_, &QTreeWidget::itemChanged, this, [this] {
    changed();
    if (isVisible()) later_->start();
  });
  connect(root_, &QComboBox::currentIndexChanged, this, [this] {
    changed();
    if (isVisible()) later_->start();
  });
  // Starting over with new settings drops what's under way, which won't answer.
  connect(document_.get(), &ProgramDocument::decompiler_changed, this, [this] {
    if (pending_ == 0) return;
    pending_ = 0;
    ++request_;
    Q_EMIT finished_run();
    if (isVisible()) later_->start();
  });
}

void DecompilerCompare::showEvent(QShowEvent* event) {
  FormDialog::showEvent(event);
  // It opens on the function as it is, or with the trial it was given.
  if (base_ == nullptr && pending_ == 0) QTimer::singleShot(0, this, &DecompilerCompare::run);
}

void DecompilerCompare::changed() {
  const bool tried = !rules_off().empty() || root_->currentText() != QLatin1String("decompile");
  // Nothing is lost by closing it until something was tried.
  cancel_button()->setText(tried ? tr("Discard") : tr("Close"));
  accept_button()->setEnabled(false);  // until it's compared
}

std::vector<std::string> DecompilerCompare::rules_off() const {
  std::vector<std::string> out;
  for (int i = 0; i < rules_->topLevelItemCount(); ++i) {
    if (rules_->topLevelItem(i)->checkState(0) == Qt::Checked) out.push_back(rules_->topLevelItem(i)->text(0).toStdString());
  }
  return out;
}

void DecompilerCompare::set_trial(const std::vector<std::string>& rules_off, const QString& root) {
  for (int i = 0; i < rules_->topLevelItemCount(); ++i) {
    QTreeWidgetItem* item = rules_->topLevelItem(i);
    const bool off = std::ranges::find(rules_off, item->text(0).toStdString()) != rules_off.end();
    item->setCheckState(0, off ? Qt::Checked : Qt::Unchecked);
    if (off) rules_->scrollToItem(item);
  }
  root_->setCurrentText(root);
}

void DecompilerCompare::run() {
  const std::uint64_t request = ++request_;
  base_ = trial_ = nullptr;
  pending_ = 2;
  set_note(tr("Decompiling…"));
  const QPointer<DecompilerCompare> self(this);
  document_->decompile(function_, [self, request](std::shared_ptr<const DecompiledResult> result) {
    if (self == nullptr || request != self->request_) return;
    self->base_ = std::move(result);
    if (--self->pending_ != 0) return;
    self->show_diff();
    Q_EMIT self->finished_run();
  });
  auto trial = setup_with(*document_, root_->currentText().toStdString(), rules_off());
  document_->decompile_with(function_, std::move(trial), [self, request](std::shared_ptr<const DecompiledResult> result) {
    if (self == nullptr || request != self->request_) return;
    self->trial_ = std::move(result);
    if (--self->pending_ != 0) return;
    self->show_diff();
    Q_EMIT self->finished_run();
  });
}

void DecompilerCompare::show_diff() {
  if (base_ == nullptr || trial_ == nullptr) return;
  set_note({});
  if (trial_->function == nullptr) {
    diff_->setPlainText(trial_->error);
    set_state(tr("It doesn't decompile this way"));
    accept_button()->setEnabled(false);
    return;
  }
  const auto lines = decomp::diff_lines(high_ ? high_lines(base_) : c_lines(base_), high_ ? high_lines(trial_) : c_lines(trial_));
  const auto changes = static_cast<int>(std::ranges::count_if(lines, [](const decomp::DiffLine& line) { return line.kind != decomp::DiffLine::Kind::Same; }));
  // Marks before the lines only where some differ: else it's the function as it reads now. The
  // lines that differ are on red and green, as a proposed change's are.
  const ThemeManager* tm = ThemeManager::instance();
  // The place it was scrolled to, as the next tick is compared.
  const int at = diff_->verticalScrollBar()->value();
  diff_->clear();
  QTextCursor writing(diff_->document());
  writing.beginEditBlock();
  for (std::size_t i = 0; i < lines.size(); ++i) {
    const decomp::DiffLine::Kind kind = lines[i].kind;
    const bool removed = kind == decomp::DiffLine::Kind::Removed, differs = kind != decomp::DiffLine::Kind::Same;
    QTextBlockFormat block;
    block.setNonBreakableLines(true);
    if (differs && tm != nullptr) block.setBackground(tm->color(removed ? "ai.diff_removed" : "ai.diff_added"));
    if (i == 0) writing.setBlockFormat(block);
    else writing.insertBlock(block);
    writing.insertText((differs ? QString::fromLatin1(removed ? "- " : "+ ") : changes > 0 ? QStringLiteral("  ") : QString()) + QString::fromStdString(lines[i].text));
  }
  writing.endEditBlock();
  diff_->verticalScrollBar()->setValue(at);
  const bool tried = !rules_off().empty() || root_->currentText() != QLatin1String("decompile");
  set_state(!tried        ? tr("Turn a rule off, or choose another style, to see what it changes")
            : changes == 0 ? tr("No difference in the %1").arg(high_ ? tr("high p-code") : tr("C"))
                           : tr("%Ln line(s) differ", nullptr, changes));
  accept_button()->setEnabled(keeps_ && tried);
}

QString DecompilerCompare::text() const { return diff_->toPlainText(); }

bool DecompilerCompare::apply() {
  ProgramSettings* settings = workspace_.program_settings(document_->path());
  if (settings == nullptr) return false;  // Apply is off then, and the foot says why
  const std::string id = settings->context(function_.entry).function;
  settings::Store& store = workspace_.store();
  Result<void> done = store.set("decompiler.expert.root_action", root_->currentText().toStdString(), settings::Scope::Function, id);
  for (const std::string& rule : rules_off()) {
    if (done) done = store.set("decompiler.expert.rule." + rule, std::string("off"), settings::Scope::Function, id);
  }
  if (done) done = settings->save(function_.entry);
  if (!done) {
    // Apply is there to try again.
    notify_error(this, tr("Couldn't keep the decompiler options for %1").arg(shown_name(*document_, function_)), QString::fromStdString(done.error().message));
    return false;
  }
  return true;
}

RuleBisectDialog::RuleBisectDialog(Workspace& workspace, std::shared_ptr<ProgramDocument> document, const program::Function& function, QString piece, QWidget* parent)
    : FormDialog(parent, QStringLiteral("which_rule"), QSize(560, 0)), workspace_(workspace), document_(std::move(document)), function_(function), piece_(normal(std::move(piece))), bisect_([&] {
        std::vector<std::string> rules;
        for (const compat::DecompilerRule& rule : document_->program().profile().decompiler_rules) rules.emplace_back(rule.name);
        return rules;
      }()) {
  set_beside();
  set_title(tr("Which rule did this?"));
  set_icon("scan-search");
  auto* selected = new QLabel(piece_, this);
  selected->setTextFormat(Qt::PlainText);
  selected->setFont(code_font(workspace_.store()));
  selected->setWordWrap(true);
  body()->addWidget(selected);
  status_ = new QLabel(this);
  status_->setWordWrap(true);
  body()->addWidget(status_);
  auto* note = new QLabel(tr("Rules interact, so this names one whose removal changes it, not the only one involved."), this);
  note->setProperty("quiet", true);
  note->setWordWrap(true);
  body()->addWidget(note);
  compare_ = add_button(tr("Compare…"));
  compare_->setEnabled(false);
  connect(document_.get(), &ProgramDocument::decompiler_changed, this, [this] {
    if (!running_) return;
    running_ = false;
    ++generation_;
    status_->setText(tr("The decompiler's settings changed, so this stopped."));
    Q_EMIT finished_bisect();
  });
  connect(compare_, &QPushButton::clicked, this, [this] {
    auto* dialog = new DecompilerCompare(workspace_, document_, function_, parentWidget());
    dialog->set_trial(bisect_.found());
    dialog->show();
  });
}

decomp::RuleBisect::Outcome RuleBisectDialog::outcome(const DecompiledResult& result) const {
  using Outcome = decomp::RuleBisect::Outcome;
  if (result.function == nullptr) return Outcome::Failed;
  return normal(QString::fromStdString(decomp::c_text(result.function->lines))).contains(piece_) ? Outcome::Unchanged : Outcome::Changed;
}

void RuleBisectDialog::start() {
  running_ = true;
  round();
}

void RuleBisectDialog::round() {
  if (bisect_.done()) {
    end();
    return;
  }
  const auto sets = bisect_.next();
  const std::uint64_t generation = ++generation_;
  first_.reset();
  second_.reset();
  status_->setText(tr("Round %1…").arg(bisect_.rounds() + 1));
  const QPointer<RuleBisectDialog> self(this);
  const auto arrived = [self, generation](bool first, std::shared_ptr<const DecompiledResult> result) {
    if (self == nullptr || generation != self->generation_) return;
    (first ? self->first_ : self->second_) = self->outcome(*result);
    if (!self->first_ || !self->second_) return;
    self->bisect_.report(*self->first_, *self->second_);
    self->round();
  };
  const auto limit = workspace_.store().get(decomp::keys::bisect_timeout);
  document_->decompile_with(function_, setup_with(*document_, "decompile", sets[0], limit), [arrived](std::shared_ptr<const DecompiledResult> r) { arrived(true, std::move(r)); });
  document_->decompile_with(function_, setup_with(*document_, "decompile", sets[1], limit), [arrived](std::shared_ptr<const DecompiledResult> r) { arrived(false, std::move(r)); });
}

void RuleBisectDialog::end() {
  running_ = false;
  if (bisect_.found().empty()) {
    status_->setText(tr("No one rule: with either half of the rules off, this reads the same or the decompile doesn't finish, after %n round(s).", nullptr, bisect_.rounds()));
  } else {
    const QString rule = QString::fromStdString(bisect_.found().front());
    QString doc;
    for (const compat::DecompilerRule& r : document_->program().profile().decompiler_rules) {
      if (r.name == bisect_.found().front()) doc = QString::fromUtf8(r.doc.data(), static_cast<int>(r.doc.size()));
    }
    const QString outcome = bisect_.only_failed() ? tr("<b>%1</b>: the decompile doesn't finish without it, so it may not be what made this. %n round(s).<br>%2", nullptr, bisect_.rounds())
                                                  : tr("<b>%1</b>, after %n round(s).<br>%2", nullptr, bisect_.rounds());
    status_->setText(outcome.arg(rule.toHtmlEscaped(), doc.toHtmlEscaped()));
    compare_->setEnabled(true);
  }
  Q_EMIT finished_bisect();
}

QString RuleBisectDialog::status() const { return status_->text(); }

}  // namespace geryon::ui
