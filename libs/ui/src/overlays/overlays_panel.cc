#include "geryon/ui/overlays_panel.hh"

#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QPainter>
#include <QPixmap>
#include <QSplitter>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/overlay_settings.hh"

namespace geryon::ui {

namespace fc = formats::coverage;
namespace ov = analysis::overlays;

namespace {

constexpr int kIdRole = Qt::UserRole + 1;

QString qs(const std::string& s) { return QString::fromStdString(s); }

/// A color, a thin line around it: one may be almost the list's own.
QIcon swatch(const QColor& c) {
  QPixmap pixmap(14, 14);
  pixmap.fill(Qt::transparent);
  QPainter p(&pixmap);
  p.setRenderHint(QPainter::Antialiasing);
  const ThemeManager* themes = ThemeManager::instance();
  p.setPen(themes != nullptr ? QPen(themes->color("ui.control_border"), 1) : QPen(Qt::NoPen));
  p.setBrush(c);
  p.drawRoundedRect(QRectF(1.5, 1.5, 11, 11), 3, 3);
  return QIcon(pixmap);
}

QTreeWidget* make_tree(QWidget* parent, const QStringList& headers) {
  auto* tree = new QTreeWidget(parent);
  tree->setHeaderLabels(headers);
  tree->setRootIsDecorated(false);
  tree->setUniformRowHeights(true);
  tree->header()->setStretchLastSection(true);
  tree->setSelectionMode(QAbstractItemView::ExtendedSelection);
  return tree;
}

}  // namespace

std::function<std::optional<std::size_t>(const fc::File&, const analysis::coverage::Matching&)> module_chooser(QWidget* parent, const QString& program) {
  return [parent = QPointer<QWidget>(parent), program](const fc::File& file, const analysis::coverage::Matching& matching) -> std::optional<std::size_t> {
    Pick k;
    k.title = QObject::tr("Which module is %1?").arg(program);
    for (const analysis::coverage::Candidate& c : matching.candidates) {
      k.rows.push_back({qs(file.modules[c.module].path), QString(), QObject::tr("%n block(s)", nullptr, static_cast<int>(c.blocks))});
    }
    k.what = QObject::tr("module(s)");
    k.footer = matching.chosen == 0 ? QObject::tr("None of the file's modules is named like %1.").arg(program)
                                    : QObject::tr("More than one of the file's modules could be %1.").arg(program);
    const std::optional<int> at = pick(parent, k);
    if (!at || *at < 0 || static_cast<std::size_t>(*at) >= matching.candidates.size()) return std::nullopt;
    return static_cast<std::size_t>(*at);
  };
}

OverlaysPanel::OverlaysPanel(settings::Store& store, Overlays& all, QWidget* parent) : QWidget(parent), store_(store), overlays_(all) {
  setObjectName(QStringLiteral("OverlaysPanel"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  QHBoxLayout* bar = bar_layout();
  const auto button = [&](std::string_view icon_name, const QString& tip) {
    QToolButton* b = bar_button(icon_name, tip, this);
    bar->addWidget(b);
    return b;
  };
  QToolButton* up = button("arrow-up", tr("Move the layer up: drawn over those below"));
  QToolButton* down = button("arrow-down", tr("Move the layer down"));
  bar->addSpacing(space(Space::S));  // a layer's place, apart from the coverage sets
  QToolButton* import = button("import", tr("Import Coverage… (drcov, module+offset, address lists)"));
  QToolButton* remove = button("minus", tr("Remove the coverage sets chosen, or a script's layer"));
  QToolButton* options = button("settings", tr("Overlay Settings"));
  options->setProperty("rare", true);  // under the ··· menu
  bar->addStretch(1);
  layout->addLayout(bar);
  auto* content = new QWidget(this);
  auto* column = new QVBoxLayout(content);
  column->setContentsMargins(0, 0, 0, 0);
  column->setSpacing(0);
  auto* split = new QSplitter(Qt::Horizontal, content);
  layers_ = make_tree(split, {tr("Layer"), tr("Holds"), QString()});
  layers_->header()->setStretchLastSection(false);
  layers_->header()->setSectionResizeMode(1, QHeaderView::Stretch);
  layers_->setSelectionMode(QAbstractItemView::SingleSelection);
  sets_ = make_tree(split, {tr("Coverage Set"), tr("Blocks"), tr("Addresses"), tr("Module"), tr("From")});
  column->addWidget(split, 1);
  // At the panel's foot, however low the panel is: the lists give way.
  auto* foot = new QWidget(content);
  foot->setObjectName(QStringLiteral("OverlaysExpression"));
  QHBoxLayout* row = bar_layout(foot);
  row->addWidget(new QLabel(tr("Expression"), foot));
  expression_ = new QLineEdit(foot);
  expression_->setPlaceholderText(tr("Every set; or e.g. (A|B)-C, A&B, A^B, *"));
  expression_->setClearButtonEnabled(true);
  expression_->setToolTip(tr("Coverage sets combined: | union, & intersection, - difference, ^ symmetric difference, * every set, with parentheses; "
                             "- binds tightest, then &, ^ and |, as Python's set operators do"));
  row->addWidget(expression_, 1);
  column->addWidget(foot);
  footer_ = new TableFooter(content);
  column->addWidget(footer_);
  split->addWidget(layers_);
  split->addWidget(sets_);
  split->setStretchFactor(0, 2);
  split->setStretchFactor(1, 3);
  stack_ = new EmptyStack(content, this);
  layout->addWidget(stack_, 1);
  // What an import or an expression came to, under the layers or the empty state alike.
  status_ = new QLabel(this);
  status_->setObjectName(QStringLiteral("PanelCount"));
  status_->setWordWrap(true);
  status_->setTextInteractionFlags(Qt::TextSelectableByMouse);
  status_->setContentsMargins(metrics::bar_margin, metrics::bar_margin, metrics::bar_margin, metrics::bar_margin);
  status_->hide();
  layout->addWidget(status_);
  connect(up, &QToolButton::clicked, this, [this] { move_selected(1); });
  connect(down, &QToolButton::clicked, this, [this] { move_selected(-1); });
  connect(import, &QToolButton::clicked, this, &OverlaysPanel::import_coverage);
  connect(remove, &QToolButton::clicked, this, &OverlaysPanel::remove_selected);
  connect(options, &QToolButton::clicked, this, [this] { Q_EMIT setting_wanted(QStringLiteral("overlays.")); });
  connect(expression_, &QLineEdit::editingFinished, this, &OverlaysPanel::apply_expression);
  connect(layers_, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem* item, int col) {
    ProgramOverlays* o = overlays();
    if (filling_ || o == nullptr || col != 0) return;
    o->set_on(item->data(0, kIdRole).toString().toStdString(), item->checkState(0) == Qt::Checked);
  });
  connect(sets_, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem* item, int col) {
    ProgramOverlays* o = overlays();
    if (filling_ || o == nullptr || col != 0) return;
    const QString was = item->data(0, kIdRole).toString(), now = item->text(0).trimmed();
    if (auto r = o->rename_coverage(was, now); !r) {
      say(QString::fromStdString(r.error().message), true);
      filling_ = true;
      item->setText(0, was);
      filling_ = false;
    }
  });
  if (auto* themes = ThemeManager::instance()) {
    connect(themes, &ThemeManager::changed, this, [this] {
      stale_ = true;
      if (isVisible()) refresh();
    });
  }
  show_state();  // no program yet
}

OverlaysPanel::~OverlaysPanel() = default;

void OverlaysPanel::set_import(QAction* import) {
  import_ = import;
  if (!stale_) show_state();  // else once what's shown is made again
}

void OverlaysPanel::show_state() {
  ProgramOverlays* o = overlays();
  if (o == nullptr) {
    stack_->show_empty(EmptyPicture::Listing, tr("No program open"),
                       tr("Open a program to see its overlays: the layers drawn over its listing and graphs, coverage among them."));
  } else if (layers_->topLevelItemCount() == 0 && o->coverage_sets().empty()) {
    stack_->show_empty(EmptyPicture::Listing, tr("No overlays"), tr("Import a coverage file to see which code ran, over the listing and the graphs."),
                       import_ != nullptr ? QList<QAction*>{import_} : QList<QAction*>{});
  } else {
    stack_->show_content();
  }
}

ProgramOverlays* OverlaysPanel::overlays() const {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  return doc != nullptr ? overlays_.of(doc.get()) : nullptr;
}

void OverlaysPanel::set_document(std::shared_ptr<ProgramDocument> document) {
  document_ = document;
  ProgramOverlays* o = overlays();
  if (o != watched_) {
    QObject::disconnect(changed_);
    QObject::disconnect(coverage_);
    watched_ = o;
    if (o != nullptr) {
      changed_ = connect(o, &ProgramOverlays::changed, this, [this] {
        stale_ = true;
        if (isVisible()) refresh();
      });
      coverage_ = connect(o, &ProgramOverlays::coverage_changed, this, [this] {
        stale_ = true;
        if (isVisible()) refresh();
      });
    }
    say({});
  }
  stale_ = true;
  if (isVisible()) {
    refresh();
  } else if (o == nullptr) {
    show_state();  // nothing to make: no program
  }
}

void OverlaysPanel::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  if (stale_) refresh();
}

void OverlaysPanel::refresh() {
  stale_ = false;
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  fill_layers();
  fill_sets();
  const int layers = layers_->topLevelItemCount(), sets = sets_->topLevelItemCount();
  footer_->clear();
  if (layers > 0) footer_->set_count(layers, layers, tr("layers"), tr("layer"));
  if (sets > 0) footer_->set_note(count_words(sets, sets, tr("coverage sets"), tr("coverage set")));
  show_state();
}

void OverlaysPanel::fill_layers() {
  ProgramOverlays* o = overlays();
  const QString chosen = layers_->currentItem() != nullptr ? layers_->currentItem()->data(0, kIdRole).toString() : QString();
  filling_ = true;
  layers_->clear();
  if (o != nullptr) {
    const QLocale locale;
    const std::vector<const ov::Layer*> all = o->stack().ordered(true);
    // The topmost first, as it's drawn over the rest.
    for (auto it = all.rbegin(); it != all.rend(); ++it) {
      const ov::Layer& l = **it;
      QString holds;
      if (l.id == "coverage") {
        holds = tr("%n set(s)", nullptr, static_cast<int>(o->coverage_sets().size()));
        if (!l.addresses.empty()) holds += QStringLiteral(" · ") + tr("%1 addresses").arg(locale.toString(static_cast<qulonglong>(l.addresses.count())));
        if (!o->expression().isEmpty()) holds += QStringLiteral(" · ") + o->expression();
      } else if (!l.function_values.empty() || !l.values.empty()) {
        holds = tr("%n function(s)", nullptr, static_cast<int>(l.function_values.size()));
        if (o->busy() && l.id.starts_with("heat_")) holds += QStringLiteral(" …");
      } else if (!l.addresses.empty()) {
        holds = tr("%1 addresses").arg(locale.toString(static_cast<qulonglong>(l.addresses.count())));
      }
      if (!o->is_builtin(l.id)) {
        const QString whose = l.id.starts_with("sarif.") ? tr("from a SARIF log") : tr("a script's");
        holds = holds.isEmpty() ? whose : whose + QStringLiteral(" · ") + holds;
      }
      auto* item = new QTreeWidgetItem(layers_, {qs(l.name), holds});
      item->setData(0, kIdRole, qs(l.id));
      item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
      item->setCheckState(0, l.on ? Qt::Checked : Qt::Unchecked);
      item->setIcon(0, swatch(overlays_.solid(l)));
      item->setToolTip(0, tr("%1: its color is the theme's %2").arg(qs(l.name), qs(l.token)));
      if (qs(l.id) == chosen) layers_->setCurrentItem(item);
      // Range stepping through the layer, each way.
      auto* steps = new QWidget(layers_);
      auto* row = new QHBoxLayout(steps);
      row->setContentsMargins(0, 0, 0, 0);
      row->setSpacing(0);
      const QString id = qs(l.id);
      for (const bool forward : {false, true}) {
        QToolButton* b = bar_button(forward ? "chevron-right" : "chevron-left", forward ? tr("Next range of %1").arg(qs(l.name)) : tr("Previous range of %1").arg(qs(l.name)), steps);
        b->setObjectName(forward ? QStringLiteral("StepNext") : QStringLiteral("StepPrevious"));
        const int side = design_row_height(layers_->font());  // no taller than the row
        b->setFixedSize(side, side);
        connect(b, &QToolButton::clicked, this, [this, id, forward] { Q_EMIT step_wanted(id, forward); });
        row->addWidget(b);
      }
      layers_->setItemWidget(item, 2, steps);
    }
    layers_->resizeColumnToContents(0);
    layers_->resizeColumnToContents(2);
  }
  filling_ = false;
}

void OverlaysPanel::fill_sets() {
  ProgramOverlays* o = overlays();
  filling_ = true;
  sets_->clear();
  if (o != nullptr) {
    const QLocale locale;
    for (const CoverageSet& s : o->coverage_sets()) {
      auto* item = new QTreeWidgetItem(sets_, {s.name, locale.toString(static_cast<qulonglong>(s.blocks)), locale.toString(static_cast<qulonglong>(s.addresses.count())),
                                               s.module.isEmpty() ? tr("(addresses)") : QFileInfo(s.module).fileName(), QFileInfo(s.source).fileName()});
      item->setData(0, kIdRole, s.name);
      item->setFlags(item->flags() | Qt::ItemIsEditable);
      item->setToolTip(3, s.module);
      item->setToolTip(4, s.source + QStringLiteral(" (") + s.format + QLatin1Char(')'));
    }
    for (int c = 0; c < 4; ++c) sets_->resizeColumnToContents(c);
    if (!expression_->hasFocus()) expression_->setText(o->expression());
    if (!o->expression_error().isEmpty()) say(tr("The expression: %1").arg(o->expression_error()), true);
  } else {
    expression_->clear();
  }
  expression_->setEnabled(o != nullptr);
  filling_ = false;
}

void OverlaysPanel::say(const QString& text, bool error) {
  const ThemeManager* t = ThemeManager::instance();
  status_->setStyleSheet(error && t != nullptr ? QStringLiteral("color: %1").arg(t->color("ui.error").name()) : QString());
  status_->setText(text);
  status_->setVisible(!text.isEmpty());
}

QString OverlaysPanel::status() const { return status_->text(); }

void OverlaysPanel::move_selected(int by) {
  ProgramOverlays* o = overlays();
  QTreeWidgetItem* item = layers_->currentItem();
  if (o == nullptr || item == nullptr) return;
  o->move(item->data(0, kIdRole).toString().toStdString(), by);
  refresh();
}

void OverlaysPanel::remove_selected() {
  ProgramOverlays* o = overlays();
  if (o == nullptr) return;
  const QList<QTreeWidgetItem*> chosen = sets_->selectedItems();
  if (!chosen.isEmpty()) {
    QStringList names;
    for (const QTreeWidgetItem* item : chosen) names << item->data(0, kIdRole).toString();
    for (const QString& name : names) (void)o->remove_coverage(name);
    say(tr("Removed %1").arg(names.join(QStringLiteral(", "))));
    return;
  }
  if (QTreeWidgetItem* item = layers_->currentItem()) {
    const std::string id = item->data(0, kIdRole).toString().toStdString();
    if (o->remove_script_layer(id)) say(tr("Removed the layer %1").arg(qs(id)));
  }
}

void OverlaysPanel::apply_expression() {
  ProgramOverlays* o = overlays();
  if (o == nullptr || expression_->text().trimmed() == o->expression()) return;
  if (auto r = o->set_expression(expression_->text()); !r) {
    say(QString::fromStdString(r.error().message), true);
    return;
  }
  say(o->expression().isEmpty() ? tr("Coverage: every set") : tr("Coverage: %1").arg(o->expression()));
}

Result<CoverageImport> OverlaysPanel::import_file(const QString& path, std::optional<fc::Format> format) {
  ProgramOverlays* o = overlays();
  if (o == nullptr) return fail(Errc::InvalidArgument, "open a program to import coverage into");
  const auto choose = module_chooser(this, o->document().name());
  auto done = ui::import_coverage(*o, path, format, choose);
  if (!done) {
    say(QString::fromStdString(done.error().message), done.error().code != Errc::Canceled);
    return done;
  }
  say(tr("%1: %2 addresses from %3. %4").arg(done->name, QLocale().toString(static_cast<qulonglong>(done->addresses)), QFileInfo(path).fileName(),
                                          done->report.join(QStringLiteral("; "))));
  refresh();
  return done;
}

void OverlaysPanel::import_coverage() {
  if (overlays() == nullptr) return say(tr("Open a program to import coverage into"), true);
  const QString path = QFileDialog::getOpenFileName(this, tr("Import Coverage"), {}, tr("Coverage (*.log *.drcov *.cov *.txt *.trace *.tenet);;All files (*)"));
  if (path.isEmpty()) return;
  const std::string format = store_.get(keys::overlays_import_format);
  (void)import_file(path, format == "auto" ? std::nullopt : fc::format_by_name(format));
}

}  // namespace geryon::ui
