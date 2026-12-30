#include "geryon/ui/review_tab.hh"

#include <QHBoxLayout>
#include <QJsonObject>
#include <QLabel>
#include <QPushButton>
#include <QShortcut>
#include <QSlider>
#include <QSplitter>
#include <QVBoxLayout>

#include <algorithm>
#include <map>

#include "geryon/ai/actions.hh"
#include "geryon/ai/ai_settings.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/review_list.hh"
#include "geryon/ui/review_rows.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"

#include "giving_label.hh"

namespace geryon::ui {

ReviewTab::ReviewTab(MainWindow& window, QWidget* parent) : EditorTab(parent), window_(window), work_(window.workspace().ai().work()) {
  setObjectName(QStringLiteral("ReviewTab"));
  auto* outer = new QVBoxLayout(this);
  outer->setContentsMargins(0, 0, 0, 0);
  outer->setSpacing(0);
  // Its bar: what it lists and how many, the threshold, Accept and Reject the ticked.
  QHBoxLayout* bar = bar_layout();
  only_ = new GivingLabel(QString(), Qt::ElideRight, this, 12);
  only_->setObjectName(QStringLiteral("ReviewTabOnly"));
  set_text_role(only_, TextRole::Strong);
  bar->addWidget(only_);
  counts_ = new QLabel(this);
  counts_->setObjectName(QStringLiteral("ReviewTabCounts"));
  bar->addWidget(counts_);
  all_ = new QPushButton(this);
  all_->setObjectName(QStringLiteral("ReviewTabAll"));
  all_->setProperty("quiet", true);
  all_->setToolTip(tr("List every proposal that waits"));
  connect(all_, &QPushButton::clicked, this, [this] { show_only({}); });
  bar->addWidget(all_);
  bar->addStretch(1);
  auto* from = new QLabel(tr("Tick from"), this);
  from->setForegroundRole(QPalette::PlaceholderText);
  bar->addWidget(from);
  bar_ = bar;
  from_ = from;
  slider_ = new QSlider(Qt::Horizontal, this);
  slider_->setObjectName(QStringLiteral("ReviewTabThreshold"));
  slider_->setProperty("tone", QStringLiteral("ai"));
  slider_->setRange(0, 100);
  slider_->setSingleStep(5);
  slider_->setPageStep(10);
  slider_->setValue(static_cast<int>(window_.workspace().ai().workspace_store().get(ai::keys::review_confident)));
  slider_->setToolTip(tr("Ticks every proposal listed at or above this confidence, and none below"));
  bar->addWidget(slider_);
  sure_ = new QLabel(this);
  bar->addWidget(sure_);
  reject_ = new QPushButton(icon("x"), tr("Reject"), this);
  reject_->setObjectName(QStringLiteral("ReviewTabReject"));
  accept_ = new QPushButton(accept_mark(this), tr("Accept"), this);
  accept_text_ = tr("Accept");
  reject_text_ = tr("Reject");
  accept_->setObjectName(QStringLiteral("ReviewTabAccept"));
  accept_->setProperty("tone", QStringLiteral("ai"));
  bar->addWidget(reject_);
  bar->addWidget(accept_);
  outer->addLayout(bar);
  // The rows and the reason on the left; the function beside.
  auto* split = new QSplitter(Qt::Horizontal, this);
  auto* left = new QWidget(split);
  auto* col = new QVBoxLayout(left);
  col->setContentsMargins(0, 0, 0, 0);
  col->setSpacing(0);
  list_ = new ReviewList(work_, window_.workspace(), left);
  list_->setObjectName(QStringLiteral("ReviewTabTree"));
  stack_ = new EmptyStack(list_, left);
  col->addWidget(stack_, 1);
  reason_ = new QLabel(left);
  reason_->setObjectName(QStringLiteral("ReviewTabReason"));
  reason_->setWordWrap(true);
  reason_->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  reason_->setTextInteractionFlags(Qt::TextSelectableByMouse);
  reason_->setAlignment(Qt::AlignLeft | Qt::AlignTop);
  // The same height whatever it says: the rows over it stay where they are.
  reason_->setFixedHeight(3 * reason_->fontMetrics().lineSpacing() + 2 * space(Space::S));
  col->addWidget(reason_);
  // Its keys, said where they work.
  auto* hints = new QWidget(left);
  hints->setObjectName(QStringLiteral("ReviewTabKeys"));
  auto* said = new QHBoxLayout(hints);
  said->setContentsMargins(space(Space::M), space(Space::XS), space(Space::M), space(Space::S));
  said->setSpacing(space(Space::XS));
  for (const auto& [pressed, words] : {std::pair{QStringList{QStringLiteral("J"), QStringLiteral("K")}, tr("move")}, std::pair{QStringList{QStringLiteral("Space")}, tr("tick")},
                                       std::pair{QStringList{QStringLiteral("A")}, tr("accept")}, std::pair{QStringList{QStringLiteral("R")}, tr("reject")}}) {
    for (const QString& one : pressed) said->addWidget(new KeyCaps(QKeySequence(one), hints));  // lint:allow(raw-keys): the review tab's own keys, shown
    auto* what = new QLabel(words, hints);
    what->setForegroundRole(QPalette::PlaceholderText);
    set_text_role(what, TextRole::Small);
    said->addWidget(what);
    said->addSpacing(space(Space::S));
  }
  said->addStretch(1);
  col->addWidget(hints);
  decompiler_ = new DecompilerTab(window_.workspace(), split);
  split->addWidget(left);
  split->addWidget(decompiler_);
  split->setStretchFactor(0, 2);
  split->setStretchFactor(1, 3);
  outer->addWidget(split, 1);

  // Dragged, it says how much; let go (or moved with a key), it ticks.
  connect(slider_, &QSlider::valueChanged, this, [this](int v) {
    sure_->setText(QStringLiteral("%1%").arg(v));
    if (!slider_->isSliderDown()) tick_from(v);
  });
  connect(slider_, &QSlider::sliderReleased, this, [this] { tick_from(slider_->value()); });
  connect(accept_, &QPushButton::clicked, this, &ReviewTab::accept_ticked);
  connect(reject_, &QPushButton::clicked, this, &ReviewTab::reject_ticked);
  connect(list_, &QTreeWidget::currentItemChanged, this, [this] { show_current(); });
  connect(list_, &ReviewList::refreshed, this, &ReviewTab::listed);
  connect(&window_.editor(), &EditorArea::current_changed, this, [this] {
    if (isVisible()) show_current();
  });
  // Its keys, on the rows.
  const auto key = [this](const char* sequence, auto act) {
    auto* s = new QShortcut(QKeySequence(QLatin1String(sequence)), list_);  // lint:allow(raw-keys): the review tab's own keys, as its tooltips name them
    s->setContext(Qt::WidgetShortcut);
    connect(s, &QShortcut::activated, this, act);
  };
  key("J", [this] { step(1); });
  key("K", [this] { step(-1); });
  key("A", [this] { decide_current(true); });
  key("R", [this] { decide_current(false); });
  key("Space", [this] {
    if (QTreeWidgetItem* row = list_->currentItem(); list_->of(row).second != nullptr) row->setCheckState(0, row->checkState(0) == Qt::Checked ? Qt::Unchecked : Qt::Checked);
  });
  listed();
}

QString ReviewTab::title() const {
  const int n = list_->shown();
  return n == 0 ? tr("Review") : tr("Review · %1 waiting").arg(n);
}

QString ReviewTab::tip() const { return tr("The proposals waiting for review, by function, the function beside them"); }

QJsonObject ReviewTab::save() const { return QJsonObject{{QStringLiteral("kind"), QStringLiteral("review")}}; }

int ReviewTab::threshold() const { return slider_->value(); }

void ReviewTab::show_only(const ReviewFilter& filter) {
  const auto run = std::ranges::find(work_.review(), filter.run, &ReviewRun::id);
  run_title_ = run != work_.review().end() ? run->title : QString();
  list_->set_filter(filter);
}

void ReviewTab::listed() {
  const int waiting = work_.pending(), listed = list_->shown();
  int ticked = 0;
  for (const auto& [run, items] : list_->ticked()) ticked += static_cast<int>(items.size());
  // Not all of them: it says which, and how to get the rest. Once those are done it says that,
  // and lists no others by itself: the next press of Accept would take them.
  const QString only = filter_words(list_->filter(), run_title_, window_.workspace());
  only_->setText(only);
  only_->setVisible(!only.isEmpty());
  all_->setText(tr("All %1").arg(waiting));
  all_->setVisible(!only.isEmpty() && waiting > listed);
  if (listed > 0) {
    stack_->show_content();
  } else if (waiting > 0) {
    stack_->show_empty(EmptyPicture::Table, tr("Nothing more waits here"), waiting == 1 ? tr("These have all been accepted or rejected; 1 other waits.") : tr("These have all been accepted or rejected; %1 others wait.").arg(waiting));
  } else {
    stack_->show_empty(EmptyPicture::Table, tr("Nothing waits for review"), tr("Changes the Assistant proposes, and those a port or a diff brings, wait here until you accept or reject them."));
  }
  counts_->setText(listed == 0 ? tr("Nothing waits for review") : tr("%1 waiting · %2 ticked").arg(listed).arg(ticked));
  sure_->setText(QStringLiteral("%1%").arg(slider_->value()));
  says_sure_ = list_->look()->any_confidence();
  accept_text_ = ticked == 0 ? tr("Accept") : tr("Accept %1").arg(ticked);
  reject_text_ = ticked == 0 ? tr("Reject") : tr("Reject %1").arg(ticked);
  accept_->setToolTip(accept_text_);
  reject_->setToolTip(reject_text_);
  accept_->setEnabled(ticked > 0);
  reject_->setEnabled(ticked > 0);
  fit_bar();
  // A row is in front as long as there is one: its reason shows, and the keys have it.
  if (const std::vector<QTreeWidgetItem*> rows = list_->rows(); list_->of(list_->currentItem()).second == nullptr && !rows.empty()) list_->setCurrentItem(rows.front());
  show_current();
  Q_EMIT title_changed();
}

void ReviewTab::showEvent(QShowEvent* event) {
  EditorTab::showEvent(event);
  show_current();
}

void ReviewTab::resizeEvent(QResizeEvent* event) {
  EditorTab::resizeEvent(event);
  fit_bar();
}

void ReviewTab::fit_bar() {
  if (bar_ == nullptr) return;
  from_->setVisible(says_sure_);
  slider_->setVisible(says_sure_);
  sure_->setVisible(says_sure_);
  accept_->setText(accept_text_);
  reject_->setText(reject_text_);
  // What it lists gives way first: it's cut.
  const int gives = only_->isHidden() ? 0 : only_->sizeHint().width() - only_->minimumSizeHint().width();
  const auto fits = [&] { return bar_->sizeHint().width() - gives <= width(); };
  if (fits()) return;
  from_->hide();
  if (fits()) return;
  slider_->hide();
  sure_->hide();
  if (fits()) return;
  accept_->setText(QString());
  reject_->setText(QString());
}

void ReviewTab::tick_from(int percent) {
  sure_->setText(QStringLiteral("%1%").arg(percent));
  // Not what replaces something a person or an import gave, what waits for its type, nor what came
  // with no confidence: those are ticked one by one.
  std::vector<AiWork::Tick> ticks;
  for (const ReviewRun& run : work_.review()) {
    for (std::size_t i = 0; i < run.items.size(); ++i) {
      const ai::Proposal& p = run.items[i].proposal;
      if (ai::caution(p).empty() && p.confidence >= 0 && list_->filter().shows(run, run.items[i])) ticks.push_back({run.id, static_cast<int>(i), p.confidence >= percent});
    }
  }
  work_.set_checked(ticks);
  if (percent >= 0 && percent <= 100) (void)window_.workspace().store().set(ai::keys::review_confident.name, std::int64_t{percent}, settings::Scope::User);
}

void ReviewTab::accept_ticked() {
  for (const auto& [run, items] : list_->ticked()) {
    if (auto done = work_.accept(run, items); !done) notify_error(this, tr("Couldn't accept the proposals"), QString::fromStdString(done.error().message));
  }
}

void ReviewTab::reject_ticked() {
  for (const auto& [run, items] : list_->ticked()) work_.reject(run, items);
}

void ReviewTab::show_current() {
  // The function beside: a second time where the window's own decompiler shows it says nothing.
  const std::vector<EditorTab*> tabs = window_.editor().all_tabs();
  decompiler_->setVisible(std::ranges::none_of(tabs, [this](const EditorTab* t) { return qobject_cast<const DecompilerTab*>(t) != nullptr && t->isVisible() && t->window() == window(); }));
  const auto [run, item] = list_->of(list_->currentItem());
  if (run == nullptr) return reason_->clear();
  const ai::Proposal& p = item->proposal;
  QStringList said{p.reason.empty() ? tr("No reason given.") : QString::fromStdString(p.reason)};
  if (const std::string look = ai::caution(p); !look.empty()) said << QStringLiteral("⚠ ") + QString::fromStdString(look);
  said << run->source;
  reason_->setText(said.join(QLatin1Char('\n')));
  reason_->setToolTip(reason_->text());
  // The listing goes to where it is, the decompiler following it: once for each, and only for
  // someone who sees it.
  const QString to = run->program + QLatin1Char('|') + (item->at.isEmpty() ? item->entry : item->at) + QLatin1Char('|') + QString::fromStdString(p.proposed);
  if (!isVisible() || to == gone_to_) return;
  gone_to_ = to;
  for (EditorTab* tab : tabs) {
    auto* program = qobject_cast<ProgramTab*>(tab);
    if (program == nullptr || program->document() == nullptr || program->document()->path() != run->program || program->view() == nullptr) continue;
    if (auto at = changeset::parse_address(program->document()->program(), to.section(QLatin1Char('|'), 1, 1).toStdString())) program->view()->go_to(*at);
    decompiler_->follow(program);
    break;
  }
}

void ReviewTab::step(int by) {
  const std::vector<QTreeWidgetItem*> rows = list_->rows();
  if (rows.empty()) return;
  const auto at = std::ranges::find(rows, list_->currentItem());
  const int now = at == rows.end() ? -1 : static_cast<int>(at - rows.begin());
  const int next = now < 0 ? 0 : (now + by + static_cast<int>(rows.size())) % static_cast<int>(rows.size());
  list_->setCurrentItem(rows[static_cast<std::size_t>(next)]);
}

void ReviewTab::decide_current(bool accept) {
  const QString run = ReviewList::run_of(list_->currentItem());
  const int index = ReviewList::item_of(list_->currentItem());
  if (run.isEmpty()) return;
  if (!accept) return work_.reject(run, {index});
  if (auto done = work_.accept(run, {index}); !done) notify_error(this, tr("Couldn't accept the proposal"), QString::fromStdString(done.error().message));
}

}  // namespace geryon::ui
