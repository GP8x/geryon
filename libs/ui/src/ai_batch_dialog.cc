#include "geryon/ui/ai_batch_dialog.hh"

#include <QAbstractButton>
#include <QComboBox>
#include <QCoreApplication>
#include <QDoubleSpinBox>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMouseEvent>
#include <QPainter>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSpinBox>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>

#include "geryon/ai/actions.hh"
#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/batch.hh"
#include "geryon/ai/probe.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_trust_card.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

constexpr int kEstimateWidth = 232;
constexpr int kFirstShown = 8;
/// How many prompts the estimate measures: an even spread of the functions chosen.
constexpr std::size_t kMeasured = 60;

QColor themed(const char* token, const QColor& fallback) {
  const ThemeManager* tm = ThemeManager::instance();
  return tm != nullptr ? tm->color(token) : fallback;
}

QLabel* quiet_label(const QString& text, QWidget* parent) {
  auto* label = new QLabel(text, parent);
  label->setForegroundRole(QPalette::PlaceholderText);
  set_text_role(label, TextRole::Small);
  return label;
}

/// What an action gives, in a line.
QString gives(const std::string& id) {
  static const std::map<std::string, const char*> said{
      {"explain", QT_TRANSLATE_NOOP("geryon::ui::AiBatchDialog", "What each function does, as one report")},
      {"summarize", QT_TRANSLATE_NOOP("geryon::ui::AiBatchDialog", "A line or two on each, as one report")},
      {"name", QT_TRANSLATE_NOOP("geryon::ui::AiBatchDialog", "Names for functions and variables, to review")},
      {"retype", QT_TRANSLATE_NOOP("geryon::ui::AiBatchDialog", "Types for variables and returns, to review")},
      {"comment", QT_TRANSLATE_NOOP("geryon::ui::AiBatchDialog", "Comments on the lines that matter, to review")},
      {"vulnerabilities", QT_TRANSLATE_NOOP("geryon::ui::AiBatchDialog", "Risky patterns in each, advisory, as one report")},
      {"tags", QT_TRANSLATE_NOOP("geryon::ui::AiBatchDialog", "Tags that say what each is, to review")},
  };
  const auto it = said.find(id);
  return it != said.end() ? QCoreApplication::translate("geryon::ui::AiBatchDialog", it->second) : QString();
}

const char* glyph_of(const std::string& id) {
  static const std::map<std::string, const char*> glyphs{{"explain", "book-open"},           {"summarize", "file-text"},           {"name", "text-cursor-input"},
                                                         {"retype", "braces"},               {"comment", "message-square-text"},   {"vulnerabilities", "shield-alert"},
                                                         {"tags", "tag"}};
  const auto it = glyphs.find(id);
  return it != glyphs.end() ? it->second : "sparkles";
}

}  // namespace

/// One of several choices as a card: its mark (an icon, or the dot of a choice), what it is, a
/// quiet line under it, a field of its own, and a count at the right.
class OptionCard final : public QAbstractButton {
 public:
  OptionCard(const QString& title, const QString& description, const char* glyph, QWidget* parent) : QAbstractButton(parent), glyph_(glyph) {
    setCheckable(true);
    setAutoExclusive(true);
    setCursor(Qt::PointingHandCursor);
    setText(title);
    setAccessibleName(title);
    row_ = new QHBoxLayout(this);
    const int mark = icon_px(IconSize::Row);
    row_->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
    row_->setSpacing(space(Space::S));
    row_->addSpacing(mark + space(Space::XS));
    auto* words = new QVBoxLayout;
    words->setSpacing(0);
    title_ = new QLabel(title, this);
    title_->setAttribute(Qt::WA_TransparentForMouseEvents);
    title_->setWordWrap(true);
    words->addWidget(title_);
    description_ = quiet_label(description, this);
    description_->setAttribute(Qt::WA_TransparentForMouseEvents);
    description_->setWordWrap(true);
    description_->setVisible(!description.isEmpty());
    words->addWidget(description_);
    row_->addLayout(words, 1);
    count_ = quiet_label({}, this);
    count_->setAttribute(Qt::WA_TransparentForMouseEvents);
    count_->setObjectName(QStringLiteral("OptionCount"));
    row_->addWidget(count_);
  }
  /// A field of the choice's own, before the count: touching it makes the choice.
  void add_field(QWidget* field) { row_->insertWidget(row_->count() - 1, field); }
  void set_title(const QString& title) {
    setText(title);
    setAccessibleName(title);
    title_->setText(title);
  }
  void set_description(const QString& text) {
    description_->setText(text);
    description_->setVisible(!text.isEmpty());
  }
  void set_count(const QString& text) { count_->setText(text); }
  [[nodiscard]] QSize sizeHint() const override { return row_->sizeHint(); }
  [[nodiscard]] QSize minimumSizeHint() const override { return row_->minimumSize(); }
  [[nodiscard]] bool hasHeightForWidth() const override { return row_->hasHeightForWidth(); }
  [[nodiscard]] int heightForWidth(int width) const override { return row_->totalHeightForWidth(width); }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QColor ai = themed("ui.ai", palette().color(QPalette::Highlight));
    const QColor line = themed("ui.control_border", palette().color(QPalette::Mid));
    const double r = current_radii().control;
    QColor fill = ai;
    fill.setAlphaF(isChecked() ? 0.09F : 0.0F);
    if (!isChecked() && underMouse() && isEnabled()) fill = themed("ui.raised", palette().color(QPalette::Button));
    p.setBrush(fill);
    p.setPen(QPen(hasFocus() && !isChecked() ? themed("ui.accent", ai) : isChecked() ? ai : line, 1));
    p.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
    const int mark = icon_px(IconSize::Row);
    const QRect at(space(Space::M), (height() - mark) / 2, mark, mark);
    if (glyph_ != nullptr) {
      p.drawPixmap(at, ui::icon(glyph_, isChecked() ? "ui.ai" : "ui.icon").pixmap(QSize(mark, mark), devicePixelRatioF()));
      return;
    }
    const QRectF ring = QRectF(at).adjusted(1.5, 1.5, -1.5, -1.5);
    p.setBrush(Qt::NoBrush);
    p.setPen(QPen(isChecked() ? ai : line, 1.5));
    p.drawEllipse(ring);
    if (isChecked()) {
      p.setPen(Qt::NoPen);
      p.setBrush(ai);
      const double in = ring.width() / 4;
      p.drawEllipse(ring.adjusted(in, in, -in, -in));
    }
  }
  bool event(QEvent* event) override {
    if (event->type() == QEvent::Enter || event->type() == QEvent::Leave) update();
    return QAbstractButton::event(event);
  }

 private:
  const char* glyph_ = nullptr;
  QHBoxLayout* row_ = nullptr;
  QLabel* title_ = nullptr;
  QLabel* description_ = nullptr;
  QLabel* count_ = nullptr;
};

/// The steps, numbered, a line between: those done are ticked and can be gone back to.
class Stepper final : public QWidget {
 public:
  Stepper(const QStringList& names, std::function<void(int)> go, QWidget* parent) : QWidget(parent), names_(names), go_(std::move(go)) {
    setObjectName(QStringLiteral("AiBatchStep"));
    setMouseTracking(true);
    setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
  }
  void set_step(int step) {
    step_ = step;
    setAccessibleName(QObject::tr("Step %1 of %2: %3").arg(step + 1).arg(names_.size()).arg(names_.value(step)));
    update();
  }
  [[nodiscard]] QSize sizeHint() const override { return {320, std::max(fontMetrics().height(), disc()) + space(Space::XS)}; }
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, sizeHint().height()}; }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QColor ai = themed("ui.ai", palette().color(QPalette::Highlight)), line = themed("ui.control_border", palette().color(QPalette::Mid));
    const QColor dim = themed("ui.secondary_text", palette().color(QPalette::PlaceholderText)), text = themed("ui.bright_text", palette().color(QPalette::Text));
    const std::vector<QRect> at = places();
    const QFont small = role_font(TextRole::Small, font());
    for (int i = 0; i < static_cast<int>(at.size()); ++i) {
      const QRect& box = at[static_cast<std::size_t>(i)];
      const QRectF ring(box.left() + 0.5, box.center().y() - disc() / 2.0, disc() - 1, disc() - 1);
      p.setPen(QPen(i <= step_ ? ai : line, 1));
      p.setBrush(i == step_ ? QBrush(ai) : QBrush(Qt::NoBrush));
      p.drawEllipse(ring);
      if (i < step_) {
        const int px = icon_px(IconSize::Chip);
        p.drawPixmap(QPointF(ring.center().x() - px / 2.0, ring.center().y() - px / 2.0), icon("check", "ui.ai").pixmap(QSize(px, px), devicePixelRatioF()));
      } else {
        p.setFont(small);
        p.setPen(i == step_ ? themed("ui.base", palette().color(QPalette::Base)) : dim);
        p.drawText(ring, Qt::AlignCenter, QString::number(i + 1));
      }
      p.setFont(font());
      p.setPen(i == step_ ? text : dim);
      p.drawText(box.adjusted(disc() + space(Space::S), 0, 0, 0), Qt::AlignLeft | Qt::AlignVCenter, names_[i]);
      if (i + 1 < static_cast<int>(at.size())) {
        const int from = box.right() + space(Space::M), to = at[static_cast<std::size_t>(i) + 1].left() - space(Space::M);
        p.fillRect(QRect(from, height() / 2, std::max(0, to - from), 1), i < step_ ? ai : line);
      }
    }
  }
  void mouseMoveEvent(QMouseEvent* event) override {
    const int i = step_at(event->pos());
    setCursor(i >= 0 && i < step_ ? Qt::PointingHandCursor : Qt::ArrowCursor);
  }
  void mouseReleaseEvent(QMouseEvent* event) override {
    if (const int i = step_at(event->pos()); event->button() == Qt::LeftButton && i >= 0 && i < step_) go_(i);
  }

 private:
  [[nodiscard]] int disc() const { return fontMetrics().height() + space(Space::XS); }
  [[nodiscard]] int step_at(QPoint at) const {
    const std::vector<QRect> all = places();
    for (int i = 0; i < static_cast<int>(all.size()); ++i) {
      if (all[static_cast<std::size_t>(i)].contains(at)) return i;
    }
    return -1;
  }
  [[nodiscard]] std::vector<QRect> places() const {
    std::vector<int> widths;
    int total = 0;
    for (const QString& name : names_) {
      widths.push_back(disc() + space(Space::S) + fontMetrics().horizontalAdvance(name) + 1);
      total += widths.back();
    }
    const int gap = names_.size() > 1 ? std::max(space(Space::L), (width() - total) / static_cast<int>(names_.size() - 1)) : 0;
    std::vector<QRect> out;
    int x = 0;
    for (const int w : widths) {
      out.emplace_back(x, 0, w, height());
      x += w + gap;
    }
    return out;
  }

  QStringList names_;
  std::function<void(int)> go_;
  int step_ = 0;
};

AiBatchDialog::AiBatchDialog(AiWork& work, MainWindow& window, QWidget* parent) : FormDialog(parent, QStringLiteral("ai_batch"), {800, 580}), work_(work), window_(window) {
  setObjectName(QStringLiteral("AiBatchDialog"));
  // The program in front; with none in front (a thread is), the one whose code was last.
  if (ProgramTab* tab = window_.editor().current_tab(); tab != nullptr && tab->document() != nullptr && tab->document()->loaded()) document_ = tab->document();
  one_page_ = work_.host().workspace_store().get(ai::keys::batch_one_page);
  set_icon("sparkles", AskKind::Assistant);
  set_title(tr("Run an AI action on functions"));
  set_state(document_ != nullptr ? document_->name() : tr("No program is open"));
  stepper_ = new Stepper({tr("Action"), tr("Functions"), tr("Limits"), tr("Run")}, [this](int i) { show_step(i); }, this);
  body()->addWidget(stepper_);
  auto* across = new QHBoxLayout;
  across->setSpacing(space(Space::L));
  scroll_ = new QScrollArea(this);
  scroll_->setFrameShape(QFrame::NoFrame);
  scroll_->setObjectName(QStringLiteral("FormPane"));  // on the dialog's own surface
  scroll_->setWidgetResizable(true);
  scroll_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  auto* column = new QWidget(scroll_);
  column->setObjectName(QStringLiteral("FormPaneContent"));
  auto* rows = new QVBoxLayout(column);
  rows->setContentsMargins(0, 0, space(Space::S), 0);
  rows->setSpacing(space(Space::L));
  pages_[0] = action_page();
  pages_[1] = functions_page();
  pages_[2] = limits_page();
  pages_[3] = run_page();
  for (QWidget* page : pages_) rows->addWidget(page);
  rows->addStretch(1);
  scroll_->setWidget(column);
  across->addWidget(scroll_, 1);
  across->addWidget(estimate_card(), 0, Qt::AlignTop);
  body()->addLayout(across, 1);
  // A batch profile on a host that isn't trusted: asked here, before Run.
  trust_ = new AiTrustCard(work_.host(), this);
  body()->addWidget(trust_);
  error_ = new QLabel(this);
  error_->setObjectName(QStringLiteral("AiBatchError"));
  error_->setWordWrap(true);
  error_->setProperty("error", true);
  error_->hide();
  body()->addWidget(error_);

  page_button_ = add_secondary({});
  page_button_->setObjectName(QStringLiteral("AiBatchOnePage"));
  connect(page_button_, &QPushButton::clicked, this, [this] {
    one_page_ = !one_page_;
    (void)window_.workspace().store().set(ai::keys::batch_one_page.name, one_page_, settings::Scope::User);
    show_step(step_);
  });
  back_ = add_button(tr("Back"));
  back_->setObjectName(QStringLiteral("AiBatchBack"));
  connect(back_, &QPushButton::clicked, this, [this] { show_step(step_ - 1); });
  set_accept(tr("Run"))->setProperty("tone", QStringLiteral("ai"));
  set_accept_check([this] {
    if (!one_page_ && step_ < 3) {
      show_step(step_ + 1);
      return false;
    }
    return !start().isEmpty();
  });

  estimate_timer_ = new QTimer(this);
  estimate_timer_->setSingleShot(true);
  estimate_timer_->setInterval(200);
  connect(estimate_timer_, &QTimer::timeout, this, &AiBatchDialog::update_estimate);
  connect(trust_, &AiTrustCard::answered, this, [this](AiTrustCard::Answer a) {
    if (a == AiTrustCard::Answer::Canceled) return reject();
    asking_ = false;
    if (a == AiTrustCard::Answer::UseInstead) set_profile(trust_->instead());
    refresh();
  });
  const settings::Store& store = work_.host().workspace_store();
  asking_ = trust_->ask(QString::fromStdString(store.get(ai::keys::batch_profile, window_.workspace().session().context())), document_ != nullptr ? document_->name() : QString(),
                        AiTrustCard::For::Batch);
  set_action(QStringLiteral("name"));
  show_step(0);
}

// --- The steps ------------------------------------------------------------------------------

QWidget* AiBatchDialog::action_page() {
  auto* page = new QWidget(this);
  auto* column = new QVBoxLayout(page);
  column->setContentsMargins(0, 0, 0, 0);
  column->setSpacing(space(Space::S));
  column->addWidget(form_heading(tr("Action"), page));
  auto* grid = new QGridLayout;
  grid->setSpacing(space(Space::S));
  int i = 0;
  for (const ai::ActionSpec& a : ai::actions()) {
    if (a.target) continue;  // one about a variable runs on one function
    const QString id = QString::fromStdString(a.id);
    auto* card = new OptionCard(QString::fromStdString(a.title), gives(a.id), glyph_of(a.id), page);
    card->setObjectName(QStringLiteral("AiBatchAction"));
    card->setProperty("action", id);
    connect(card, &QAbstractButton::toggled, this, [this](bool on) {
      if (on) refresh();
    });
    grid->addWidget(card, i / 2, i % 2);
    actions_[id] = card;
    ++i;
  }
  grid->setColumnStretch(0, 1);
  grid->setColumnStretch(1, 1);
  column->addLayout(grid);
  return page;
}

QWidget* AiBatchDialog::functions_page() {
  auto* page = new QWidget(this);
  auto* column = new QVBoxLayout(page);
  column->setContentsMargins(0, 0, 0, 0);
  column->setSpacing(space(Space::S));
  column->addWidget(form_heading(tr("Functions"), page));
  const auto number = [](std::size_t n) { return QLocale().toString(static_cast<qulonglong>(n)); };
  const auto card = [&](const QString& title, const char* name) {
    auto* c = new OptionCard(title, {}, nullptr, page);
    c->setObjectName(QLatin1String(name));
    connect(c, &QAbstractButton::toggled, this, [this](bool on) {
      if (on) refresh();
    });
    column->addWidget(c);
    return c;
  };
  given_card_ = card({}, "AiBatchGiven");
  given_card_->hide();
  default_ = card(tr("Functions with default names"), "AiBatchDefault");
  default_->setToolTip(tr("Those nobody has named: FUN_…"));
  selection_ = card(tr("Those in the listing's selection"), "AiBatchSelection");
  named_ = card(tr("Names containing"), "AiBatchNamed");
  filter_ = new QLineEdit(named_);
  filter_->setPlaceholderText(tr("text in the name, any case"));
  filter_->setMinimumWidth(140);
  named_->add_field(filter_);
  connect(filter_, &QLineEdit::textChanged, this, [this] {
    named_->setChecked(true);
    refresh();
  });
  tagged_ = card(tr("With the tag"), "AiBatchTagged");
  tag_ = new QComboBox(tagged_);
  tagged_->add_field(tag_);
  connect(tag_, &QComboBox::activated, this, [this] {
    tagged_->setChecked(true);
    refresh();
  });
  called_ = card({}, "AiBatchCalled");
  all_ = card(tr("Every function"), "AiBatchAll");
  std::map<QString, int> tags;
  if (document_ != nullptr && document_->loaded()) {
    const listing::ListingModel& m = document_->listing();
    default_->set_count(number(ai::pick_functions(m, ai::FunctionSet::DefaultNames).size()));
    all_->set_count(number(ai::pick_functions(m, ai::FunctionSet::All).size()));
    const std::size_t in_selection = selected().size();
    selection_->set_count(number(in_selection));
    selection_->setEnabled(in_selection > 0);
    for (const program::Function& f : m.functions().all()) {
      if (f.external || f.thunked) continue;
      for (const std::string& t : f.tags) ++tags[QString::fromStdString(t)];
    }
    // The function the cursor is in, else main.
    const program::Function* f = nullptr;
    if (ProgramTab* tab = window_.editor().current_tab(); tab != nullptr && tab->view() != nullptr) f = m.function_containing(tab->view()->cursor_address());
    if (f == nullptr) {
      if (const auto at = m.find("main")) f = m.function_at(*at);
    }
    if (f != nullptr && f->symbol != nullptr && !f->external) {
      from_ = f->entry.str();
      const QString name = fontMetrics().elidedText(QString::fromStdString(m.symbols().name(*f->symbol)), Qt::ElideMiddle, kEstimateWidth);
      called_->set_title(tr("%1 and everything it calls").arg(name));
    }
  }
  for (const auto& [name, n] : tags) tag_->addItem(QStringLiteral("%1 (%2)").arg(name, QLocale().toString(n)), name);
  tagged_->setVisible(!tags.empty());
  called_->setVisible(!from_.empty());
  default_->setChecked(true);
  // Those answered before, and how many at most.
  skip_row_ = new QWidget(page);
  auto* skip = new QHBoxLayout(skip_row_);
  skip->setContentsMargins(0, 0, 0, 0);
  skip->setSpacing(space(Space::S));
  skip_ = new Switch(skip_row_);
  skip_->setObjectName(QStringLiteral("AiBatchSkip"));
  skip_->setChecked(true);
  skip->addWidget(skip_);
  skip_words_ = new QLabel(skip_row_);
  skip->addWidget(skip_words_, 1);
  column->addWidget(skip_row_);
  connect(skip_, &QAbstractButton::toggled, this, &AiBatchDialog::refresh);
  limit_ = new QSpinBox(page);
  limit_->setRange(0, 1'000'000);
  limit_->setGroupSeparatorShown(true);
  limit_->setSpecialValueText(tr("all of them"));
  connect(limit_, &QSpinBox::valueChanged, this, &AiBatchDialog::refresh);
  auto* most = new QHBoxLayout;
  most->setSpacing(space(Space::S));
  most->addWidget(new QLabel(tr("At most"), page));
  most->addWidget(limit_);
  most->addStretch(1);
  column->addLayout(most);
  return page;
}

QWidget* AiBatchDialog::limits_page() {
  auto* page = new QWidget(this);
  auto* column = new QVBoxLayout(page);
  column->setContentsMargins(0, 0, 0, 0);
  column->setSpacing(space(Space::S));
  column->addWidget(form_heading(tr("Profile"), page));
  auto* row = new QHBoxLayout;
  row->setSpacing(space(Space::S));
  profile_box_ = new QComboBox(page);
  profile_box_->setObjectName(QStringLiteral("AiBatchProfile"));
  profile_box_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
  profile_box_->setMinimumContentsLength(8);
  const AiHost& host = work_.host();
  const ai::Profile* chosen = host.profiles().resolve(host.workspace_store().get(ai::keys::batch_profile, window_.workspace().session().context()));
  for (const ai::Profile& p : host.profiles().profiles) {
    profile_box_->addItem(reach_badge(host.reach(p.base_url)), QStringLiteral("%1 · %2").arg(QString::fromStdString(p.name), QString::fromStdString(p.model)), QString::fromStdString(p.name));
  }
  profile_box_->setCurrentIndex(chosen != nullptr ? profile_box_->findData(QString::fromStdString(chosen->name)) : -1);
  connect(profile_box_, &QComboBox::activated, this, [this] {
    set_profile(profile_box_->currentData().toString());
    asking_ = trust_->ask(profile_box_->currentData().toString(), document_ != nullptr ? document_->name() : QString(), AiTrustCard::For::Batch);
    if (!asking_) trust_->hide();
    refresh();
  });
  row->addWidget(profile_box_, 1);
  concurrency_ = new QSpinBox(page);
  concurrency_->setRange(0, 4096);
  concurrency_->setSuffix(tr(" at once"));
  concurrency_->setToolTip(tr("How many functions are asked about at the same time"));
  connect(concurrency_, &QSpinBox::valueChanged, this, &AiBatchDialog::refresh);
  row->addWidget(concurrency_);
  column->addLayout(row);
  column->addSpacing(space(Space::S));
  column->addWidget(form_heading(tr("Stop when"), page));
  const auto card = [&](const QString& title, const QString& description, const char* name) {
    auto* c = new OptionCard(title, description, nullptr, page);
    c->setObjectName(QLatin1String(name));
    connect(c, &QAbstractButton::toggled, this, [this](bool on) {
      if (on) refresh();
    });
    column->addWidget(c);
    return c;
  };
  by_tokens_ = card(tr("It has spent"), tr("About twice the estimate, to begin with; it stops there and asks"), "AiBatchByTokens");
  tokens_ = new QSpinBox(by_tokens_);
  tokens_->setRange(0, 1'000'000'000);
  tokens_->setSingleStep(100'000);
  tokens_->setGroupSeparatorShown(true);
  tokens_->setSuffix(tr(" tokens"));
  tokens_->setSpecialValueText(tr("no limit"));
  tokens_->setFixedWidth(150);
  by_tokens_->add_field(tokens_);
  connect(tokens_, &QSpinBox::valueChanged, this, [this] {
    budget_set_ = true;
    by_tokens_->setChecked(true);
    refresh();
  });
  by_cost_ = card(tr("It has cost"), {}, "AiBatchByCost");
  cost_ = new QDoubleSpinBox(by_cost_);
  cost_->setRange(0, 100'000);
  cost_->setDecimals(2);
  cost_->setPrefix(QStringLiteral("$"));
  cost_->setFixedWidth(150);
  by_cost_->add_field(cost_);
  connect(cost_, &QDoubleSpinBox::valueChanged, this, [this] {
    by_cost_->setChecked(true);
    refresh();
  });
  never_ = card(tr("Never: run to the end"), {}, "AiBatchNever");
  by_tokens_->setChecked(true);
  return page;
}

QWidget* AiBatchDialog::run_page() {
  auto* page = new QWidget(this);
  auto* column = new QVBoxLayout(page);
  column->setContentsMargins(0, 0, 0, 0);
  column->setSpacing(space(Space::S));
  column->addWidget(form_heading(tr("Run"), page));
  summary_ = new QLabel(page);
  summary_->setObjectName(QStringLiteral("AiBatchSummary"));
  summary_->setWordWrap(true);
  column->addWidget(summary_);
  return page;
}

QWidget* AiBatchDialog::estimate_card() {
  auto* card = new QFrame(this);
  card->setObjectName(QStringLiteral("AiBatchEstimateCard"));
  card->setFixedWidth(kEstimateWidth);
  auto* column = new QVBoxLayout(card);
  column->setContentsMargins(space(Space::M), space(Space::M), space(Space::M), space(Space::M));
  column->setSpacing(space(Space::S));
  column->addWidget(form_heading(tr("Estimate"), card));
  total_ = new QLabel(card);
  total_->setObjectName(QStringLiteral("AiBatchTotal"));
  set_text_role(total_, TextRole::Title);
  column->addWidget(total_);
  estimate_ = new QLabel(card);
  estimate_->setObjectName(QStringLiteral("AiBatchEstimate"));
  estimate_->setWordWrap(true);
  estimate_->setTextFormat(Qt::RichText);
  set_text_role(estimate_, TextRole::Small);
  estimate_->setToolTip(tr("From each function's prompt, made without sending; its C, when the batch decompiles it, may be shorter"));
  column->addWidget(estimate_);
  first_heading_ = form_heading({}, card);
  first_heading_->setObjectName(QStringLiteral("AiBatchCount"));
  column->addWidget(first_heading_);
  first_ = new QLabel(card);
  first_->setObjectName(QStringLiteral("AiBatchFirst"));
  first_->setTextFormat(Qt::PlainText);
  set_text_role(first_, TextRole::Small);
  first_->setForegroundRole(QPalette::PlaceholderText);
  column->addWidget(first_);
  return card;
}

// --- What's chosen --------------------------------------------------------------------------

void AiBatchDialog::set_functions(std::vector<std::string> entries) {
  given_ = std::move(entries);
  given_card_->set_title(given_.size() == 1 ? tr("The function chosen in Functions") : tr("The %1 chosen in Functions").arg(QLocale().toString(static_cast<qulonglong>(given_.size()))));
  given_card_->set_count(QLocale().toString(static_cast<qulonglong>(given_.size())));
  given_card_->show();
  given_card_->setChecked(true);
  refresh();
}

std::vector<std::string> AiBatchDialog::selected() const {
  // The selection's: functions it holds the entry of, or is in.
  std::vector<std::string> out;
  ProgramTab* tab = window_.editor().current_tab();
  if (document_ == nullptr || tab == nullptr || tab->view() == nullptr || tab->document() != document_) return out;
  const listing::ListingModel& model = document_->listing();
  const program::AddressSet chosen = tab->view()->selection();
  if (chosen.empty()) return out;
  std::set<std::string> in;
  for (const auto& r : chosen.ranges()) {
    if (const program::Function* f = model.function_containing(r.first)) in.insert(f->entry.str());
  }
  for (const program::Function& f : model.functions().all()) {
    if (chosen.contains(f.entry)) in.insert(f.entry.str());
  }
  for (const std::string& entry : ai::pick_functions(model, ai::FunctionSet::All)) {
    if (in.contains(entry)) out.push_back(entry);
  }
  return out;
}

std::vector<std::string> AiBatchDialog::picked() const {
  if (document_ == nullptr || !document_->loaded()) return {};
  const listing::ListingModel& model = document_->listing();
  if (given_card_->isChecked()) return given_;
  if (default_->isChecked()) return ai::pick_functions(model, ai::FunctionSet::DefaultNames);
  if (named_->isChecked()) {
    const std::string text = filter_->text().trimmed().toStdString();
    return text.empty() ? std::vector<std::string>{} : ai::pick_functions(model, ai::FunctionSet::Named, text);
  }
  if (all_->isChecked()) return ai::pick_functions(model, ai::FunctionSet::All);
  if (selection_->isChecked()) return selected();
  if (called_->isChecked()) {
    const auto known = calls_.find(from_);
    return known != calls_.end() ? known->second : calls_.emplace(from_, ai::pick_called(model, from_)).first->second;
  }
  if (tagged_->isChecked()) {
    const std::string tag = tag_->currentData().toString().toStdString();
    std::set<std::string> with;
    for (const program::Function& f : model.functions().all()) {
      if (std::ranges::find(f.tags, tag) != f.tags.end()) with.insert(f.entry.str());
    }
    std::vector<std::string> out = ai::pick_functions(model, ai::FunctionSet::All);
    std::erase_if(out, [&](const std::string& entry) { return !with.contains(entry); });
    return out;
  }
  return {};
}

std::vector<std::string> AiBatchDialog::chosen() const {
  std::vector<std::string> out = picked();
  if (skip_->isChecked() && !answered_.empty()) std::erase_if(out, [this](const std::string& entry) { return answered_.contains(entry); });
  if (const auto limit = static_cast<std::size_t>(limit_->value()); limit > 0 && out.size() > limit) out.resize(limit);
  return out;
}

QString AiBatchDialog::picked_words() const {
  if (given_card_->isChecked()) return tr("the functions chosen in Functions");
  if (default_->isChecked()) return tr("functions with default names");
  if (selection_->isChecked()) return tr("the functions in the selection");
  if (named_->isChecked()) return tr("names containing “%1”").arg(filter_->text().trimmed());
  if (tagged_->isChecked()) return tr("functions tagged %1").arg(tag_->currentData().toString());
  if (called_->isChecked()) return called_->text();
  return tr("every function");
}

QString AiBatchDialog::held() const {
  if (document_ == nullptr) return tr("Open a program first: a batch runs on the one in front");
  const bool last = one_page_ || step_ == 3;
  if (step_ >= 1 || last) {
    const std::vector<std::string> all = picked();
    if (named_->isChecked() && filter_->text().trimmed().isEmpty()) return tr("Say what the names contain");
    if (all.empty()) return tr("There are none of these: choose other functions");
    if (chosen().empty()) return tr("All of these have an answer already");
  }
  if ((step_ >= 2 || last) && by_cost_->isChecked() && cost_->value() <= 0) return tr("Say what it may cost");
  if (last && asking_) return tr("Answer the question about %1 first").arg(QString::fromStdString(trust_->host()));
  return {};
}

void AiBatchDialog::refresh() {
  if (accept_button() == nullptr) return;  // still being made
  const QString id = action();
  answered_ = document_ != nullptr ? work_.answered_in_batches(document_->path(), id) : std::set<std::string>{};
  const std::vector<std::string> all = picked();
  const auto before = std::ranges::count_if(all, [this](const std::string& entry) { return answered_.contains(entry); });
  skip_row_->setVisible(before > 0);
  skip_words_->setText(tr("Skip those an earlier run answered · %1").arg(QLocale().toString(static_cast<qlonglong>(before))));
  if (calls_.contains(from_)) called_->set_count(QLocale().toString(static_cast<qulonglong>(calls_.at(from_).size())));
  // What the profile says of itself.
  const AiHost& host = work_.host();
  const ai::Profile* profile = host.profiles().resolve(profile_.empty() ? host.workspace_store().get(ai::keys::batch_profile, window_.workspace().session().context()) : profile_);
  concurrency_->setSpecialValueText(tr("%1 at once").arg(profile != nullptr ? profile->max_concurrency : 1));
  const bool priced = profile != nullptr && ai::prices_of(*profile).has_value();
  by_cost_->setEnabled(priced);
  by_cost_->set_description(priced ? tr("At the profile's prices") : tr("%1 has no prices, so its cost can't be capped").arg(profile != nullptr ? QString::fromStdString(profile->name) : tr("The profile")));
  if (!priced && by_cost_->isChecked()) by_tokens_->setChecked(true);
  const std::vector<std::string> run = chosen();
  const QString title = actions_.contains(id) ? actions_.at(id)->text() : QString();
  set_note(QStringLiteral("%1 · %2").arg(title, picked_words()));
  never_->set_description(tr("All %1, whatever they take").arg(QLocale().toString(static_cast<qulonglong>(run.size()))));
  // The check, as a sentence, and what becomes of what it says.
  const ai::ActionSpec* spec = ai::find_action(id.toStdString());
  const bool proposes = spec != nullptr && spec->answer == ai::ActionSpec::Answer::Proposals;
  const int at_once = concurrency_->value() > 0 ? concurrency_->value() : profile != nullptr ? profile->max_concurrency : 1;
  const QString stops = by_tokens_->isChecked() && tokens_->value() > 0 ? tr("It stops and asks at %1 tokens.").arg(short_count(tokens_->value()))
                        : by_cost_->isChecked()                          ? tr("It stops and asks at $%1.").arg(cost_->value(), 0, 'f', 2)
                                                                         : tr("It runs to the end.");
  summary_->setText(QStringLiteral("<p><b>%1</b>: %2</p><p>%3 %4</p><p>%5</p>")
                        .arg(title.toHtmlEscaped(), tr("%n function(s), %1", nullptr, static_cast<int>(run.size())).arg(picked_words()).toHtmlEscaped(),
                             tr("%1 at a time, with %2 (%3).")
                                 .arg(at_once)
                                 .arg(profile != nullptr ? QString::fromStdString(profile->name) : tr("no profile"), profile != nullptr ? QString::fromStdString(profile->model) : QString())
                                 .toHtmlEscaped(),
                             stops.toHtmlEscaped(),
                             (proposes ? tr("What it proposes waits in Review: the program doesn't change until you accept it.")
                                       : tr("The answers come as one report, a section a function. The program doesn't change."))
                                 .toHtmlEscaped()));
  // The first of them, with their sizes.
  QStringList first;
  if (document_ != nullptr) {
    const listing::ListingModel& m = document_->listing();
    for (const std::string& entry : run) {
      if (first.size() == kFirstShown) break;
      const auto at = changeset::parse_address(document_->program(), entry);
      const program::Function* f = at ? m.function_at(*at) : nullptr;
      if (f == nullptr) continue;
      const QString name = f->symbol != nullptr ? QString::fromStdString(m.symbols().name(*f->symbol)) : QString::fromStdString(entry);
      first << first_->fontMetrics().elidedText(name, Qt::ElideMiddle, kEstimateWidth - 2 * space(Space::M));
    }
    if (static_cast<std::size_t>(first.size()) < run.size()) first << QStringLiteral("…");
  }
  first_heading_->setText(run.size() > static_cast<std::size_t>(kFirstShown) ? tr("First of %1").arg(QLocale().toString(static_cast<qulonglong>(run.size())))
                                                                             : tr("%n function(s)", nullptr, static_cast<int>(run.size())));
  first_->setText(first.join(QLatin1Char('\n')));
  set_check(held());
  if (estimate_timer_ != nullptr) estimate_timer_->start();
}

void AiBatchDialog::show_step(int i) {
  step_ = std::clamp(i, 0, 3);
  for (int k = 0; k < 4; ++k) pages_[k]->setVisible(one_page_ || k == step_);
  stepper_->setVisible(!one_page_);
  stepper_->set_step(step_);
  page_button_->setText(one_page_ ? tr("In four steps") : tr("All on one page"));
  back_->setVisible(!one_page_);
  back_->setEnabled(step_ > 0);
  const bool last = one_page_ || step_ == 3;
  static const char* const kNext[] = {QT_TR_NOOP("Next: functions"), QT_TR_NOOP("Next: limits"), QT_TR_NOOP("Next: review and run")};
  accept_button()->setText(last ? tr("Run") : tr(kNext[step_]));
  accept_button()->setObjectName(last ? QStringLiteral("AiBatchRun") : QStringLiteral("AiBatchNext"));
  refresh();
  fit_pane();
  if (last) update_estimate();
  // The keys on the step's choice: its arrows move, Enter goes on.
  for (QAbstractButton* b : pages_[step_]->findChildren<QAbstractButton*>()) {
    if (dynamic_cast<OptionCard*>(b) != nullptr && b->isChecked()) return b->setFocus(Qt::OtherFocusReason);
  }
  accept_button()->setFocus(Qt::OtherFocusReason);
}

void AiBatchDialog::fit_pane() {
  int needs = 0;
  for (const QWidget* page : pages_) needs = std::max(needs, page->minimumSizeHint().width());
  scroll_->setMinimumWidth(needs + scroll_->widget()->layout()->contentsMargins().right() + scroll_->verticalScrollBar()->sizeHint().width());
}

// --- What it would take ---------------------------------------------------------------------

QString AiBatchDialog::estimate_text() const { return estimate_->text(); }

void AiBatchDialog::update_estimate() {
  estimate_timer_->stop();
  const AiWork::BatchEstimate e = document_ != nullptr ? work_.estimate_batch(document_, action(), chosen(), profile_, concurrency_->value(), kMeasured) : AiWork::BatchEstimate{};
  if (e.functions == 0 || e.measured == 0) {
    total_->setText(QStringLiteral("–"));
    return estimate_->setText(e.functions == 0 ? tr("No functions chosen") : tr("It can't be estimated: the action's prompt isn't made"));
  }
  total_->setText(tr("~%1 tokens").arg(short_count(e.total_in + e.out)));
  // Twice of it, rounded to what reads well, until someone says otherwise.
  if (!budget_set_) {
    const double twice = 2.0 * static_cast<double>(e.total_in + e.out);
    const double unit = std::pow(10.0, std::floor(std::log10(std::max(10.0, twice))) - 1);
    const QSignalBlocker quiet(tokens_);
    tokens_->setValue(static_cast<int>(std::min(1e9, std::ceil(twice / unit) * unit)));
  }
  QStringList rows;
  const auto row = [&](const QString& what, const QString& said) {
    rows << QStringLiteral("<tr><td style='padding-right:10px'>%1</td><td>%2</td></tr>").arg(what.toHtmlEscaped(), said.toHtmlEscaped());
  };
  row(tr("Functions"), QLocale().toString(e.functions));
  row(tr("Sent"), tr("%1 tokens in · %2 out").arg(short_count(e.total_in), short_count(e.out)));
  row(tr("Average"), tr("%1 each").arg(short_count(e.average)));
  row(tr("Largest"), QStringLiteral("%1 · %2").arg(e.largest_name.size() > 18 ? e.largest_name.left(17) + QChar(0x2026) : e.largest_name, short_count(e.largest)));
  const int minutes = static_cast<int>(std::ceil(e.seconds / 60.0));
  row(tr("Time"), minutes <= 1 ? tr("about a minute") : tr("~%1 minutes").arg(minutes));
  row(tr("Cost"), e.cost ? tr("about %1").arg(QString::fromStdString(ai::cost_text(*e.cost))) : tr("not priced"));
  QString notes;
  const auto note = [&](const QString& said) { notes += QStringLiteral("<p>%1</p>").arg(said.toHtmlEscaped()); };
  if (e.too_big > 0) note(tr("%n function(s) don't fit the context window: cut to fit", nullptr, e.too_big));
  if (by_tokens_->isChecked() && tokens_->value() > 0 && e.total_in + e.out > tokens_->value()) note(tr("Over the token limit: it stops part way"));
  if (by_cost_->isChecked() && cost_->value() > 0 && e.cost && *e.cost > cost_->value()) note(tr("Over the cost limit: it stops part way"));
  estimate_->setText(QStringLiteral("<table cellspacing=2>%1</table>%2").arg(rows.join(QString()), notes));
}

// --- Running it -----------------------------------------------------------------------------

QString AiBatchDialog::start() {
  const auto refuse = [this](const QString& why) {
    error_->setText(why);
    error_->setVisible(!why.isEmpty());
    return QString();
  };
  if (document_ == nullptr) return refuse(tr("Open a program first."));
  if (asking_) return refuse(tr("Answer the question about %1 first.").arg(QString::fromStdString(trust_->host())));
  AiWork::BatchOptions options;
  options.profile = profile_;
  options.max_tokens = by_tokens_->isChecked() ? tokens_->value() : 0;
  options.max_cost = by_cost_->isChecked() ? cost_->value() : 0;
  options.concurrency = concurrency_->value();
  auto started = work_.start_batch(document_, action(), chosen(), options);
  if (!started) return refuse(QString::fromStdString(started.error().message));
  started_ = *started;
  return started_;
}

void AiBatchDialog::set_profile(const QString& name) {
  profile_ = name.toStdString();
  const QSignalBlocker quiet(profile_box_);
  profile_box_->setCurrentIndex(profile_box_->findData(name));
}

void AiBatchDialog::set_action(const QString& id) {
  if (const auto it = actions_.find(id); it != actions_.end()) {
    it->second->setChecked(true);
    if (isVisible() && step_ == 0) it->second->setFocus(Qt::OtherFocusReason);
  }
  refresh();
}

QString AiBatchDialog::action() const {
  for (const auto& [id, card] : actions_) {
    if (card->isChecked()) return id;
  }
  return {};
}

void AiBatchDialog::choose_all() { all_->setChecked(true); }

void AiBatchDialog::choose_named(const QString& text) { filter_->setText(text); }

void AiBatchDialog::set_budget(std::int64_t tokens, double cost, int concurrency) {
  concurrency_->setValue(concurrency);
  budget_set_ = true;
  if (cost > 0) {
    cost_->setValue(cost);
    by_cost_->setChecked(true);
  } else if (tokens > 0) {
    tokens_->setValue(static_cast<int>(tokens));
    by_tokens_->setChecked(true);
  } else {
    never_->setChecked(true);
  }
  refresh();
}

QString AiBatchDialog::said() const { return error_->text(); }

}  // namespace geryon::ui
