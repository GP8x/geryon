#include "geryon/ui/matches_tab.hh"

#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QScrollBar>
#include <QSplitter>
#include <QStringList>
#include <QStyle>
#include <QTableWidget>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <chrono>
#include <future>
#include <initializer_list>

#include <nlohmann/json.hpp>

#include "geryon/ai/batch.hh"
#include "geryon/ai/triage.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/compare/compare_settings.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/bar_fit.hh"
#include "geryon/ui/compare_tab.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui_core/design.hh"
#include "rows_filter.hh"

namespace geryon::ui {

namespace {

QString q(const std::string& s) { return QString::fromStdString(s); }

enum Column { kA, kB, kBy, kSimilarity, kConfidence, kState, kKind, kInterest, kChange, kColumns };

/// Sorts by the number it holds where it has one.
class SortItem : public QTableWidgetItem {
 public:
  using QTableWidgetItem::QTableWidgetItem;
  bool operator<(const QTableWidgetItem& other) const override {
    const QVariant x = data(Qt::UserRole + 1), y = other.data(Qt::UserRole + 1);
    if (x.isValid() && y.isValid()) return x.toDouble() < y.toDouble();
    return QTableWidgetItem::operator<(other);
  }
};
QTableWidgetItem* sorted_number(double value, int decimals) {
  auto* item = new SortItem(QString::number(value, 'f', decimals));
  item->setData(Qt::UserRole + 1, value);
  item->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
  return item;
}

QString address_text(program::Address a) { return q(program::ghidra_address_string(a)); }

/// How a pair was made, in words.
QString how_matched(compare::Matcher by) {
  switch (by) {
    case compare::Matcher::ExactBytes: return QObject::tr("Same bytes");
    case compare::Matcher::ExactInstructions: return QObject::tr("Same instructions");
    case compare::Matcher::Names: return QObject::tr("By name");
    case compare::Matcher::References: return QObject::tr("By its references");
    case compare::Matcher::Calls: return QObject::tr("By its calls");
    case compare::Matcher::Structure: return QObject::tr("By its structure");
    case compare::Matcher::Manual: return QObject::tr("By hand");
    case compare::Matcher::Imported: return QObject::tr("Imported");
  }
  return {};
}

QString decision_text(compare::PairState state) {
  switch (state) {
    case compare::PairState::Accepted: return QObject::tr("✓ accepted");
    case compare::PairState::Rejected: return QObject::tr("✗ rejected");
    default: return {};
  }
}

/// Gives a button these words, as wide as the longest it ever has: what's beside it stays where it is.
void set_words(QPushButton* button, const QString& now, const QString& other) {
  button->ensurePolished();
  button->setMinimumWidth(0);
  int width = 0;
  for (const QString& words : {other, now}) {
    button->setText(words);
    width = std::max(width, button->sizeHint().width());
  }
  button->setMinimumWidth(width);
}

/// Port's dialog: which pairs, and what to carry, the port.* settings its controls.
class PortDialog : public FormDialog {
 public:
  PortDialog(const settings::Store& store, const QString& from, int confident, int selected, int all, QWidget* parent)
      : FormDialog(parent, QStringLiteral("port_matches"), QSize(680, 0)) {
    set_title(tr("Port from %1").arg(from));
    set_state(tr("What's carried over is reviewed before anything here changes"));
    set_icon("file-input");
    QFormLayout* rows = form_rows(body());
    // The selected ones are offered once some are.
    using Pairs = MatchesTab::PortPairs;
    offered_ = {Pairs::ConfidentAndAccepted, Pairs::AllNotRejected};
    QStringList named{tr("Confident and accepted (%1)").arg(confident), tr("All not rejected (%1)").arg(all)};
    if (selected > 0) {
      offered_.insert(offered_.begin() + 1, Pairs::Selected);
      named.insert(1, tr("Selected (%1)").arg(selected));
    }
    pairs_ = store.get(compare::keys::port_confident_only) ? 0 : static_cast<int>(offered_.size()) - 1;
    rows->addRow(tr("Pairs"), choice_control(named, pairs_, this, [this](int i) { pairs_ = i; }));
    // Every field in one column: ticks in rows that wrap, choices under them.
    const auto ticks = [&](const QString& label) {
      auto* row = new QWidget(this);
      rows->addRow(label, row);
      return flow_layout(row);
    };
    const auto tick = [this](QLayout* into, const QString& text, bool on) {
      auto* c = new QCheckBox(text, this);
      c->setChecked(on);
      into->addWidget(c);
      return c;
    };
    QLayout* carry = ticks(tr("Carry"));
    names_ = tick(carry, tr("Names"), store.get(compare::keys::port_names));
    labels_ = tick(carry, tr("Labels at matched instructions"), store.get(compare::keys::port_labels));
    tags_ = tick(carry, tr("Tags"), store.get(compare::keys::port_tags));
    data_labels_ = tick(carry, tr("Data labels"), store.get(compare::keys::port_data_labels));
    data_types_ = tick(carry, tr("Data types"), store.get(compare::keys::port_data_types));
    const auto choice = [&](const QString& label, const std::string& now) {
      auto* c = new QComboBox(this);
      c->addItem(tr("No"), QStringLiteral("none"));
      c->addItem(tr("Skeleton types"), QStringLiteral("skeleton"));
      c->addItem(tr("Whole types"), QStringLiteral("full"));
      c->setCurrentIndex(std::max(0, c->findData(q(now))));
      rows->addRow(label, c);
      return c;
    };
    signature_ = choice(tr("Signatures"), store.get(compare::keys::port_signature));
    variables_ = choice(tr("Variables"), store.get(compare::keys::port_variables));
    variables_->setToolTip(tr("Each pair is decompiled to find them, which takes longer"));
    QLayout* comments = ticks(tr("Comments"));
    const settings::StringList kinds = store.get(compare::keys::port_comments);
    for (const auto& [id, text] : {std::pair{"eol", tr("EOL")}, std::pair{"pre", tr("Pre")}, std::pair{"post", tr("Post")}, std::pair{"plate", tr("Plate")},
                                   std::pair{"repeatable", tr("Repeatable")}}) {
      auto* c = tick(comments, text, std::ranges::find(kinds, std::string(id)) != kinds.end());
      c->setProperty("kind", QString::fromLatin1(id));
      comment_kinds_.push_back(c);
    }
    keep_comments_ = new QCheckBox(tr("Keep this program's own comments"), this);
    keep_comments_->setChecked(store.get(compare::keys::port_keep_comments));
    rows->addRow(QString(), keep_comments_);
    remember_ = new QCheckBox(tr("Remember these choices"), this);
    rows->addRow(QString(), remember_);
    set_accept(tr("Review"));
  }

  [[nodiscard]] MatchesTab::PortPairs pairs() const { return offered_[static_cast<std::size_t>(pairs_)]; }
  [[nodiscard]] compare::PortOptions options() const {
    compare::PortOptions o;
    o.names = names_->isChecked();
    o.labels = labels_->isChecked();
    o.tags = tags_->isChecked();
    o.data_labels = data_labels_->isChecked();
    o.data_types = data_types_->isChecked();
    o.keep_comments = keep_comments_->isChecked();
    const QString sig = signature_->currentData().toString(), var = variables_->currentData().toString();
    o.signature = sig == QStringLiteral("none") ? compare::PortOptions::Signature::None
                  : sig == QStringLiteral("full") ? compare::PortOptions::Signature::Full
                                                   : compare::PortOptions::Signature::Skeleton;
    o.variables = var == QStringLiteral("skeleton") ? compare::PortOptions::Variables::Skeleton
                  : var == QStringLiteral("full")   ? compare::PortOptions::Variables::Full
                                                    : compare::PortOptions::Variables::None;
    o.comments.clear();
    for (QCheckBox* c : comment_kinds_) {
      if (c->isChecked()) o.comments.push_back(compare::comment_kind_named(c->property("kind").toString().toStdString()));
    }
    return o;
  }
  /// "Remember these": the choices written back as the user's settings.
  void remember(settings::Store& store) const {
    if (!remember_->isChecked()) return;
    const auto set = [&](std::string_view key, settings::Value v) { (void)store.set(key, v, settings::Scope::User); };
    set(compare::keys::port_confident_only.name, pairs() == MatchesTab::PortPairs::ConfidentAndAccepted);
    set(compare::keys::port_names.name, names_->isChecked());
    set(compare::keys::port_labels.name, labels_->isChecked());
    set(compare::keys::port_tags.name, tags_->isChecked());
    set(compare::keys::port_data_labels.name, data_labels_->isChecked());
    set(compare::keys::port_data_types.name, data_types_->isChecked());
    set(compare::keys::port_keep_comments.name, keep_comments_->isChecked());
    set(compare::keys::port_signature.name, signature_->currentData().toString().toStdString());
    set(compare::keys::port_variables.name, variables_->currentData().toString().toStdString());
    settings::StringList kinds;
    for (QCheckBox* c : comment_kinds_) {
      if (c->isChecked()) kinds.push_back(c->property("kind").toString().toStdString());
    }
    set(compare::keys::port_comments.name, kinds);
  }

 private:
  std::vector<MatchesTab::PortPairs> offered_;  ///< as the choice lists them
  int pairs_ = 0;
  QCheckBox *names_ = nullptr, *labels_ = nullptr, *tags_ = nullptr, *data_labels_ = nullptr, *data_types_ = nullptr, *keep_comments_ = nullptr, *remember_ = nullptr;
  QComboBox *signature_ = nullptr, *variables_ = nullptr;
  std::vector<QCheckBox*> comment_kinds_;
};

// --- On a task's thread, over copies of both programs ---------------------------------------

/// The match over the copies: the decisions (`options`, in the programs' own addresses) taken into
/// the copies, and what's found brought back to the programs' addresses before the copies close.
/// `same`: both sides are one program, one copy.
Result<compare::ProgramMatch> match_copies(CopyWork& work, const compare::MatchOptions& options, bool same) {
  const ProgramCopy& a = work.copy(0);
  const ProgramCopy& b = work.copy(same ? 0 : 1);
  compare::MatchOptions here = options;
  here.fixed.clear();
  here.excluded.clear();
  for (compare::FunctionMatch m : options.fixed) {
    const auto in_a = a.from_document(m.a), in_b = b.from_document(m.b);
    if (!in_a || !in_b) continue;
    m.a = *in_a;
    m.b = *in_b;
    here.fixed.push_back(m);
  }
  for (const auto& [x, y] : options.excluded) {
    const auto in_a = a.from_document(x), in_b = b.from_document(y);
    if (in_a && in_b) here.excluded.emplace_back(*in_a, *in_b);
  }
  auto found = compare::match_programs(a.listing(), b.listing(), here, [&work] { return work.stopped(); });
  if (!found) return std::unexpected(found.error());
  compare::ProgramMatch out;
  out.found = found->found;
  out.fixed = found->fixed;
  out.functions.reserve(found->functions.size());
  for (compare::FunctionMatch m : found->functions) {
    const auto at_a = a.to_document(m.a), at_b = b.to_document(m.b);
    if (!at_a || !at_b) continue;  // in a space the program no longer has
    m.a = *at_a;
    m.b = *at_b;
    out.functions.push_back(m);
  }
  out.data.reserve(found->data.size());
  for (compare::DataMatch m : found->data) {
    const auto at_a = a.to_document(m.a), at_b = b.to_document(m.b);
    if (!at_a || !at_b) continue;
    m.a = *at_a;
    m.b = *at_b;
    out.data.push_back(m);
  }
  out.only_a = a.to_document(found->only_a);
  out.only_b = b.to_document(found->only_b);
  return out;
}

/// What a port takes to its thread: plain data, the pairs in the programs' own addresses.
struct PortInput {
  std::vector<compare::FunctionMatch> pairs;
  std::vector<compare::DataMatch> data;
  std::string from;  ///< the origin's name, for the items' `from`
  compare::PortOptions options;
  /// With the variables: each program's decompiler as the program's own is set up, and the
  /// functions with settings of their own, by entry.
  std::array<Result<decomp::DecompilerPool::Options>, 2> decompilers{fail(Errc::Unsupported, "no decompiler asked for"),
                                                                     fail(Errc::Unsupported, "no decompiler asked for")};
  std::array<std::map<program::Address, std::shared_ptr<const decomp::DecompileSetup>>, 2> setups;
};

/// A program's decompiler for a copy of it: its options and the Ghidra install's decompile, as the
/// program's own decompiler has them, for one process of the copy's own that keeps nothing.
Result<decomp::DecompilerPool::Options> copy_decompiler(const settings::Store& store, const ProgramDocument& doc) {
  const ghidra_env::Discovery discovery = ghidra_env::discover(store);
  if (!discovery.selected) return std::unexpected(discovery.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  decomp::DecompilerPool::Options options = decomp::pool_options(store, doc.settings_context());
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") options.binary = ghidra_env::find_native(*discovery.selected, tool).path.value_or(std::filesystem::path());
  }
  if (options.binary.empty()) return fail(Errc::NotFound, "the Ghidra install has no decompile");
  options.processes = 1;  // the port asks for one function at a time
  options.cache_key.clear();
  options.keep_one_free = false;
  options.syntax_tree = true;
  options.trace = {};
  return options;
}

/// Each copy's own decompiler for the port's variables, opened when first wanted. The program's
/// own decompiler reads the program as it is now, and its answers come on the window's thread;
/// these read the copies. They close before the copies do.
class CopyDecompilers {
 public:
  CopyDecompilers(const CopyWork& work, const PortInput& in, const ProgramCopy& to, const ProgramCopy& from)
      : work_(work), in_(in), copies_{&to, &from} {}

  Result<std::shared_ptr<const decomp::DecodedFunction>> decompile(const listing::ListingModel& m, const program::Function& f) {
    const std::size_t side = &m == &copies_[0]->listing() ? 0 : 1;
    const ProgramCopy& copy = *copies_[side];
    Side& s = sides_[side];
    if (s.pool == nullptr) {
      if (!in_.decompilers[side]) return std::unexpected(in_.decompilers[side].error());
      auto made = decomp::DecompilerPool::open(m, *in_.decompilers[side]);
      if (!made) return std::unexpected(made.error());
      s.pool = std::move(*made);
      s.ids.emplace(copy.program().profile());
    }
    std::shared_ptr<const decomp::DecompileSetup> setup;
    if (const auto entry = copy.to_document(f.entry)) {
      if (const auto it = in_.setups[side].find(*entry); it != in_.setups[side].end()) setup = it->second;
    }
    // Answered on one of the pool's threads and waited for here; a Stop takes the decompile back.
    // The promise is shared, so an answer that comes after this has given up goes nowhere.
    auto answer = std::make_shared<std::promise<Result<decomp::Decompiled>>>();
    std::future<Result<decomp::Decompiled>> got = answer->get_future();
    const std::uint64_t ticket = s.pool->submit(
        f, decomp::DecompilerPool::Priority::Interactive, [answer](const program::Function&, Result<decomp::Decompiled> r) { answer->set_value(std::move(r)); },
        std::move(setup));
    std::optional<std::chrono::steady_clock::time_point> canceled;
    while (got.wait_for(std::chrono::milliseconds(50)) != std::future_status::ready) {
      if (!canceled && work_.stopped()) {
        s.pool->cancel(ticket);
        canceled = std::chrono::steady_clock::now();
      }
      // A stopped decompile says so at once; a stop is never held up for long by one that doesn't.
      if (canceled && std::chrono::steady_clock::now() - *canceled > std::chrono::seconds(10)) return fail(Errc::Canceled, "stopped");
    }
    Result<decomp::Decompiled> r = got.get();
    if (!r) return std::unexpected(r.error());
    if (r->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, "the decompiler: " + r->error);
    auto decoded = decomp::decode_function(*s.ids, copy.program().addresses(), r->output);
    if (!decoded) return std::unexpected(decoded.error());
    return std::make_shared<const decomp::DecodedFunction>(std::move(*decoded));
  }

 private:
  struct Side {
    std::unique_ptr<decomp::DecompilerPool> pool;
    std::optional<decomp::Ids> ids;
  };
  const CopyWork& work_;
  const PortInput& in_;
  std::array<const ProgramCopy*, 2> copies_;
  std::array<Side, 2> sides_;
};

/// The port over the copies: the pairs taken into them, and the ChangeSet back (text, the same in
/// the programs as in their copies). `same`: both sides are one program, one copy.
Result<compare::Ported> port_copies(CopyWork& work, const PortInput& in, bool same) {
  const ProgramCopy& to = work.copy(0);
  const ProgramCopy& from = work.copy(same ? 0 : 1);
  std::vector<compare::FunctionMatch> pairs;
  pairs.reserve(in.pairs.size());
  for (compare::FunctionMatch m : in.pairs) {
    const auto in_to = to.from_document(m.a), in_from = from.from_document(m.b);
    if (!in_to || !in_from) continue;
    m.a = *in_to;
    m.b = *in_from;
    pairs.push_back(m);
  }
  std::vector<compare::DataMatch> data;
  data.reserve(in.data.size());
  for (compare::DataMatch m : in.data) {
    const auto in_to = to.from_document(m.a), in_from = from.from_document(m.b);
    if (!in_to || !in_from) continue;
    m.a = *in_to;
    m.b = *in_from;
    data.push_back(m);
  }
  CopyDecompilers decompilers(work, in, to, from);
  compare::PortDecompile decompile;
  if (in.options.variables != compare::PortOptions::Variables::None) {
    decompile = [&decompilers](const listing::ListingModel& m, const program::Function& f) { return decompilers.decompile(m, f); };
  }
  return compare::port(to.listing(), from.listing(), pairs, data, in.from, in.options, decompile, [&work] { return work.stopped(); });
}

/// Makes a row the current one and the only one selected, whatever modifier key is down.
void go_to_row(QTableWidget* table, int row) { table->setCurrentCell(row, kA, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows); }

}  // namespace

MatchesTab::MatchesTab(settings::Store& store, Host host, const QFont& code_font, std::shared_ptr<ProgramDocument> a, std::shared_ptr<ProgramDocument> b,
                       QWidget* parent)
    : EditorTab(parent), store_(store), host_(std::move(host)), a_(std::move(a)), b_(std::move(b)) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  auto* bar = new QWidget;
  auto* row = new QHBoxLayout(bar);
  set_bar_metrics(row);
  filters_ = new QComboBox;
  filters_->addItem(tr("All pairs"), static_cast<int>(Filter::All));
  filters_->addItem(tr("Confident"), static_cast<int>(Filter::Confident));
  filters_->addItem(tr("Not confident"), static_cast<int>(Filter::NotConfident));
  filters_->addItem(tr("Accepted"), static_cast<int>(Filter::Accepted));
  filters_->addItem(tr("Rejected"), static_cast<int>(Filter::Rejected));
  filters_->addItem(tr("Changed"), static_cast<int>(Filter::Changed));
  filters_->setToolTip(tr("Which pairs show"));
  row->addWidget(filters_);
  search_ = panel_filter(nullptr);
  row->addWidget(search_, 1);
  // The window's commands take these actions' places (set_pair_actions).
  const auto decision = [&](std::string_view glyph, const QString& name, void (MatchesTab::*run)()) {
    auto* action = new QAction(icon(glyph), name, this);
    connect(action, &QAction::triggered, this, run);
    QToolButton* made = bar_button(action, bar);
    made->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    // The command acts in the tab the focus is in.
    connect(made, &QToolButton::pressed, this, [this] {
      if (!isAncestorOf(window()->focusWidget())) table_->setFocus();
    });
    row->addWidget(made);
    return made;
  };
  accept_ = decision("check", tr("Accept Pair"), &MatchesTab::accept);
  reject_ = decision("x", tr("Reject Pair"), &MatchesTab::reject);
  pair_ = decision("link", tr("Pair by Hand"), &MatchesTab::pair_by_hand);
  // Each becomes its work's Stop while the work runs (show_work).
  const auto button = [&](QPushButton* made, auto slot) {
    connect(made, &QPushButton::clicked, this, slot);
    row->addWidget(made);
  };
  match_button_ = new ProgressButton(tr("Match Again"));
  button(match_button_, [this] { matching() ? stop_match() : rematch(false); });
  port_button_ = new ProgressButton(tr("Port…"));
  button(port_button_, [this] { porting() ? stop_port() : port(); });
  triage_button_ = new QPushButton(tr("Triage"));
  button(triage_button_, [this] { triage(); });
  triage_button_->setToolTip(tr("Ask the AI what changed in each changed pair, as a batch on the batch role's profile"));
  triage_button_->setObjectName(QStringLiteral("MatchesTriage"));
  if (host_.work != nullptr) hold_ai_widget(host_.work->host().surfaces(), triage_button_, "control:matches.triage");
  auto* fit = new BarFit(bar, row);
  for (QAbstractButton* each : std::initializer_list<QAbstractButton*>{accept_, reject_, match_button_, port_button_, pair_}) fit->add(each);
  layout->addWidget(bar);

  auto* split = new QSplitter(Qt::Vertical);
  auto* top = new QSplitter(Qt::Horizontal);
  table_ = new QTableWidget(0, kColumns);
  table_->setHorizontalHeaderLabels({tr("A"), tr("B"), tr("Matched"), tr("Similarity"), tr("Confidence"), tr("Decision"), tr("Kind"), tr("Interest"), tr("Change")});
  table_->setSelectionBehavior(QAbstractItemView::SelectRows);
  table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  table_->setSortingEnabled(true);
  table_->horizontalHeader()->setSortIndicator(kA, Qt::AscendingOrder);
  table_->verticalHeader()->setVisible(false);
  // The names and the change share the width; the rest as wide as what they hold.
  for (int c = 0; c < kColumns; ++c) {
    table_->horizontalHeader()->setSectionResizeMode(c, c == kA || c == kB || c == kChange ? QHeaderView::Stretch : QHeaderView::ResizeToContents);
  }
  table_->setFont(code_font);
  connect(table_, &QTableWidget::currentCellChanged, this, [this] { show_current(); });
  table_->setContextMenuPolicy(Qt::CustomContextMenu);
  connect(table_, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& at) {
    if (table_->rowAt(at.y()) >= 0) show_menu({accept_, reject_}, table_->viewport()->mapToGlobal(at));
  });
  // How many, under the pairs they are.
  auto* foot = new QWidget;
  foot->setObjectName(QStringLiteral("TableFooter"));
  auto* foot_row = new QHBoxLayout(foot);
  foot_row->setContentsMargins(space(Space::S), space(Space::XS), space(Space::S), space(Space::XS));
  status_ = new QLabel;
  foot_row->addWidget(status_, 1);
  auto* listed = new QWidget;
  auto* listed_layout = new QVBoxLayout(listed);
  listed_layout->setContentsMargins(0, 0, 0, 0);
  listed_layout->setSpacing(0);
  listed_layout->addWidget(table_, 1);
  listed_layout->addWidget(foot);
  top->addWidget(listed);
  auto* alone = new QWidget;
  auto* al = new QVBoxLayout(alone);
  al->setContentsMargins(0, 0, 0, 0);
  al->setSpacing(0);
  const auto alone_list = [&](QLabel*& title) {
    title = new QLabel;
    title->setContentsMargins(space(Space::S), space(Space::XS), space(Space::S), space(Space::XS));
    al->addWidget(title);
    auto* list = new QListWidget;
    list->setFont(code_font);
    list->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(list, &QListWidget::customContextMenuRequested, this, [this, list](const QPoint& at) {
      if (list->itemAt(at) != nullptr) show_menu({pair_}, list->viewport()->mapToGlobal(at));
    });
    al->addWidget(list, 1);
    return list;
  };
  only_a_ = alone_list(only_a_title_);
  only_b_ = alone_list(only_b_title_);
  top->addWidget(alone);
  top->setStretchFactor(0, 4);
  top->setStretchFactor(1, 1);
  // The first match works where the pairs will be.
  pairs_ = new EmptyStack(top);
  split->addWidget(pairs_);
  match_again_ = new QAction(tr("Match Again"), this);
  // Once its button's click is over: the match's working state takes the button away.
  connect(match_again_, &QAction::triggered, this, [this] { rematch(false); }, Qt::QueuedConnection);
  compare_ = new CompareTab(store_, code_font);
  split->addWidget(compare_);
  split->setStretchFactor(0, 2);
  split->setStretchFactor(1, 3);
  layout->addWidget(split, 1);
  setFocusProxy(table_);
  filtering_ = new RowsFilter(store_, search_, table_, [this](const TextFilter& f) { return refilter(f); });
  connect(filters_, &QComboBox::currentIndexChanged, this, [this] {
    filter_ = static_cast<Filter>(filters_->currentData().toInt());
    filtering_->run();
  });
  if (host_.work != nullptr) {
    connect(host_.work, &AiWork::batch_changed, this, [this](const QString& id) {
      if (id != triage_batch_) return;
      load_triage();
      fill();
    });
  }
  // An edit of either program: matched again by itself once the edits settle, longer after the
  // last than a diff waits, as a match takes longer.
  rematch_after_edit_ = new QTimer(this);
  rematch_after_edit_->setSingleShot(true);
  rematch_after_edit_->setInterval(kRematchAfterEditMs);
  // The user's match under way, overtaken, stays the user's: a row of its own again.
  connect(rematch_after_edit_, &QTimer::timeout, this, [this] { start_match(false, matching() && match_by_hand_); });
  for (const std::shared_ptr<ProgramDocument>& d : {a_, b_}) {
    connect(d.get(), &ProgramDocument::edited, this, [this](const ProgramDocument::Touched& t) {
      // What the matchers read: names, functions, references, code, bytes and types. A comment,
      // a bookmark or a color changes no pair.
      if (t.symbols || t.functions || t.references || t.code || t.memory || t.types) rematch_after_edit_->start();
    });
  }
  rematch(false);
}

MatchesTab::~MatchesTab() {
  // A program that goes with the tab says nothing more to it. A task under way stops as the tab
  // goes (it's the tasks' context), its thread waited for, and its result let go.
  for (const std::shared_ptr<ProgramDocument>& d : {a_, b_}) {
    if (d != nullptr) disconnect(d.get(), nullptr, this, nullptr);
  }
}

QString MatchesTab::title() const { return tr("Matches: %1 ⇄ %2").arg(name_beside(*a_, *b_), name_beside(*b_, *a_)); }
QString MatchesTab::short_title() const { return tr("%1 ⇄ %2").arg(name_beside(*a_, *b_), name_beside(*b_, *a_)); }
QString MatchesTab::kind_word() const { return tr("matches"); }

QString MatchesTab::tip() const { return tr("The functions of %1 matched with %2's").arg(a_->path(), b_->path()); }

std::filesystem::path MatchesTab::sidecar() const {
  const project::Project* project = host_.project ? host_.project() : nullptr;
  return project != nullptr ? project->locator().sidecar() : std::filesystem::path();
}

std::optional<std::pair<std::string, std::string>> MatchesTab::keys() const {
  const project::Project* project = host_.project ? host_.project() : nullptr;
  if (project == nullptr) return std::nullopt;
  const auto fa = project->real_file(a_->path().toStdString());
  const auto fb = project->real_file(b_->path().toStdString());
  if (!fa || !fb) return std::nullopt;
  const std::filesystem::path marker = project->locator().marker();
  return std::pair{compare::program_key(marker, fa->item.file_id.value_or(fa->path), marker), compare::program_key(marker, fb->item.file_id.value_or(fb->path), marker)};
}

void MatchesTab::rematch(bool fresh) { start_match(fresh, true); }

void MatchesTab::start_match(bool fresh, bool by_hand) {
  rematch_after_edit_->stop();  // this one takes in every edit so far
  if (!a_->loaded() || !b_->loaded()) {
    summary_ = tr("Both programs are still opening");
    show_work();
    return;
  }
  MatchStart start;
  start.run = ++match_run_;
  start.fresh = fresh;
  start.by_hand = by_hand;
  start.decisions = decisions_;
  // The match under way, or waiting its turn, gives way: its result is let go (take_match).
  if (match_task_ != 0) stop_copy_task(std::exchange(match_task_, 0));
  compare::MatchOptions options = compare::match_options(store_);
  start.ids = keys();
  if (!fresh && start.ids) {
    if (auto read = compare::read_matches(sidecar(), start.ids->first, start.ids->second, a_->program(), b_->program())) start.before = std::move(*read);
  }
  // Decisions made in this tab since it was last kept stay too.
  if (!fresh && !start.before && !kept_.pairs.empty()) start.before = kept_;
  if (start.before) options = start.before->decided(options);
  // Over copies of the programs as they are now; one copy where the program is matched with itself.
  const bool same = a_ == b_;
  std::vector<ProgramDocument*> programs{a_.get()};
  if (!same) programs.push_back(b_.get());
  match_by_hand_ = by_hand;
  match_task_ = start_copy_task<compare::ProgramMatch>({
      .programs = std::move(programs),
      .title = tr("Matching %1 with %2").arg(name_beside(*a_, *b_), name_beside(*b_, *a_)),
      .kind = TaskKind::Compare,
      .context = this,
      .body = [options = std::move(options), same](CopyWork& work) { return match_copies(work, options, same); },
      .done = [this, start = std::move(start)](CopyDone<compare::ProgramMatch>& done) { take_match(start, done); },
      .quiet = !by_hand,
  });
  if (match_task_ == 0) summary_ = tr("Both programs are still opening");
  show_work();
}

void MatchesTab::take_match(const MatchStart& start, CopyDone<compare::ProgramMatch>& done) {
  if (start.run != match_run_) return;  // another started since, and this one gave way to it
  match_task_ = 0;
  if (!done.result) {
    const Error& error = done.result.error();
    if (error.code == Errc::Canceled) {
      summary_ = tr("The match was stopped");
      if (!matched_) pairs_->show_empty(EmptyPicture::Table, summary_, {}, {match_again_});
    } else {
      const QString failed = tr("Couldn't match %1 with %2").arg(name_beside(*a_, *b_), name_beside(*b_, *a_));
      const QString why = plain_cause(error);
      const QString raw = q(error.message);
      summary_ = tr("%1: %2").arg(failed, why.isEmpty() ? raw : why);
      if (!matched_) pairs_->show_empty(EmptyPicture::Table, failed, why.isEmpty() ? raw : why, {match_again_});
      // The user's match: its row says why, and a toast does as well.
      if (start.by_hand) notify_failure(this, failed, why, raw, retry_note(this, [this] { rematch(false); }), false);
    }
    show_work();
    return;
  }
  // Decided meanwhile: this match didn't take those decisions, so it runs again with them.
  if (!start.fresh && decisions_ != start.decisions) {
    start_match(start.fresh, start.by_hand);
    return;
  }
  const compare::ProgramMatch& found = *done.result;
  const auto& ids = start.ids;
  kept_ = start.before ? start.before->rematched(found) : compare::kept_from(found, ids ? ids->first : std::string(), ids ? ids->second : std::string());
  if (ids) {
    kept_.a_id = ids->first;
    kept_.b_id = ids->second;
  }
  matched_ = true;
  keep();
  load_triage();
  fill();
  done.said = summary_;
  show_work();
}

void MatchesTab::stop_match() {
  rematch_after_edit_->stop();  // stopped means stopped, though an edit came meanwhile
  if (match_task_ != 0) stop_copy_task(match_task_);
}

void MatchesTab::stop_port() {
  if (port_task_ != 0) stop_copy_task(port_task_);
}

QPushButton* MatchesTab::match_button() const { return match_button_; }
QPushButton* MatchesTab::port_button() const { return port_button_; }
QString MatchesTab::status() const { return status_->text(); }
bool MatchesTab::out_of_date() const { return table_->property("stale").toBool(); }

void MatchesTab::show_work() {
  const bool matching_now = matching(), porting_now = porting();
  const QString stop = tr("Stop"), again = tr("Match Again"), port = tr("Port…");
  set_words(match_button_, matching_now ? stop : again, matching_now ? again : stop);
  match_button_->setToolTip(matching_now ? tr("Stop the match") : tr("Match the programs again, the decisions kept"));
  match_button_->set_progress(matching_now ? std::optional<double>(-1.0) : std::nullopt);
  set_words(port_button_, porting_now ? stop : port, porting_now ? port : stop);
  port_button_->setToolTip(porting_now ? tr("Stop the port")
                                       : tr("Carry the other program's names, signatures, comments and more into this one, through Review"));
  port_button_->set_progress(porting_now ? std::optional<double>(-1.0) : std::nullopt);
  // The first match where the pairs will be; a later one over the last pairs, shown out of date.
  if (matching_now && !matched_) {
    pairs_->show_working(tr("Matching %1 with %2").arg(name_beside(*a_, *b_), name_beside(*b_, *a_)));
  } else if (matched_) {
    pairs_->show_content();
  }
  const bool stale = matching_now && matched_;
  for (QWidget* w : std::initializer_list<QWidget*>{table_, only_a_, only_b_}) {
    if (w->property("stale").toBool() == stale) continue;
    w->setProperty("stale", stale);
    w->style()->unpolish(w);
    w->style()->polish(w);
    w->update();
  }
  show_status();
  Q_EMIT state_changed();
}

void MatchesTab::show_status() {
  QStringList doing;
  if (matching() && matched_) doing << tr("Matching %1 with %2: the pairs shown are out of date").arg(name_beside(*a_, *b_), name_beside(*b_, *a_));
  if (porting()) doing << tr("Porting %n pair(s) from %1", nullptr, porting_pairs_).arg(name_beside(*b_, *a_));
  status_->setText(doing.isEmpty() ? summary_ : doing.join(QStringLiteral(" · ")));
}

void MatchesTab::keep() {
  const auto ids = keys();
  if (!ids) return;
  kept_.a_name = a_->path().toStdString();
  kept_.b_name = b_->path().toStdString();
  kept_.created = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  if (auto r = compare::keep_matches(sidecar(), kept_); !r) notify_refusal(this, tr("Couldn't keep the matches: %1").arg(q(r.error().message)));
}

QString MatchesTab::name_of(int side, program::Address at) const {
  const listing::ListingModel& m = (side == 0 ? a_ : b_)->listing();
  const program::Function* f = m.function_at(at);
  return f != nullptr && f->symbol != nullptr ? q(m.symbols().name(*f->symbol)) : address_text(at);
}

void MatchesTab::fill() {
  const program::Address keep_at = current() != nullptr ? current()->match.a : program::Address{};
  const int top = table_->verticalScrollBar()->value();
  table_->setSortingEnabled(false);
  table_->clearContents();
  table_->setRowCount(static_cast<int>(kept_.pairs.size()));
  // A name with its address after it: two functions may have the same name.
  const auto named = [this](int side, program::Address at) {
    auto* item = new QTableWidgetItem(name_of(side, at));
    item->setData(TrailRole, address_text(at));
    return item;
  };
  // Words among the code, in the window's font: its family said, or the table's would stay.
  QFont plain = ui_font(store_);
  plain.setFamilies(plain.families());
  const auto words = [&plain](const QString& text) {
    auto* item = new QTableWidgetItem(text);
    item->setFont(plain);
    return item;
  };
  int row = 0;
  for (std::size_t i = 0; i < kept_.pairs.size(); ++i) {
    const compare::KeptPair& p = kept_.pairs[i];
    QTableWidgetItem* a = named(0, p.match.a);
    a->setData(Qt::UserRole, static_cast<qulonglong>(i));
    table_->setItem(row, kA, a);
    table_->setItem(row, kB, named(1, p.match.b));
    table_->setItem(row, kBy, words(how_matched(p.match.by)));
    table_->setItem(row, kSimilarity, sorted_number(p.match.similarity, 2));
    table_->setItem(row, kConfidence, sorted_number(p.match.confidence, 2));
    table_->setItem(row, kState, words(decision_text(p.state)));
    if (const auto t = triaged(p.match.a)) {
      table_->setItem(row, kKind, words(q(t->kind)));
      table_->setItem(row, kInterest, sorted_number(t->interest, 0));
      QTableWidgetItem* line = words(q(t->line));
      line->setToolTip(tr("%1 (confidence %2)").arg(q(t->line)).arg(t->confidence, 0, 'f', 2));
      table_->setItem(row, kChange, line);
    }
    ++row;
  }
  table_->setSortingEnabled(true);
  // Triage's columns once there's an answer to show.
  for (const int c : {kKind, kInterest, kChange}) table_->setColumnHidden(c, triage_.empty());
  const auto alone = [this](int side, const std::vector<program::Address>& functions, QListWidget* list, QLabel* title, const QString& what) {
    list->clear();
    for (const program::Address at : functions) {
      auto* item = new QListWidgetItem(name_of(side, at));
      item->setData(TrailRole, address_text(at));
      item->setData(Qt::UserRole, q(at.str()));
      list->addItem(item);
    }
    title->setText(QStringLiteral("%1 · %2").arg(what).arg(functions.size()));
  };
  alone(0, kept_.only_a, only_a_, only_a_title_, tr("Only in A"));
  alone(1, kept_.only_b, only_b_, only_b_title_, tr("Only in B"));
  if (const int at = keep_at.valid() ? row_of(keep_at) : -1; at >= 0) go_to_row(table_, at);
  table_->verticalScrollBar()->setValue(top);
  filtering_->run();
}

void MatchesTab::count() {
  int accepted = 0, rejected = 0;
  for (const compare::KeptPair& p : kept_.pairs) {
    accepted += p.state == compare::PairState::Accepted ? 1 : 0;
    rejected += p.state == compare::PairState::Rejected ? 1 : 0;
  }
  const int shown = visible_rows(), all = table_->rowCount();
  QStringList parts{shown == all ? (all == 1 ? tr("1 pair") : tr("%1 pairs").arg(all)) : tr("%1 of %2 pairs").arg(shown).arg(all)};
  if (accepted > 0) parts << tr("%1 accepted").arg(accepted);
  if (rejected > 0) parts << tr("%1 rejected").arg(rejected);
  if (!keys()) parts << tr("not kept: they aren't both in the project");
  summary_ = parts.join(QStringLiteral(" · "));
  show_status();
}

void MatchesTab::set_filter(Filter filter, const QString& text) {
  if (const int index = filters_->findData(static_cast<int>(filter)); index >= 0) filters_->setCurrentIndex(index);
  search_->setText(text);
  filtering_->run();
}

int MatchesTab::refilter(const TextFilter& text) {
  const double confident = store_.get(compare::keys::match_confident);
  int visible = 0, first = -1;
  for (int row = 0; row < table_->rowCount(); ++row) {
    if (table_->item(row, kA) == nullptr) continue;
    const compare::KeptPair& p = pair_at(row);
    bool shown = true;
    switch (filter_) {
      case Filter::All: break;
      case Filter::Confident: shown = p.state != compare::PairState::Rejected && p.match.confidence >= confident; break;
      case Filter::NotConfident: shown = p.state != compare::PairState::Rejected && p.match.confidence < confident; break;
      case Filter::Accepted: shown = p.state == compare::PairState::Accepted; break;
      case Filter::Rejected: shown = p.state == compare::PairState::Rejected; break;
      case Filter::Changed: shown = p.state != compare::PairState::Rejected && p.match.similarity < 1.0; break;
    }
    if (shown && !text.empty()) shown = text.matches(table_->item(row, kA)->text()) || text.matches(table_->item(row, kB)->text());
    table_->setRowHidden(row, !shown);
    if (!shown) continue;
    if (first < 0) first = row;
    ++visible;
  }
  // The comparison below is of a pair that shows, the first where the one it had is gone.
  if (const int now = table_->currentRow(); now < 0 || table_->isRowHidden(now)) {
    if (first >= 0) {
      go_to_row(table_, first);
    } else {
      table_->setCurrentItem(nullptr);
      if (compare_->document(0) != nullptr) compare_->set_sides(nullptr, {}, nullptr, {});
    }
  }
  count();
  return visible;
}

int MatchesTab::visible_rows() const {
  int n = 0;
  for (int row = 0; row < table_->rowCount(); ++row) n += table_->isRowHidden(row) ? 0 : 1;
  return n;
}

compare::KeptPair& MatchesTab::pair_at(int row) { return kept_.pairs[table_->item(row, kA)->data(Qt::UserRole).toULongLong()]; }
const compare::KeptPair& MatchesTab::pair_at(int row) const { return kept_.pairs[table_->item(row, kA)->data(Qt::UserRole).toULongLong()]; }

int MatchesTab::row_of(program::Address a) const {
  for (int row = 0; row < table_->rowCount(); ++row) {
    if (table_->item(row, kA) != nullptr && pair_at(row).match.a == a) return row;
  }
  return -1;
}

bool MatchesTab::select(program::Address a) {
  const int row = row_of(a);
  if (row < 0 || table_->isRowHidden(row)) return false;
  go_to_row(table_, row);
  return true;
}

const compare::KeptPair* MatchesTab::current() const {
  const int row = table_->currentRow();
  const QTableWidgetItem* item = row >= 0 ? table_->item(row, kA) : nullptr;
  if (item == nullptr) return nullptr;
  const std::size_t i = item->data(Qt::UserRole).toULongLong();
  return i < kept_.pairs.size() ? &kept_.pairs[i] : nullptr;
}

std::vector<int> MatchesTab::selected_rows() const {
  // A run selected across rows the filter leaves out has them in it too.
  std::vector<int> rows;
  for (const QModelIndex& i : table_->selectionModel()->selectedRows()) {
    if (!table_->isRowHidden(i.row()) && table_->item(i.row(), kA) != nullptr) rows.push_back(i.row());
  }
  std::ranges::sort(rows);
  return rows;
}

void MatchesTab::show_current() {
  const compare::KeptPair* p = current();
  if (p == nullptr) return;
  if (compare_->document(0) == a_ && compare_->document(1) == b_ && compare_->entry(0) == p->match.a && compare_->entry(1) == p->match.b) return;
  compare_->set_sides(a_, p->match.a, b_, p->match.b);
}

void MatchesTab::decide(compare::PairState state) {
  const std::vector<int> rows = selected_rows();
  if (rows.empty()) {
    notify_refusal(this, tr("Choose a pair first"));
    return;
  }
  // The pair to go on to: the one after those decided, or at the end the one before.
  std::optional<program::Address> next;
  const auto undecided = [&](int row) { return !table_->isRowHidden(row) && !std::ranges::binary_search(rows, row); };
  for (int row = rows.back() + 1; !next && row < table_->rowCount(); ++row) {
    if (undecided(row)) next = pair_at(row).match.a;
  }
  for (int row = rows.front() - 1; !next && row >= 0; --row) {
    if (undecided(row)) next = pair_at(row).match.a;
  }
  // The rows stay where they are, so the list does.
  table_->setSortingEnabled(false);
  for (const int row : rows) {
    pair_at(row).state = state;
    table_->item(row, kState)->setText(decision_text(state));
  }
  table_->setSortingEnabled(true);
  ++decisions_;
  keep();
  if (next) go_to_row(table_, row_of(*next));
  filtering_->run();
  if (next) table_->scrollToItem(table_->item(row_of(*next), kA));
}

void MatchesTab::accept() { decide(compare::PairState::Accepted); }
void MatchesTab::reject() { decide(compare::PairState::Rejected); }

void MatchesTab::set_pair_actions(QAction* accept, QAction* reject, QAction* pair) {
  const auto becomes = [](QToolButton* button, QAction* command) {
    button->removeAction(button->defaultAction());  // left on it, the two would be a menu
    button->setDefaultAction(command);
    button->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  };
  becomes(accept_, accept);
  becomes(reject_, reject);
  becomes(pair_, pair);
}

void MatchesTab::show_menu(std::initializer_list<const QToolButton*> buttons, const QPoint& global) {
  ItemMenu menu(this);
  for (const QToolButton* b : buttons) menu.addAction(b->defaultAction());
  menu.exec(global);
}

void MatchesTab::pair_by_hand() {
  const QListWidgetItem* x = only_a_->currentItem();
  const QListWidgetItem* y = only_b_->currentItem();
  if (x == nullptr || y == nullptr) {
    notify_refusal(this, tr("Choose a function in each list of those left alone"));
    return;
  }
  auto fa = changeset::parse_address(a_->program(), x->data(Qt::UserRole).toString().toStdString());
  auto fb = changeset::parse_address(b_->program(), y->data(Qt::UserRole).toString().toStdString());
  if (!fa || !fb) return;
  compare::FunctionMatch m;
  m.a = *fa;
  m.b = *fb;
  m.by = compare::Matcher::Manual;
  m.confidence = 1;
  kept_.pairs.push_back({m, compare::PairState::Accepted});
  ++decisions_;
  std::ranges::stable_sort(kept_.pairs, {}, [](const compare::KeptPair& p) { return p.match.a; });
  std::erase(kept_.only_a, *fa);
  std::erase_if(kept_.only_b, [&](const program::Address& at) { return at.str() == fb->str(); });
  keep();
  fill();
  select(*fa);
}

Result<void> MatchesTab::port_with(PortPairs which, const compare::PortOptions& options, PortDone done) {
  if (host_.work == nullptr) return fail(Errc::Unsupported, "there's no Review here");
  if (porting()) return fail(Errc::Locked, "a port is under way");
  if (!a_->loaded() || !b_->loaded()) return fail(Errc::InvalidArgument, "both programs are still opening");
  const double confident = store_.get(compare::keys::match_confident);
  PortInput in;
  if (which == PortPairs::Selected) {
    for (const int row : selected_rows()) {
      if (const compare::KeptPair& p = pair_at(row); p.state != compare::PairState::Rejected) in.pairs.push_back(p.match);
    }
  } else {
    for (const compare::KeptPair& p : kept_.pairs) {
      if (p.state == compare::PairState::Rejected) continue;
      if (which == PortPairs::AllNotRejected || p.state == compare::PairState::Accepted || p.match.confidence >= confident) in.pairs.push_back(p.match);
    }
  }
  if (in.pairs.empty()) return fail(Errc::NotFound, "no pairs to port");
  in.data = kept_.data;
  in.from = b_->path().toStdString();
  in.options = options;
  // With the variables, each pair is decompiled on both sides, by decompilers of the copies' own,
  // set up as the programs' own are; a function with settings of its own keeps them.
  if (options.variables != compare::PortOptions::Variables::None) {
    for (std::size_t side = 0; side < 2; ++side) {
      const ProgramDocument& doc = side == 0 ? *a_ : *b_;
      in.decompilers[side] = copy_decompiler(store_, doc);
      for (const compare::FunctionMatch& m : in.pairs) {
        const program::Function* f = doc.listing().function_at(side == 0 ? m.a : m.b);
        if (f == nullptr) continue;
        if (auto setup = doc.function_setup(*f)) in.setups[side].emplace(f->entry, std::move(setup));
      }
    }
  }
  const int count = static_cast<int>(in.pairs.size());
  const bool same = a_ == b_;
  std::vector<ProgramDocument*> programs{a_.get()};
  if (!same) programs.push_back(b_.get());
  port_task_ = start_copy_task<compare::Ported>({
      .programs = std::move(programs),
      .title = tr("Porting %n pair(s) from %1", nullptr, count).arg(name_beside(*b_, *a_)),
      .kind = TaskKind::Compare,
      .context = this,
      .body = [in = std::move(in), same](CopyWork& work) { return port_copies(work, in, same); },
      .done = [this, done = std::move(done)](CopyDone<compare::Ported>& over) { take_port(over, done); },
  });
  if (port_task_ == 0) return fail(Errc::InvalidArgument, "both programs are still opening");
  porting_pairs_ = count;
  show_work();
  return {};
}

void MatchesTab::take_port(CopyDone<compare::Ported>& over, const PortDone& done) {
  port_task_ = 0;
  const QString failed = tr("Couldn't port from %1").arg(name_beside(*b_, *a_));
  Result<QString> said = fail(Errc::Internal, "nothing came of the port");
  if (!over.result) {
    const Error& error = over.result.error();
    if (error.code == Errc::Canceled) {
      said = std::unexpected(error);
      Q_EMIT message(tr("The port was stopped"));
    } else {
      said = std::unexpected(error);
      // The user waits on it: its row says why, and a toast does as well.
      notify_failure(this, failed, plain_cause(error), q(error.message), {}, false);
      notify_refusal(this, tr("%1: %2").arg(failed, q(error.message)));
    }
  } else if (over.result->changes.items.empty()) {
    said = tr("Nothing to port: %1 has it all already").arg(name_beside(*a_, *b_));
    over.said = *said;
    Q_EMIT message(*said);
  } else if (auto queued = host_.work->review_changes(*a_, over.result->changes, tr("Port from %1").arg(name_beside(*b_, *a_)), tr("Port · Match Programs")); !queued) {
    said = std::unexpected(queued.error());
    over.said = q(queued.error().message);
    over.failed = true;
    notify_failure(this, failed, plain_cause(queued.error()), q(queued.error().message), {}, false);
    notify_refusal(this, tr("%1: %2").arg(failed, q(queued.error().message)));
  } else {
    QString text = *queued;
    if (!over.result->skipped.empty()) text += QStringLiteral("; ") + tr("%n pair(s) without their variables", nullptr, static_cast<int>(over.result->skipped.size()));
    over.said = text;
    said = tr("Port from %1: %2").arg(name_beside(*b_, *a_), text);
    Q_EMIT message(*said);
  }
  show_work();
  if (done) done(said);
}

void MatchesTab::port() {
  const double confident = store_.get(compare::keys::match_confident);
  int confident_count = 0, all = 0;
  for (const compare::KeptPair& p : kept_.pairs) {
    if (p.state == compare::PairState::Rejected) continue;
    ++all;
    confident_count += p.state == compare::PairState::Accepted || p.match.confidence >= confident ? 1 : 0;
  }
  PortDialog dialog(store_, b_->name(), confident_count, static_cast<int>(selected_rows().size()), all, this);
  if (dialog.exec() != QDialog::Accepted) return;
  dialog.remember(store_);
  // It goes on in the background: what came of it is said as it lands.
  if (auto started = port_with(dialog.pairs(), dialog.options()); !started) notify_refusal(this, tr("Couldn't start the port: %1").arg(q(started.error().message)));
}

void MatchesTab::triage() {
  if (host_.work == nullptr) return;
  std::vector<std::pair<program::Address, program::Address>> pairs;
  for (const compare::KeptPair& p : kept_.pairs) {
    if (p.state != compare::PairState::Rejected && p.match.similarity < 1.0) pairs.emplace_back(p.match.a, p.match.b);
  }
  auto started = host_.work->start_triage(a_, b_, pairs, {});
  if (!started) {
    if (host_.cannot_ask) host_.cannot_ask(started.error());
    return;
  }
  triage_batch_ = *started;
  Q_EMIT message(tr("Triage the Changes: %n pair(s), as a batch", nullptr, static_cast<int>(pairs.size())));
}

void MatchesTab::load_triage() {
  triage_.clear();
  if (host_.work == nullptr) return;
  // The newest triage of these two programs, a pair's newest answer first.
  for (const ai::BatchState& b : host_.work->batches()) {
    if (b.action != ai::triage_action().id || b.program != a_->path().toStdString() || b.other_program != b_->path().toStdString()) continue;
    for (const auto& [entry, done] : b.done) {
      if (done.failed || done.text.empty()) continue;
      auto at = changeset::parse_address(a_->program(), entry);
      if (!at || triage_.contains(*at)) continue;
      const nlohmann::json j = nlohmann::json::parse(done.text, nullptr, false);
      auto read = ai::triage_answer(j);
      if (!read) continue;
      triage_[*at] = {read->kind, read->line, read->interest, read->confidence};
    }
  }
}

std::optional<MatchesTab::Triaged> MatchesTab::triaged(program::Address a) const {
  const auto it = triage_.find(a);
  if (it == triage_.end()) return std::nullopt;
  return it->second;
}

}  // namespace geryon::ui
