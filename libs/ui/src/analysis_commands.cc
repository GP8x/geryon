#include "geryon/ui/analysis_commands.hh"
#include "geryon/ui/components.hh"

#include <QAction>
#include <QAbstractItemView>
#include <QApplication>
#include <QDialog>
#include <QDoubleSpinBox>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPainter>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QStatusBar>
#include <QStyledItemDelegate>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/analysis/pic.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/load_pdb_dialog.hh"
#include "geryon/compat/compat.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/fallback_jobs.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/tasks.hh"
#include "geryon/ui_core/ui_settings.hh"

#include "form_split.hh"

namespace geryon::ui {

namespace {

constexpr int kIntType = 0, kStringType = 2, kDoubleType = 3, kBooleanType = 4, kFloatType = 7, kEnumType = 8, kFileType = 11;
constexpr std::int64_t kFirstCode = 300;  // AnalysisPriority.DISASSEMBLY: format analyzers go before it

using Value = analysis::OptionSpec::Value;

/// An analyzer as the dialog shows it.
struct Entry {
  std::string name, description;
  bool native = false;
  bool enabled = false, was_enabled = false;
  bool default_enabled = false;  ///< a native one's: on where the program stores nothing
  std::vector<analysis::OptionSpec> options;
  std::map<std::string, Value> values;    ///< as the program has them: stored, else the defaults
  std::map<std::string, Value> defaults;  ///< a native one's own for this program
  std::map<std::string, Value> changed;
};

/// The Ghidra keeps options under an enum's SaveState.
std::string enum_text(const std::string& type, const std::string& value) {
  return "<SAVE_STATE>\n    <ENUM NAME=\"ENUM\" TYPE=\"enum\" ENUM_CLASS=\"" + type + "\" VALUE=\"" + value + "\" />\n</SAVE_STATE>\n";
}

/// What the analyzers work on: the dialog's groups, in this order.
enum class Works : std::uint8_t { Strings, Code, Functions, Types, Formats, Other };

/// The analyzers known by name (the native ones and Ghidra's common ones), and what each works on.
const std::map<std::string_view, Works>& named_analyzers() {
  static const std::map<std::string_view, Works> kNamed = {
      {"ASCII Strings", Works::Strings}, {"CFStrings", Works::Strings}, {"Golang Strings", Works::Strings}, {"Rust String Analyzer", Works::Strings},
      {"Condense Filler Bytes", Works::Strings}, {"Embedded Media", Works::Strings}, {"Create Address Tables", Works::Strings}, {"Data Reference", Works::Strings},
      {"Disassemble Entry Points", Works::Code}, {"Aggressive Instruction Finder", Works::Code}, {"ARM Aggressive Instruction Finder", Works::Code},
      {"Reference", Works::Code}, {"Scalar Operand References", Works::Code}, {"ELF Scalar Operand References", Works::Code},
      {"External Entry References", Works::Code}, {"Subroutine References", Works::Code}, {"Decompiler Switch Analysis", Works::Code},
      {"PIC Switch Tables", Works::Code}, {"Call-Fixup Installer", Works::Code},
      {"Function Start Pre Search", Works::Functions}, {"Function Start Search", Works::Functions}, {"Function Start Search After Code", Works::Functions},
      {"Function Start Search After Data", Works::Functions}, {"Function Start Search delayed", Works::Functions}, {"Function ID", Works::Functions},
      {"Non-Returning Functions - Discovered", Works::Functions}, {"Non-Returning Functions - Known", Works::Functions}, {"Shared Return Calls", Works::Functions},
      {"Stack", Works::Functions}, {"Call Convention ID", Works::Functions}, {"Decompiler Parameter ID", Works::Functions},
      {"X86 Function Callee Purge", Works::Functions}, {"Variadic Function Signature Override", Works::Functions},
      {"Apply Data Archives", Works::Types}, {"Demangler GNU", Works::Types}, {"Demangler Microsoft", Works::Types}, {"Demangler Rust", Works::Types},
      {"Demangler Swift", Works::Types}, {"External Symbol Resolver", Works::Types}, {"ARM Symbol", Works::Types}, {"MIPS Symbol", Works::Types},
      {"Windows x86 PE RTTI Analyzer", Works::Types}, {"Golang Symbols", Works::Types},
      {"DWARF", Works::Formats}, {"PDB MSDIA", Works::Formats}, {"PDB Universal", Works::Formats}, {"GCC Exception Handlers", Works::Formats},
      {"Windows x86 PE Exception Handling", Works::Formats}, {"MinGW Relocations", Works::Formats}, {"Mach-O Function Starts", Works::Formats},
      {"Mach-O Constructor/Destructor", Works::Formats}, {"DInit Analyzer", Works::Formats}, {"WindowsResourceReference", Works::Formats},
  };
  return kNamed;
}

/// What an analyzer works on, by its name; one not named goes by how its name ends, else to Other.
Works works_on(std::string_view name) {
  static const std::array<std::pair<std::string_view, Works>, 5> kEnding = {{
      {"Constant Reference Analyzer", Works::Code},
      {"Thunks", Works::Functions},
      {"Metadata Analyzer", Works::Types},
      {"Annotation", Works::Formats},
      {"Header Format", Works::Formats},
  }};
  if (const auto it = named_analyzers().find(name); it != named_analyzers().end()) return it->second;
  for (const auto& [ending, works] : kEnding) {
    if (name.ends_with(ending)) return works;
  }
  return Works::Other;
}

QString works_title(Works works) {
  switch (works) {
    case Works::Strings: return QObject::tr("Strings and data");
    case Works::Code: return QObject::tr("Code");
    case Works::Functions: return QObject::tr("Functions");
    case Works::Types: return QObject::tr("Types and symbols");
    case Works::Formats: return QObject::tr("Formats and debug info");
    case Works::Other: break;
  }
  return QObject::tr("Other");
}

/// An enum's value as it reads; what's stored stays its name. A count after its word is the
/// count (LEN_5: "5"), in bytes for an alignment (ALIGN_2: "2 bytes"); words in capitals read as
/// a sentence (USER_DEFINED: "User defined"), initials and names with a digit kept (GNU, V0).
QString readable(const std::string& value) {
  const QString name = QString::fromStdString(value);
  if (name != name.toUpper()) return name;  // written to be read already
  const QStringList words = name.split(QLatin1Char('_'), Qt::SkipEmptyParts);
  if (words.isEmpty()) return name;
  bool counted = false;
  const int count = words.size() == 2 ? words[1].toInt(&counted) : 0;
  if (counted) {
    if (words[0] == QLatin1String("ALIGN")) return QObject::tr("%n byte(s)", nullptr, static_cast<int>(count));
    return words[1];
  }
  static const QStringList kInitials = {QStringLiteral("ARM"), QStringLiteral("EDG"), QStringLiteral("GNAT"), QStringLiteral("GNU"), QStringLiteral("HP")};
  const auto kept = [](const QString& w) { return kInitials.contains(w) || std::ranges::any_of(w, [](QChar c) { return c.isDigit(); }); };
  QStringList out;
  for (const QString& w : words) out << (kept(w) ? w : w.toLower());
  if (!kept(words.front())) out.front()[0] = out.front()[0].toUpper();
  return out.join(QLatin1Char(' '));
}

/// How long ago, for the state line: "just now", "5 min ago", "yesterday".
QString ago(TaskClock::duration d) { return ago_text(QDateTime::currentDateTime().addSecs(-std::chrono::duration_cast<std::chrono::seconds>(d).count())); }

/// The program's last run of analysis, as the task list keeps it (this session's only).
struct LastRun {
  bool known = false, running = false;
  TaskClock::duration took{}, since{};
  std::map<std::string, TaskClock::duration, std::less<>> analyzers;  ///< the time each took, by name
};

LastRun last_run(const TaskRegistry& tasks, const QString& path) {
  LastRun out;
  const Task* t = tasks.latest(TaskKind::Analysis, path.toStdString());
  if (t == nullptr) return out;
  const TaskClock::time_point now = tasks.now();
  out.known = true;
  out.running = !is_over(t->state);
  out.took = t->time(now);
  out.since = now - t->ended;
  for (const TaskStep& step : t->steps) out.analyzers[step.name] = step.time(now);
  return out;
}

/// Draws a row's fill alone (its hover and selection): the widget on it shows the rest.
class RowFill final : public QStyledItemDelegate {
 public:
  using QStyledItemDelegate::QStyledItemDelegate;

  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    if ((index.flags() & Qt::ItemIsSelectable) == 0) return;  // a heading has no fill: it's never chosen
    QStyleOptionViewItem opt = option;
    initStyleOption(&opt, index);
    opt.text.clear();
    const QWidget* view = opt.widget;
    (view != nullptr ? view->style() : QApplication::style())->drawControl(QStyle::CE_ItemViewItem, &opt, p, view);
  }
};

/// The analyzers' list. Its group headings are rows to read, not to choose: the keys go past
/// them the way they were going, and a click on one changes nothing.
class GroupedList final : public QTreeWidget {
 public:
  explicit GroupedList(QWidget* parent) : QTreeWidget(parent) {
    setItemsExpandable(false);  // the groups stay open
  }

 protected:
  QModelIndex moveCursor(CursorAction action, Qt::KeyboardModifiers modifiers) override {
    if (action == MoveLeft || action == MoveRight) return currentIndex();  // Left would go to the heading
    const bool up = action == MoveUp || action == MovePrevious || action == MovePageUp;
    QModelIndex next = QTreeWidget::moveCursor(action, modifiers);
    while (next.isValid() && (next.flags() & Qt::ItemIsSelectable) == 0) next = up ? indexAbove(next) : indexBelow(next);
    return next.isValid() ? next : currentIndex();
  }

  void mousePressEvent(QMouseEvent* event) override {
    const QModelIndex at = indexAt(event->position().toPoint());
    if (at.isValid() && (at.flags() & Qt::ItemIsSelectable) == 0) return;
    QTreeWidget::mousePressEvent(event);
  }
};

/// An analyzer's row in the list: its switch and name, and at the right a chip when it runs in
/// Ghidra and the time it took in the last run when that was over a second.
class AnalyzerRow final : public QWidget {
 public:
  AnalyzerRow(const Entry& entry, std::optional<TaskClock::duration> took, QWidget* parent) : QWidget(parent) {
    setObjectName(QStringLiteral("AnalyzerRow"));
    auto* row = new QHBoxLayout(this);
    row->setContentsMargins(split_row_pad(), 0, space(Space::S), 0);
    row->setSpacing(space(Space::S));
    on = new Switch(this);
    on->setObjectName(QStringLiteral("AnalyzerSwitch"));
    on->setFocusPolicy(Qt::NoFocus);  // the list has the keys: Space turns the row chosen on or off
    on->setChecked(entry.enabled);
    on->setToolTip(QObject::tr("Run %1").arg(QString::fromStdString(entry.name)));
    row->addWidget(on);
    auto* name = new QLabel(QString::fromStdString(entry.name), this);
    name->setObjectName(QStringLiteral("AnalyzerName"));
    name->setTextFormat(Qt::PlainText);
    name->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    row->addWidget(name, 1);
    if (took && *took > std::chrono::seconds(1)) {
      auto* time = new Chip(task_duration(*took), Tone::Neutral, this);
      time->setObjectName(QStringLiteral("AnalyzerTime"));
      time->setToolTip(QObject::tr("How long it took in the last run"));
      row->addWidget(time);
    }
    if (!entry.native) {
      auto* ghidra = new Chip(QObject::tr("Ghidra"), Tone::Neutral, this);
      ghidra->setObjectName(QStringLiteral("AnalyzerGhidra"));
      ghidra->setToolTip(QObject::tr("Runs in Ghidra, in a job of its own"));
      row->addWidget(ghidra);
    }
  }

  Switch* on = nullptr;
};

constexpr int kEntryRole = Qt::UserRole + 1;  ///< an analyzer's row: its entry's index

/// The analysis options: the analyzers grouped by what they work on, each with its switch, and
/// the one chosen's options beside them. Saved, they're the program's; Analyze runs them too.
class AnalysisOptionsDialog final : public FormDialog {
 public:
  AnalysisOptionsDialog(std::vector<Entry> entries, const QString& program, bool run, bool analyzed, LastRun last, QWidget* parent)
      : FormDialog(parent, QStringLiteral("analysis_options"), QSize(880, 580)),
        entries_(std::move(entries)),
        run_(run),
        analyzed_(analyzed),
        last_(std::move(last)) {
    set_title(run ? tr("Analyze %1").arg(program) : tr("Analysis options for %1").arg(program));
    set_icon("activity");
    set_body_flush(true);
    // The list, under its filter.
    list_ = new GroupedList(this);
    list_->setObjectName(QStringLiteral("FormList"));
    list_->setHeaderHidden(true);
    list_->setRootIsDecorated(false);
    list_->setIndentation(0);
    list_->setFrameShape(QFrame::NoFrame);
    list_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    list_->setSelectionMode(QAbstractItemView::SingleSelection);
    list_->setItemDelegate(new RowFill(list_));
    list_->installEventFilter(this);
    filter_ = form_filter(this, tr("Filter analyzers…"), list_);
    connect(filter_, &QLineEdit::textChanged, this, [this] { show_chosen(); });
    // The details of the one chosen.
    pane_ = new QScrollArea(this);
    pane_->setObjectName(QStringLiteral("FormPane"));
    pane_->setWidgetResizable(true);
    pane_->setFrameShape(QFrame::NoFrame);
    pane_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    pane_->viewport()->setAutoFillBackground(false);
    form_split(body(), list_, filter_, pane_, 2, 3);
    fill_list();

    QPushButton* defaults = add_secondary(tr("Reset all…"), false, "rotate-ccw");
    defaults->setToolTip(tr("Every analyzer Geryon runs and its options back to their defaults; Ghidra's own keep theirs"));
    connect(defaults, &QPushButton::clicked, this, [this] { reset_all(); });
    if (run_) {
      QPushButton* save = add_button(tr("Save options"));
      save->setToolTip(tr("Keep these options without analyzing"));
      connect(save, &QPushButton::clicked, this, [this] {
        save_only_ = true;
        accept();
      });
      set_accept(tr("Analyze"));
    } else {
      set_accept(tr("Save"));
    }
    update_state();
    filter_->setFocus();
  }

  /// Whether the options lead to a run: Analyze, not Save options.
  [[nodiscard]] bool analyze() const { return run_ && !save_only_; }

  /// What's been set here.
  [[nodiscard]] std::vector<Entry> result() { return std::move(entries_); }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    // Space in the list turns the row chosen on or off.
    if (watched == list_ && event->type() == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Space) {
      if (const QTreeWidgetItem* item = list_->currentItem(); item != nullptr && item->data(0, kEntryRole).isValid()) {
        switches_[item->data(0, kEntryRole).toULongLong()]->toggle();
        return true;
      }
    }
    return FormDialog::eventFilter(watched, event);
  }

 private:
  void fill_list() {
    switches_.assign(entries_.size(), nullptr);
    QTreeWidgetItem* first = nullptr;
    for (const Works works : {Works::Strings, Works::Code, Works::Functions, Works::Types, Works::Formats, Works::Other}) {
      QTreeWidgetItem* heading = nullptr;
      for (std::size_t i = 0; i < entries_.size(); ++i) {
        Entry& entry = entries_[i];
        if (works_on(entry.name) != works) continue;
        if (heading == nullptr) {
          heading = new QTreeWidgetItem(list_, {works_title(works)});
          // Enabled, as a disabled item disables the rows under it; not one to choose.
          heading->setFlags(Qt::ItemIsEnabled);
          auto* holder = new QWidget(list_);
          auto* line = new QHBoxLayout(holder);
          line->setContentsMargins(split_row_pad(), space(Space::M), space(Space::S), space(Space::XS));
          line->addWidget(form_heading(works_title(works), holder));
          list_->setItemWidget(heading, 0, holder);
          heading->setSizeHint(0, QSize(0, holder->sizeHint().height()));
        }
        // The row's words are for the filter; its widget draws them.
        auto* item = new QTreeWidgetItem(heading, {QString::fromStdString(entry.name) + (entry.native ? QString() : QStringLiteral(" Ghidra"))});
        item->setData(0, kEntryRole, static_cast<qulonglong>(i));
        const auto took = last_.analyzers.find(entry.name);
        auto* row = new AnalyzerRow(entry, took != last_.analyzers.end() ? std::optional(took->second) : std::nullopt, list_);
        list_->setItemWidget(item, 0, row);
        item->setSizeHint(0, QSize(0, row_height(Density::Comfortable)));
        switches_[i] = row->on;
        connect(row->on, &Switch::toggled, this, [this, i](bool on) {
          entries_[i].enabled = on;
          update_state();
        });
        if (first == nullptr) first = item;
      }
      if (heading != nullptr) heading->setExpanded(true);
    }
    connect(list_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* item, QTreeWidgetItem* was) {
      if (item == nullptr) return;
      if (item->data(0, kEntryRole).isValid()) {
        show_details(item->data(0, kEntryRole).toULongLong());
      } else if (was != nullptr && was->data(0, kEntryRole).isValid()) {
        // Whatever else lands on a heading: back to the row that was chosen, once this change is over.
        QMetaObject::invokeMethod(list_, [list = list_, was] { list->setCurrentItem(was); }, Qt::QueuedConnection);
      }
    });
    // The first analyzer is chosen, so its details are there from the start.
    if (first != nullptr) list_->setCurrentItem(first);
  }

  /// The value an option has here: as changed, else as the program has it.
  [[nodiscard]] static Value value_of(const Entry& entry, const analysis::OptionSpec& spec) {
    if (const auto it = entry.changed.find(spec.name); it != entry.changed.end()) return it->second;
    if (const auto it = entry.values.find(spec.name); it != entry.values.end()) return it->second;
    return spec.default_value;
  }

  /// The control for an option, writing what it's set to into the entry's changes.
  QWidget* control(std::size_t i, const analysis::OptionSpec& spec, QWidget* parent) {
    Entry* entry = &entries_[i];
    const std::string name = spec.name;
    const Value value = value_of(*entry, spec);
    QWidget* field = nullptr;
    if (!spec.choices.empty()) {
      // An enum reads by its values' words; another list (archives) as it is.
      QStringList labels;
      std::vector<std::string> values = spec.choices;
      const std::string* now = std::get_if<std::string>(&value);
      if (now != nullptr && std::ranges::find(values, *now) == values.end()) values.push_back(*now);
      for (const std::string& v : values) labels << (spec.enum_class.empty() ? QString::fromStdString(v) : readable(v));
      const int current = now != nullptr ? static_cast<int>(std::ranges::find(values, *now) - values.begin()) : 0;
      field = choice_control(labels, current, parent, [entry, name, values](int k) { entry->changed[name] = values[static_cast<std::size_t>(k)]; });
    } else if (const bool* flag = std::get_if<bool>(&value)) {
      auto* box = new Switch(parent);
      box->setChecked(*flag);
      connect(box, &Switch::toggled, this, [entry, name](bool on) { entry->changed[name] = on; });
      field = box;
    } else if (const std::int64_t* number = std::get_if<std::int64_t>(&value)) {
      auto* box = new QSpinBox(parent);
      box->setRange(-2147483647, 2147483647);
      box->setValue(static_cast<int>(*number));
      connect(box, &QSpinBox::valueChanged, this, [entry, name](int n) { entry->changed[name] = static_cast<std::int64_t>(n); });
      field = box;
    } else if (const double* real = std::get_if<double>(&value)) {
      auto* box = new QDoubleSpinBox(parent);
      box->setRange(-1e12, 1e12);
      box->setDecimals(4);
      box->setValue(*real);
      connect(box, &QDoubleSpinBox::valueChanged, this, [entry, name](double n) { entry->changed[name] = n; });
      field = box;
    } else {
      auto* box = new QLineEdit(QString::fromStdString(std::get<std::string>(value)), parent);
      connect(box, &QLineEdit::textChanged, this, [entry, name](const QString& text) { entry->changed[name] = text.toStdString(); });
      field = spec.file ? path_control(box, PathKind::Open) : box;
    }
    field->setToolTip(QString::fromStdString(spec.description));
    return field;
  }

  /// The details follow what the filter leaves in the list: none when nothing matches.
  void show_chosen() {
    const QTreeWidgetItem* item = list_->currentItem();
    const bool shown = item != nullptr && !item->isHidden() && item->parent() != nullptr && !item->parent()->isHidden();
    if (!shown) {
      shown_ = kNone;
      if (QWidget* old = pane_->takeWidget()) old->deleteLater();
    } else if (const std::size_t i = item->data(0, kEntryRole).toULongLong(); i != shown_) {
      show_details(i);
    }
  }

  /// The chosen analyzer's name, what it does and its options, and a way back to its defaults.
  void show_details(std::size_t i) {
    shown_ = i;
    const Entry& entry = entries_[i];
    auto* page = new QWidget;
    page->setObjectName(QStringLiteral("FormPaneContent"));
    auto* column = new QVBoxLayout(page);
    column->setContentsMargins(body_margins());
    column->setSpacing(space(Space::S));
    auto* name = new QLabel(QString::fromStdString(entry.name), page);
    name->setObjectName(QStringLiteral("AnalyzerTitle"));
    name->setTextFormat(Qt::PlainText);
    set_text_role(name, TextRole::Strong);
    column->addWidget(name);
    if (!entry.description.empty()) {
      auto* about = new QLabel(QString::fromStdString(entry.description), page);
      about->setObjectName(QStringLiteral("AnalyzerAbout"));
      about->setTextFormat(Qt::PlainText);
      about->setWordWrap(true);
      about->setProperty("quiet", true);
      column->addWidget(about);
    }
    if (!entry.native) {
      auto* where = new QLabel(tr("Runs in Ghidra, in a job of its own: its options are Ghidra's to show."), page);
      where->setWordWrap(true);
      where->setProperty("quiet", true);
      column->addWidget(where);
    }
    if (!entry.options.empty()) column->addSpacing(space(Space::S));
    for (const analysis::OptionSpec& spec : entry.options) {
      column->addWidget(option_row(QString::fromStdString(spec.name), QString::fromStdString(spec.description), control(i, spec, page), page));
    }
    column->addStretch(1);
    if (entry.native) {
      auto* reset = new QPushButton(tr("Reset this analyzer to its defaults"), page);
      reset->setObjectName(QStringLiteral("AnalyzerReset"));
      reset->setProperty("link", true);
      reset->setCursor(Qt::PointingHandCursor);
      reset->setAutoDefault(false);
      connect(reset, &QPushButton::clicked, this, [this, i] {
        reset_one(i);
        // Once the click is over: the page it's on is made again.
        QMetaObject::invokeMethod(this, [this, i] { show_details(i); }, Qt::QueuedConnection);
      });
      column->addWidget(reset, 0, Qt::AlignLeft);
    }
    if (QWidget* old = pane_->takeWidget()) old->deleteLater();
    pane_->setWidget(page);
    page->setAutoFillBackground(false);  // the card shows through, as setWidget would fill it
    page->show();                        // set on a scroll area that's shown, it isn't by itself
  }

  /// An analyzer back to its defaults here: on or off, and its options.
  void reset_one(std::size_t i) {
    Entry& entry = entries_[i];
    if (!entry.native) return;  // Ghidra's defaults are Ghidra's
    for (const analysis::OptionSpec& spec : entry.options) {
      const auto d = entry.defaults.find(spec.name);
      const Value standard = d != entry.defaults.end() ? d->second : spec.default_value;
      const auto now = entry.values.find(spec.name);
      if (now != entry.values.end() && now->second == standard) {
        entry.changed.erase(spec.name);
      } else {
        entry.changed[spec.name] = standard;
      }
    }
    switches_[i]->setChecked(entry.default_enabled);
  }

  void reset_all() {
    Ask a;
    a.title = tr("Reset all analyzers?");
    a.body = tr("Every analyzer and option here goes back to its default. The program keeps them once you press %1.").arg(accept_button()->text());
    a.accept = tr("Reset all");
    if (!ask(this, a).accepted()) return;
    for (std::size_t i = 0; i < entries_.size(); ++i) reset_one(i);
    if (shown_ < entries_.size()) show_details(shown_);
  }

  /// How many are on, and how the last run went.
  void update_state() {
    const auto on = std::ranges::count_if(entries_, &Entry::enabled);
    QString state = tr("%1 of %2 analyzers on").arg(on).arg(entries_.size());
    if (last_.running) {
      state += QStringLiteral(" · ") + tr("analyzing now");
    } else if (last_.known) {
      state += QStringLiteral(" · ") + tr("last run %1, %2").arg(ago(last_.since), task_duration(last_.took));
    } else if (!analyzed_) {
      state += QStringLiteral(" · ") + tr("not analyzed yet");
    }
    set_state(state);
  }

  std::vector<Entry> entries_;
  bool run_;
  bool analyzed_;
  LastRun last_;
  bool save_only_ = false;
  static constexpr auto kNone = static_cast<std::size_t>(-1);
  std::size_t shown_ = kNone;  ///< the entry in the pane
  QLineEdit* filter_ = nullptr;
  QTreeWidget* list_ = nullptr;
  QScrollArea* pane_ = nullptr;
  std::vector<Switch*> switches_;  ///< each entry's, in the list
};

/// What's known of a program's analyzers: the native ones, and Ghidra's that it's kept options for.
std::vector<Entry> catalog(ProgramDocument& document, edit::Editor& editor, bool developer_options, const std::vector<std::string>& default_off) {
  std::vector<Entry> out;
  listing::ListingModel& model = document.listing();
  const program::Program& program = document.program();
  analysis::Manager manager(editor, model, {});
  for (auto& analyzer : analysis::native_analyzers()) {
    if (developer_options) analyzer->show_developer_options();
    manager.add(std::move(analyzer));
  }
  // The extensions' analyzers, listed and set as the native ones are.
  if (const MoreAnalyzers more = document.more_analyzers()) {
    for (auto& analyzer : more(nullptr)) manager.add(std::move(analyzer));
  }
  // Each one's defaults for this program, before what the program stores is read over them.
  std::map<std::string, std::pair<bool, std::map<std::string, Value>>, std::less<>> defaults;
  for (const analysis::Analyzer* a : manager.analyzers()) {
    auto& [on, values] = defaults[a->name()];
    on = manager.enabled(*a) && std::ranges::find(default_off, a->name()) == default_off.end();
    for (const analysis::OptionSpec& spec : a->options()) values[spec.name] = a->option_value(spec.name);
  }
  manager.set_default_off(default_off);
  manager.read_options();
  std::set<std::string> native;
  for (const analysis::Analyzer* a : manager.analyzers()) {
    // Analyzers that share a name (Call-Fixup Installer, Function Start Search, Shared Return
    // Calls, Subroutine References) are one switch with all their options, as in Ghidra: the
    // program stores them under the name.
    if (native.contains(a->name())) {
      Entry& shared = *std::ranges::find(out, a->name(), &Entry::name);
      for (const analysis::OptionSpec& spec : a->options()) {
        if (std::ranges::any_of(shared.options, [&](const analysis::OptionSpec& o) { return o.name == spec.name; })) continue;
        shared.options.push_back(spec);
        shared.values[spec.name] = a->option_value(spec.name);  // its default is in the name's, taken already
      }
      continue;
    }
    Entry entry;
    entry.name = a->name();
    entry.description = a->description();
    entry.native = true;
    entry.enabled = entry.was_enabled = manager.enabled(*a);
    entry.options = a->options();
    for (const analysis::OptionSpec& spec : entry.options) entry.values[spec.name] = a->option_value(spec.name);
    entry.default_enabled = defaults[entry.name].first;
    entry.defaults = std::move(defaults[entry.name].second);
    native.insert(entry.name);
    out.push_back(std::move(entry));
  }
  for (const program::StoredOption& o : program.options()) {
    if (o.list != "Analyzers" || o.type != kBooleanType || o.name.find('.') != std::string::npos || native.contains(o.name)) continue;
    Entry entry;
    entry.name = o.name;
    entry.enabled = entry.was_enabled = o.value == "true";
    out.push_back(std::move(entry));
  }
  std::ranges::stable_sort(out, {}, &Entry::name);
  return out;
}

/// Writes what the dialog changed, in the program's options.
Result<void> write_options(ProgramDocument& document, const std::vector<Entry>& entries) {
  const program::Program& program = document.program();
  return document.edit(QObject::tr("Analysis Options"), [&](edit::Editor& editor) -> Result<void> {
    for (const Entry& entry : entries) {
      if (entry.enabled != entry.was_enabled) {
        if (auto r = editor.set_option("Analyzers", entry.name, kBooleanType, entry.enabled ? "true" : "false"); !r) return r;
      }
      for (const analysis::OptionSpec& spec : entry.options) {
        const auto changed = entry.changed.find(spec.name);
        if (changed == entry.changed.end()) continue;
        const std::string key = entry.name + "." + spec.name;
        int type = kIntType;
        std::string text;
        if (const std::string* s = std::get_if<std::string>(&changed->second)) {
          type = spec.file ? kFileType : spec.enum_class.empty() ? kStringType : kEnumType;
          text = spec.enum_class.empty() ? *s : enum_text(spec.enum_class, *s);
        } else if (const bool* b = std::get_if<bool>(&changed->second)) {
          type = kBooleanType;
          text = *b ? "true" : "false";
        } else if (const double* d = std::get_if<double>(&changed->second)) {
          type = spec.floating ? kFloatType : kDoubleType;
          text = std::to_string(*d);
        } else {
          text = std::to_string(std::get<std::int64_t>(changed->second));
        }
        // What's stored says what it is, whatever it looks like here.
        for (const program::StoredOption& o : program.options()) {
          if (o.list == "Analyzers" && o.name == key) type = o.type;
        }
        if (auto r = editor.set_option("Analyzers", key, type, text); !r) return r;
      }
    }
    return {};
  });
}

/// Why a run or the program's editor can't start, said of the program in plain words; another
/// reason (the program's read-only one, or why its editor didn't open) as it is.
QString plain_reason(const QString& message) {
  if (message == QLatin1String("analysis is running") || message == QLatin1String("analysis is already running")) return QObject::tr("it's being analyzed");
  if (message.startsWith(QLatin1String("a header parse is changing the program"))) return QObject::tr("a header parse is changing it");
  if (message == QLatin1String("the program is being saved")) return QObject::tr("it's being saved");
  return message;
}

QString plain_reason(const std::string& message) { return plain_reason(QString::fromStdString(message)); }

}  // namespace

AnalysisCommands::AnalysisCommands(MainWindow& window, CommandRegistry& commands, settings::Store& store) : QObject(&window), window_(window), store_(store) {
  const QString group = tr("Analysis");
  QWidget* programs = &window.editor();
  auto_ = commands.add(QStringLiteral("analysis.auto"), tr("Auto Analyze…"), group, [this] { options(); }, {}, programs);
  again_ = commands.add(QStringLiteral("analysis.again"), tr("Analyze Again"), group, [this] { again(); }, {}, programs);
  one_shot_ = commands.add(QStringLiteral("analysis.one_shot"), tr("One Shot…"), group, [this] { one_shot(); }, {}, programs);
  // PdbPlugin's Load PDB File.
  load_pdb_ = commands.add(QStringLiteral("analysis.load_pdb"), tr("Load PDB…"), group, [this] { load_pdb(); }, {}, programs);
  // DemanglerCmd on the symbol at the cursor (DemangleSymbolScript).
  demangle_ = commands.add(QStringLiteral("analysis.demangle"), tr("Demangle Symbol"), group, [this] { demangle(); }, {}, programs);
  // CreatePICSwitch at the cursor (PicSwitchAnalyzer.addSwitch): PIC programs only.
  pic_switch_ = commands.add(QStringLiteral("analysis.create_pic_switch"), tr("Create PIC Switch"), group, [this] { pic_switch(); }, {}, programs);
  cancel_ = commands.add(QStringLiteral("analysis.cancel"), tr("Stop Analysis"), group, [this] { cancel(); }, {}, programs);
  commands.add(QStringLiteral("analysis.overwritten"), tr("Overwritten Values…"), group, [this] { overwritten(); }, {}, programs);
  // Analyze All Open: each open program in turn, with its own options, one at a time.
  commands.add(QStringLiteral("analysis.all_open"), tr("Analyze All Open"), group, [this] { analyze_all_open(); });
  update();
}

std::shared_ptr<ProgramDocument> AnalysisCommands::document() const {
  const ProgramTab* tab = window_.editor().current_tab();
  return tab != nullptr ? tab->document() : nullptr;
}

void AnalysisCommands::update() {
  const std::shared_ptr<ProgramDocument> doc = document();
  const bool usable = doc != nullptr && doc->loaded() && doc->read_only_reason().isEmpty();
  const bool running = doc != nullptr && doc->analyzing();
  auto_->setEnabled(usable && !running);
  again_->setEnabled(usable && !running);
  one_shot_->setEnabled(usable && !running);
  // PdbAnalyzerCommon.canAnalyzeProgram's: a PE's.
  load_pdb_->setEnabled(usable && !running && doc->program().option("Program Information", "Executable Format").value_or("").find("Portable Executable (PE)") != std::string::npos);
  demangle_->setEnabled(usable && !running);
  const std::string processor = usable ? doc->program().language().processor : std::string();
  pic_switch_->setEnabled(usable && !running && (processor == "PIC-12" || processor == "PIC-16" || processor == "PIC-17" || processor == "PIC-18"));
  cancel_->setEnabled(running);
}

void AnalysisCommands::offer(const std::shared_ptr<ProgramDocument>& document, bool imported) {
  if (document == nullptr || !document->loaded() || !document->read_only_reason().isEmpty()) return;
  if (!imported && !store_.get(keys::analysis_ask_on_open)) return;
  if (document->program().option("Program Information", "Analyzed") == "true") return;
  if (document->program().option("Program Information", "Should Ask To Analyze") == "false") return;
  ProgramTab* tab = window_.workspace().find_tab(document->path());
  if (tab == nullptr || tab->document() != document) return;
  // A bar over the listing, which stays usable under it: what analysis gives, and that the
  // program can be read while it runs.
  auto* run_now = new QAction(tr("Analyze"), tab);
  auto* options = new QAction(tr("Options…"), tab);
  auto* later = new QAction(tr("Not now"), tab);
  auto* bar = new NoticeBar("activity", tr("%1 hasn't been analyzed").arg(document->name()),
                            tr("Analysis finds its functions, strings and references. You can read on while it runs."),
                            {run_now, options, later}, true, tab);
  bar->setObjectName(QStringLiteral("AnalysisOffer"));
  const std::weak_ptr<ProgramDocument> weak = document;
  const QPointer<QWidget> gone(bar);
  const auto close = [gone] {
    if (gone != nullptr) gone->deleteLater();
  };
  connect(run_now, &QAction::triggered, this, [this, weak] { analyze(weak.lock()); });
  connect(options, &QAction::triggered, this, [this, weak] { options_of(weak.lock()); });
  connect(later, &QAction::triggered, bar, close);
  // Analysis started, from here or anywhere: the bar has said what it had to.
  connect(document.get(), &ProgramDocument::analysis_started, bar, close);
  tab->set_banner(bar);
}

void AnalysisCommands::analyze(const std::shared_ptr<ProgramDocument>& document) {
  if (document != nullptr && document->loaded() && document->read_only_reason().isEmpty()) run(document);
}

void AnalysisCommands::options_of(const std::shared_ptr<ProgramDocument>& doc) {
  if (doc == nullptr) return;
  auto editor = doc->editor();
  if (!editor) {
    notify_error(&window_, tr("Couldn't open the analysis options for %1: %2").arg(doc->name(), plain_reason(editor.error().message)));
    return;
  }
  // Every way here leads to a run (Auto Analyze, the offer's Options…, Add to Program's Analyze):
  // Analyze is the accent button, Save options keeps them without one.
  const bool analyzed = doc->program().option("Program Information", "Analyzed") == "true";
  AnalysisOptionsDialog dialog(catalog(*doc, **editor, store_.get(analysis::keys::developer_options), store_.get(analysis::keys::default_off)), doc->name(), true,
                               analyzed, last_run(window_.workspace().tasks(), doc->path()), &window_);
  if (dialog.exec() != QDialog::Accepted) return;
  const bool analyze = dialog.analyze();
  if (auto r = write_options(*doc, dialog.result()); !r) {
    notify_error(&window_,
                 analyze ? tr("Couldn't save the analysis options to %1, so it wasn't analyzed").arg(doc->name()) : tr("Couldn't save the analysis options to %1").arg(doc->name()),
                 QString::fromStdString(r.error().message));
    return;
  }
  if (analyze) run(doc);
}

void AnalysisCommands::again() {
  if (const std::shared_ptr<ProgramDocument> doc = document()) run(doc);
}

void AnalysisCommands::one_shot() {
  const std::shared_ptr<ProgramDocument> doc = document();
  if (doc == nullptr) return;
  // The analyzers that can run once here, by name, each with what it does.
  std::vector<std::pair<QString, QString>> found;
  for (const auto& analyzer : analysis::native_analyzers()) {
    if (analyzer->supports_one_time() && analyzer->can_analyze(doc->program())) {
      found.emplace_back(QString::fromStdString(analyzer->name()), QString::fromStdString(analyzer->description()));
    }
  }
  std::ranges::sort(found, [](const auto& a, const auto& b) { return a.first < b.first; });
  if (found.empty()) {
    notify_refusal(&window_, tr("No analyzer can run once on %1").arg(doc->name()));
    return;
  }
  // Over what's selected, or the whole program if nothing is.
  std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>> over;
  if (const ProgramTab* tab = window_.editor().current_tab(); tab != nullptr) {
    const program::AddressSet selected = tab->view() != nullptr ? tab->view()->selection() : program::AddressSet{};
    if (!selected.empty()) {
      over.emplace();
      for (const program::AddressSet::Range& range : selected.ranges()) over->emplace_back(range.first.offset, range.last.offset);
    }
  }
  QString name;
  if (one_shot_chooser_) {
    QStringList names;
    for (const auto& entry : found) names.push_back(entry.first);
    name = one_shot_chooser_(names);
  } else {
    Pick k;
    k.title = over ? tr("Run an analyzer once over the selection") : tr("Run an analyzer once over %1").arg(doc->name());
    for (const auto& [analyzer, about] : found) k.rows.push_back({analyzer, about});
    const std::optional<int> at = pick(&window_, k);
    if (!at || *at < 0 || *at >= static_cast<int>(found.size())) return;
    name = found[static_cast<std::size_t>(*at)].first;
  }
  if (name.isEmpty()) return;
  watch(doc);
  if (auto r = doc->start_analysis({}, std::move(over), std::nullopt, name.toStdString()); !r) {
    notify_error(&window_, tr("Couldn't run %1 on %2: %3").arg(name, doc->name(), plain_reason(r.error().message)));
    return;
  }
  update();
}

void AnalysisCommands::load_pdb() {
  const std::shared_ptr<ProgramDocument> doc = document();
  if (doc == nullptr || !doc->loaded()) return;
  const QString busy = tr("%1 is being analyzed: load the PDB when it's done").arg(doc->name());
  if (doc->analyzing()) return notify(&window_, busy, Tone::Warning);
  const settings::Context context = doc->settings_context();
  LoadPdbDialog::Where where{store_.get(analysis::keys::pdb_symbol_storage, context), store_.get(analysis::keys::pdb_symbol_search, context)};
  LoadPdbDialog dialog(doc->program(), std::move(where), &window_);
  if (dialog.exec() != QDialog::Accepted) return;
  if (dialog.where_changed()) {
    // Symbol Server Config's places are the user's settings (Ghidra's preferences).
    (void)store_.set(analysis::keys::pdb_symbol_storage.name, dialog.where().storage, settings::Scope::User);
    (void)store_.set(analysis::keys::pdb_symbol_search.name, settings::StringList(dialog.where().search.begin(), dialog.where().search.end()), settings::Scope::User);
    (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
  }
  const auto chosen = dialog.chosen();
  if (!chosen) return;
  // Analysis started while the dialog was up (a script's).
  if (doc->analyzing()) return notify(&window_, busy, Tone::Warning);
  if (const QString why = load_pdb_with(doc, chosen->file, dialog.options()); !why.isEmpty()) {
    notify_error(&window_, tr("Couldn't load %1 into %2: %3").arg(QString::fromStdString(chosen->file.filename().string()), doc->name(), plain_reason(why)));
  }
}

QString AnalysisCommands::load_pdb_with(const std::shared_ptr<ProgramDocument>& document, const std::filesystem::path& file, const analysis::PdbLoadOptions& options) {
  if (document->analyzing()) return tr("analysis is running");
  watch(document);
  auto r = document->start_analysis({}, std::nullopt, std::nullopt, {},
                                    [file, options](analysis::Manager& manager) { return analysis::run_load_pdb(manager, file, options); });
  if (!r) return QString::fromStdString(r.error().message);
  update();
  return {};
}

void AnalysisCommands::demangle() {
  const std::shared_ptr<ProgramDocument> doc = document();
  const ProgramTab* tab = window_.editor().current_tab();
  if (doc == nullptr || tab == nullptr || tab->view() == nullptr) return;
  const QString problem = demangle_with(doc, tab->view()->cursor_address());
  if (!problem.isEmpty()) notify_refusal(&window_, refusal_text(tr("demangle the symbol"), problem));
}

QString AnalysisCommands::demangle_with(const std::shared_ptr<ProgramDocument>& document, program::Address at) {
  if (document->analyzing()) return tr("analysis is running");
  // getSymbolAt: the primary symbol's name, its namespace aside.
  const program::Symbol* symbol = document->listing().primary_symbol(at);
  if (symbol == nullptr) return tr("there's none at %1").arg(QString::fromStdString(program::ghidra_address_string(at)));
  const std::string name = document->listing().symbols().name(*symbol);
  auto said = std::make_shared<std::string>();
  watch(document);
  auto r = document->start_analysis({}, std::nullopt, std::nullopt, {}, [at, name, said](analysis::Manager& manager) -> Result<void> {
    auto outcome = analysis::demangle_at(manager, at, name);
    if (!outcome) return std::unexpected(outcome.error());
    if (!outcome->ok) return fail(Errc::InvalidArgument, outcome->status);
    *said = outcome->result ? "Demangled: " + *outcome->result : name + " isn't a name the demanglers can read";
    return {};
  });
  if (!r) return QString::fromStdString(r.error().message);
  demangled_ = said;
  update();
  return {};
}

void AnalysisCommands::pic_switch() {
  const std::shared_ptr<ProgramDocument> doc = document();
  const ProgramTab* tab = window_.editor().current_tab();
  if (doc == nullptr || tab == nullptr || tab->view() == nullptr) return;
  const QString problem = pic_switch_with(doc, tab->view()->cursor_address());
  if (!problem.isEmpty()) notify_refusal(&window_, refusal_text(tr("create the switch"), problem));
}

QString AnalysisCommands::pic_switch_with(const std::shared_ptr<ProgramDocument>& document, program::Address at) {
  if (document->analyzing()) return tr("analysis is running");
  auto said = std::make_shared<std::string>();
  watch(document);
  auto r = document->start_analysis({}, std::nullopt, std::nullopt, {}, [at, said](analysis::Manager& manager) -> Result<void> {
    std::string error;
    if (!analysis::add_pic_switch(manager, at, error)) return fail(Errc::InvalidArgument, error);
    *said = "Created the switch at " + program::ghidra_address_string(at);
    return {};
  });
  if (!r) return QString::fromStdString(r.error().message);
  pic_said_ = said;
  update();
  return {};
}

void AnalysisCommands::cancel() {
  const std::shared_ptr<ProgramDocument> doc = document();
  if (doc == nullptr) return;
  // Through its task, which says it's stopping until the step it's in is over.
  TaskRegistry& tasks = window_.workspace().tasks();
  const Task* t = tasks.latest(TaskKind::Analysis, doc->path().toStdString());
  if (t == nullptr || !tasks.cancel(t->id)) doc->cancel_analysis();
}

void AnalysisCommands::say(const QString& message) { window_.say(message); }

void AnalysisCommands::failed(const QString& what, const Error& error) { window_.failed(what, error); }

void AnalysisCommands::ghidra(const std::shared_ptr<ProgramDocument>& document, bool early, std::function<void(std::shared_ptr<ProgramDocument>)> next) {
  ProjectSession& session = window_.session();
  if (session.project() == nullptr) return;
  if (auto saved = document->save(); !saved) return failed(tr("Couldn't save %1 for Ghidra").arg(document->name()), saved.error());
  // What's turned off for the job goes back afterwards: it's only for the job.
  std::set<std::string> off;
  for (const auto& analyzer : analysis::native_analyzers()) off.insert(analyzer->name());
  for (const compat::IdEntry& a : document->program().profile().analyzer_priorities) {
    if ((a.id < kFirstCode) != early) off.insert(std::string(a.name));
  }
  const std::vector<std::string> names(off.begin(), off.end());
  const std::vector<program::StoredOption> before = document->program().options();
  const QString path = document->path();
  // Ghidra's rules are its own: what the policy protects goes back after. It writes as debug
  // information does, as some of what it runs is.
  auto kept = std::make_shared<analysis::ProtectedItems>();
  const edit::OverwritePolicy policy = analysis::overwrite_policy(store_);
  (void)document->edit(tr("Analysis"), [&](edit::Editor& e) -> Result<void> {
    *kept = analysis::protected_items(document->listing(), e, policy.debug_info);
    return {};
  });
  // What's open has to go first: Ghidra is about to change it.
  bool decompiling = false;
  for (EditorTab* tab : window_.editor().all_tabs()) {
    if (const auto* program = qobject_cast<ProgramTab*>(tab); program != nullptr && program->document() == document) {
      window_.close_tab(tab);
    } else if (const auto* decompiler = qobject_cast<DecompilerTab*>(tab); decompiler != nullptr && decompiler->document() == document) {
      decompiling = true;
      window_.close_tab(tab);
    }
  }
  FallbackJobs& jobs = window_.jobs();
  const int id = jobs.analyze_program(path.toStdString(), session.project()->locator(), names, early ? tr("Ghidra: format analyzers") : tr("Ghidra: the rest of analysis"));
  auto* job_watch = new QObject(this);
  connect(&jobs, &FallbackJobs::job_finished, job_watch, [this, job_watch, id, path, names, before, kept, decompiling, next = std::move(next)](int finished) {
    if (finished != id) return;
    job_watch->deleteLater();
    const FallbackJobs::Job* job = window_.jobs().job(id);
    const bool done = job != nullptr && job->state == FallbackJobs::Job::State::Succeeded;
    if (!done) notify_failure(&window_, tr("Ghidra didn't finish analyzing %1").arg(QFileInfo(path).fileName()), tr("The Tasks panel has what it said."), {}, {}, false);
    // Its project may have closed meanwhile: the path is no program of the one open.
    if (job == nullptr || !window_.session().holds(job->request.project)) return;
    window_.open_program(path);
    ProgramTab* tab = window_.editor().current_tab();
    if (tab == nullptr) return;
    const std::shared_ptr<ProgramDocument> fresh = tab->document();
    if (decompiling) {
      window_.open_decompiler();
      window_.editor().show_tab(tab);
    }
    const auto on = [this, fresh, names, before, next, done, kept] {
      if (auto r = fresh->restore_analyzers(before, names); !r) failed(tr("Couldn't put back the analysis options of %1").arg(fresh->name()), r.error());
      std::vector<edit::Overwritten> restored;
      if (auto r = fresh->edit(tr("Restore What Ghidra Changed"), [&](edit::Editor& e) -> Result<void> {
            auto put_back = analysis::restore_protected(fresh->listing(), e, *kept);
            if (!put_back) return std::unexpected(put_back.error());
            restored = std::move(*put_back);
            return {};
          });
          !r) {
        failed(tr("Couldn't put back what Ghidra changed in %1").arg(fresh->name()), r.error());
      }
      if (!restored.empty()) {
        fresh->keep_overwritten(restored);
        say(tr("Put back %n value(s) Ghidra changed", nullptr, static_cast<int>(restored.size())));
      }
      if (done) next(fresh);
    };
    if (fresh->loaded()) {
      on();
    } else {
      connect(fresh.get(), &ProgramDocument::ready, this, on, Qt::SingleShotConnection);
    }
  });
}

void AnalysisCommands::watch(const std::shared_ptr<ProgramDocument>& document) {
  ProgramDocument* doc = document.get();
  if (doc->property("analysis_watched").toBool()) return;
  doc->setProperty("analysis_watched", true);
  connect(doc, &ProgramDocument::analysis_progress, this, [this](const QString& message, quint64 value, quint64 maximum) {
    if (status_ == nullptr) return;
    QString text = tr("Analyzing: %1").arg(message);
    if (maximum != 0) text += QLatin1Char(' ') + percent_text(static_cast<double>(value) / static_cast<double>(maximum));
    status_->setText(text);
  });
  std::weak_ptr<ProgramDocument> weak = document;
  connect(doc, &ProgramDocument::analysis_finished, this, [this, weak](const QString& error, bool canceled) {
    if (status_ != nullptr) status_->clear();
    update();
    if (const std::shared_ptr<std::string> said = std::exchange(demangled_, nullptr)) {
      if (!error.isEmpty()) return notify_refusal(&window_, refusal_text(tr("demangle the symbol"), error));
      return say(QString::fromStdString(*said));
    }
    if (const std::shared_ptr<std::string> said = std::exchange(pic_said_, nullptr)) {
      if (!error.isEmpty()) return notify_refusal(&window_, refusal_text(tr("create the switch"), error));
      return say(QString::fromStdString(*said));
    }
    const bool late = std::exchange(late_wanted_, false);
    if (!error.isEmpty()) {
      // A toast with Retry; the run's row in the task list keeps the message.
      if (const std::shared_ptr<ProgramDocument> failed = weak.lock()) {
        notify_failure(&window_, tr("Couldn't finish analyzing %1").arg(failed->name()), plain_cause(error), error,
                       retry_note(this, [this, weak] {
                         if (const std::shared_ptr<ProgramDocument> again = weak.lock()) run(again);
                       }),
                       false);
      }
      return;
    }
    const std::shared_ptr<ProgramDocument> done = weak.lock();
    if (done == nullptr) return;
    const auto finished = [this](const std::shared_ptr<ProgramDocument>& d) { notify(&window_, tr("Finished analyzing %1").arg(d->name()), Tone::Success); };
    if (canceled) return say(tr("Stopped analyzing %1").arg(done->name()));
    if (!late) return finished(done);
    say(tr("Geryon has analyzed %1: now Ghidra does its part").arg(done->name()));
    ghidra(done, false, finished);
  });
}

void AnalysisCommands::overwritten() {
  ProgramTab* tab = window_.editor().current_tab();
  if (tab == nullptr) return;
  const std::shared_ptr<ProgramDocument> document = tab->document();
  Result<std::vector<edit::Overwritten>> values = document->overwritten();
  if (!values || values->empty()) return notify_refusal(&window_, tr("Analysis hasn't replaced anything here"));
  enum Column : int { At, What, Was, Became, By, How, Columns };
  FormDialog box(&window_, QStringLiteral("overwritten"), QSize(880, 460));
  box.setObjectName(QStringLiteral("OverwrittenValues"));
  box.set_title(tr("Values analysis replaced in %1").arg(document->name()));
  box.setWindowTitle(tr("Overwritten Values"));
  box.set_icon("rotate-ccw-clock");
  auto* table = new QTreeWidget(&box);
  table->setObjectName(QStringLiteral("FormTable"));
  table->setHeaderLabels({tr("Address"), tr("What"), tr("Was"), tr("Became"), tr("By"), tr("How")});
  table->setRootIsDecorated(false);
  table->setUniformRowHeights(true);
  table->setAllColumnsShowFocus(true);
  table->setSelectionMode(QAbstractItemView::ExtendedSelection);
  use_row_design(table);
  // The two values share what the others leave, so that both are in sight; one that's cut is whole in its tooltip.
  table->header()->setStretchLastSection(false);
  for (int k = 0; k < Columns; ++k) table->header()->setSectionResizeMode(k, k == Was || k == Became ? QHeaderView::Stretch : QHeaderView::ResizeToContents);
  const auto what = [](const std::string& kind) {
    if (kind == "name") return tr("Name");
    if (kind == "signature") return tr("Signature");
    QString text = QString::fromStdString(kind);
    if (!text.isEmpty()) text[0] = text[0].toUpper();
    return text;
  };
  const auto how = [](const std::string& state) {
    if (state == "kept") return tr("Kept, by the policy");
    if (state == "restored") return tr("Put back after Ghidra");
    if (state == "human") return tr("Replaced yours");
    if (state == "imported") return tr("Replaced the file's");
    if (state == "ai_reviewed") return tr("Replaced the AI's, reviewed");
    if (state == "ai_unreviewed") return tr("Replaced the AI's");
    return QString::fromStdString(state);
  };
  for (const edit::Overwritten& v : *values) {
    auto* row = new QTreeWidgetItem(table, {QString::fromStdString(v.address_text), what(v.kind), QString::fromStdString(v.before), QString::fromStdString(v.after),
                                            QString::fromStdString(v.by), how(v.state)});
    row->setData(At, LookRole, static_cast<int>(CellLook::Address));
    for (const int k : {Was, Became}) {
      row->setData(k, LookRole, static_cast<int>(CellLook::Code));
      row->setToolTip(k, row->text(k));
    }
  }
  box.body()->addWidget(table, 1);
  // A name can be put back, where analysis changed it and it hasn't been already.
  const auto value_of = [&values, table](QTreeWidgetItem* row) -> edit::Overwritten& { return (*values)[static_cast<std::size_t>(table->indexOfTopLevelItem(row))]; };
  const auto can = [value_of](QTreeWidgetItem* row) {
    const edit::Overwritten& v = value_of(row);
    return v.kind == "name" && v.state != "kept" && v.state != "restored";
  };
  QPushButton* revert = box.set_accept(tr("Put back the name"));
  box.cancel_button()->setText(tr("Close"));
  const auto follow = [table, revert, can] {
    const QList<QTreeWidgetItem*> rows = table->selectedItems();
    revert->setEnabled(std::ranges::any_of(rows, can));
    revert->setText(std::ranges::count_if(rows, can) > 1 ? tr("Put back the names") : tr("Put back the name"));
  };
  connect(table, &QTreeWidget::itemSelectionChanged, &box, follow);
  follow();
  // It stays open: another may follow.
  box.set_accept_check([&] {
    for (QTreeWidgetItem* row : table->selectedItems()) {
      if (!can(row)) continue;
      edit::Overwritten& v = value_of(row);
      const auto at = document->listing().find(v.address_text);
      if (!at) continue;
      const auto done = document->edit(tr("Put Back Name"), [&](edit::Editor& e) -> Result<void> {
        auto found = e.find_symbol(*at, v.after);
        if (!found) return std::unexpected(found.error());
        if (!found->has_value()) return fail(Errc::NotFound, "nothing at " + v.address_text + " is called " + v.after + " anymore");
        return e.rename_symbol(**found, v.before, v.before_source);
      });
      if (!done) {
        const QString why = QString::fromStdString(done.error().message);
        notify_failure(&box, tr("Couldn't put back %1").arg(QString::fromStdString(v.before)), plain_cause(why), why);
        continue;
      }
      v.state = "restored";
      row->setText(How, tr("Put back"));
    }
    follow();
    return false;
  });
  box.exec();
}

void AnalysisCommands::analyze_all_open() {
  queue_.clear();
  for (const std::shared_ptr<ProgramDocument>& doc : window_.workspace().open_documents()) {
    if (doc->loaded() && !doc->analyzing()) queue_.push_back(doc);
  }
  next_in_queue();
}

void AnalysisCommands::next_in_queue() {
  while (!queue_.empty()) {
    const std::shared_ptr<ProgramDocument> doc = queue_.front().lock();
    queue_.erase(queue_.begin());
    if (doc == nullptr) continue;
    // The next starts once this one's done: a run at a time, as the host's memory allows.
    auto once = std::make_shared<QMetaObject::Connection>();
    *once = connect(doc.get(), &ProgramDocument::analysis_finished, this, [this, once](const QString&, bool canceled) {
      QObject::disconnect(*once);
      if (canceled) {
        queue_.clear();
        return;
      }
      QMetaObject::invokeMethod(this, [this] { next_in_queue(); }, Qt::QueuedConnection);
    });
    // The native analyzers: Ghidra's would close and open each program again for a job of its own.
    native(doc);
    if (doc->analyzing()) return;
    QObject::disconnect(*once);  // declined or refused: on to the next
  }
}

void AnalysisCommands::native(const std::shared_ptr<ProgramDocument>& document) {
  watch(document);
  if (auto r = document->start_analysis(); !r) {
    notify_error(&window_, tr("Couldn't analyze %1: %2").arg(document->name(), plain_reason(r.error().message)));
    return;
  }
  update();
}

void AnalysisCommands::run(const std::shared_ptr<ProgramDocument>& document) {
  if (!store_.get(keys::analysis_ghidra_gaps)) return native(document);
  // One Analyze: Ghidra's format analyzers, the native ones, then the rest of Ghidra's.
  // Ghidra's analyzers read the saved program: saved first, asked unless the setting says always.
  if (document->unsaved() && !store_.get(keys::analysis_save_before_ghidra)) {
    Ask a;
    a.kind = AskKind::Warning;
    a.title = tr("Save %1 before analyzing?").arg(document->name());
    a.body = tr("Ghidra's analyzers read the saved program: <b>%1</b> is saved, its tabs close and open again, and its undo history is cleared.")
                 .arg(document->name().toHtmlEscaped());
    a.accept = tr("Save and analyze");
    a.tick = tr("Always save before analyzing");
    a.tick_setting = QString::fromLatin1(keys::analysis_save_before_ghidra.name);
    const Answered answered = ask(&window_, a);
    if (!answered.accepted()) return;
    if (answered.ticked && store_.set(keys::analysis_save_before_ghidra.name, true, settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  }
  ghidra(document, true, [this](const std::shared_ptr<ProgramDocument>& opened) {
    late_wanted_ = true;
    native(opened);
  });
}

QStringList known_analyzers() {
  QStringList out;
  for (const auto& [name, works] : named_analyzers()) out << QString::fromUtf8(name.data(), static_cast<qsizetype>(name.size()));
  return out;
}

}  // namespace geryon::ui
