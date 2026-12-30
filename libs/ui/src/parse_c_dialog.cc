#include "geryon/ui/parse_c_dialog.hh"
#include "geryon/ui/drop_down.hh"

#include <QAbstractTextDocumentLayout>
#include <QAbstractButton>
#include <QApplication>
#include <QButtonGroup>
#include <QComboBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QScrollBar>
#include <QTableWidget>
#include <QTextBrowser>
#include <QTextDocument>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>
#include <QUrl>
#include <QVBoxLayout>
#include <algorithm>
#include <cmath>
#include <array>
#include <chrono>
#include <mutex>
#include <set>
#include <tuple>

#include "geryon/base/file.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"
#include "geryon/lang/language.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/ui_settings.hh"

#include "card_frame.hh"
#include "form_split.hh"
#include "icon_label.hh"

namespace geryon::ui {

namespace {

QString q(const std::string& s) { return QString::fromStdString(s); }
std::string s8(const QString& s) { return s.toStdString(); }

/// A profile's row in the list: its index in profiles_.
constexpr int kProfileRole = Qt::UserRole + 1;
/// A list longer than this gets a filter over it.
constexpr int kFilterFrom = 8;

/// Why a typed name won't do for one of the user's profiles, if it won't: a / would make a
/// folder, and a name they have is that profile's. `own` is the profile's own name when it's
/// renamed: left as it is, it's fine, and nothing changes.
QString profile_name_problem(const std::filesystem::path& user_dir, const QString& typed, const std::string& own = {}) {
  const std::string name = s8(typed.trimmed());
  if (name.find('/') != std::string::npos) return QObject::tr("A profile's name can't hold a /");
  if (!own.empty() && name == own) return {};
  if (cparse::unused_profile_name(user_dir, name) != name) return QObject::tr("You have a profile named %1 already").arg(typed.trimmed());
  return {};
}

/// A path list's rows, in order, filtered or not.
QStringList list_items(const QTreeWidget* list) {
  QStringList out;
  for (int i = 0; i < list->topLevelItemCount(); ++i) out << list->topLevelItem(i)->text(0);
  return out;
}

/// How many of a list's rows name something.
int named_rows(const QTreeWidget* list) {
  int n = 0;
  for (const QString& row : list_items(list)) n += row.trimmed().isEmpty() ? 0 : 1;
  return n;
}

/// A row of a profile's paths: edited in place, dragged between rows but never onto one (the
/// list is flat).
QTreeWidgetItem* path_item(const QString& text) {
  auto* item = new QTreeWidgetItem(QStringList{text});
  item->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled | Qt::ItemIsEditable | Qt::ItemIsDragEnabled);
  return item;
}

/// A list's filter shows once the list is long; one that hides is emptied, so it hides no rows.
void filter_if_long(QLineEdit* filter, qsizetype rows) {
  const bool shown = rows > kFilterFrom;
  if (!shown && !filter->text().isEmpty()) filter->clear();
  filter->setVisible(shown);
}

QString kind_plural(const std::string& kind, std::size_t n) {
  const QString k = q(kind);
  if (n == 1) return k;
  if (k.endsWith(QLatin1Char('y'))) return k.chopped(1) + QStringLiteral("ies");
  return k + QStringLiteral("s");
}

/// Where a message's row leads: its file and its line.
constexpr int kFileRole = Qt::UserRole + 1;
constexpr int kLineRole = Qt::UserRole + 2;

/// The messages' list: Enter opens the line a message is about, and isn't Parse's then.
class MessageList final : public QTreeWidget {
 public:
  using QTreeWidget::QTreeWidget;

 protected:
  void keyPressEvent(QKeyEvent* event) override {
    if ((event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) && currentItem() != nullptr) {
      Q_EMIT itemClicked(currentItem(), currentColumn());
      return;
    }
    QTreeWidget::keyPressEvent(event);
  }
};

}  // namespace

/// A parse under way: its Cancel, the progress its thread last reported, and its thread where the
/// dialog runs it (a new archive) rather than the program's document.
struct ParseCDialog::Run {
  std::atomic<bool> cancel{false};
  cparse::ParseMonitor monitor;
  std::thread thread;
  std::mutex mutex;
  cparse::ParseProgress latest;
  bool posted = false;
  std::chrono::steady_clock::time_point started = std::chrono::steady_clock::now();
};

ParseCDialog::ParseCDialog(Context context, QWidget* parent)
    : FormDialog(parent, QStringLiteral("parse_c"), QSize(980, 680)), ctx_(std::move(context)) {
  // It stays open beside the window, not over it: a header a message names opens there to be
  // edited, and Parse Again comes back here. So nothing dims the window behind.
  setModal(false);
  setAttribute(Qt::WA_DeleteOnClose, false);
  build();
  std::optional<cparse::ProfileEntry> last;
  if (ctx_.store != nullptr) {
    const std::string remembered = ctx_.store->get(keys::parser_last_profile);
    const auto colon = remembered.find(':');
    if (colon != std::string::npos) {
      last = cparse::ProfileEntry{remembered.substr(colon + 1), remembered.starts_with("shipped:") ? cparse::ProfileOrigin::Shipped : cparse::ProfileOrigin::User, {}};
    }
    const std::string where = ctx_.store->get(keys::parser_target);
    set_target(where == "file" ? Target::File : where == "project" ? Target::Project : Target::Program);
  }
  reload_profiles(last);
  list_->setFocus();
}

ParseCDialog::~ParseCDialog() {
  if (run_ != nullptr) {
    run_->cancel = true;
    if (ctx_.program != nullptr && ctx_.program->editing_in_background()) ctx_.program->cancel_background();
    if (run_->thread.joinable()) run_->thread.join();
  }
  if (task_ != 0) ctx_.tasks->finish(task_, TaskState::Canceled, tr("The dialog was closed").toStdString());
}

void ParseCDialog::begin_task(const QString& target) {
  if (ctx_.tasks == nullptr) return;
  Task t;
  t.kind = TaskKind::ParseC;
  t.title = tr("Parsing C into %1").arg(target).toStdString();
  t.subject = target.toStdString();
  t.origin = "parse_c";
  t.state = TaskState::Running;
  TaskRegistry::Controls controls;
  controls.cancel = [self = QPointer<ParseCDialog>(this)] {
    if (self != nullptr) self->cancel();
  };
  task_ = ctx_.tasks->add(std::move(t), std::move(controls));
}

void ParseCDialog::build() {
  // Filling the controls isn't an edit.
  loading_ = true;
  save_timer_ = new QTimer(this);
  save_timer_->setSingleShot(true);
  save_timer_->setInterval(400);
  connect(save_timer_, &QTimer::timeout, this, &ParseCDialog::save_now);
  set_icon("file-code");
  set_body_flush(true);

  // The profiles, under their filter, beside the chosen one's parts.
  list_ = new QTreeWidget(this);
  list_->setObjectName(QStringLiteral("FormList"));
  list_->setHeaderHidden(true);
  list_->setRootIsDecorated(false);
  list_->setIndentation(0);
  list_->setFrameShape(QFrame::NoFrame);
  list_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  list_->setSelectionMode(QAbstractItemView::SingleSelection);
  profile_filter_ = form_filter(this, tr("Filter profiles…"), list_);
  pane_ = new QScrollArea(this);
  pane_->setObjectName(QStringLiteral("FormPane"));
  pane_->setWidgetResizable(true);
  pane_->setFrameShape(QFrame::NoFrame);
  pane_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  pane_->viewport()->setAutoFillBackground(false);
  QWidget* details = build_details();
  pane_->setWidget(details);
  details->setAutoFillBackground(false);  // the card shows through, as setWidget would fill it
  form_split(body(), list_, profile_filter_, pane_, 1, 3, 3);
  connect(list_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* item) { choose(item); });

  // Where it goes, under a hairline.
  form_rule(body());
  body()->addWidget(build_destination());

  // What the parse says, once one has started: where it is, then what came of it.
  results_rule_ = new QFrame(this);
  results_rule_->setObjectName(QStringLiteral("FormRule"));
  results_rule_->setFixedHeight(metrics::hairline);
  results_rule_->hide();
  body()->addWidget(results_rule_);
  results_area_ = new QWidget(this);
  auto* lower = new QVBoxLayout(results_area_);
  lower->setContentsMargins(space(Space::XL), space(Space::M), space(Space::XL), space(Space::M));
  lower->setSpacing(space(Space::S));
  auto* run_row = new QHBoxLayout;
  run_row->setSpacing(space(Space::S));
  status_mark_ = new QLabel(results_area_);
  run_row->addWidget(status_mark_, 0, Qt::AlignTop);
  status_ = new QLabel(results_area_);
  status_->setObjectName(QStringLiteral("ParseStatus"));
  status_->setTextFormat(Qt::PlainText);
  status_->setWordWrap(true);
  progress_ = new QProgressBar(results_area_);
  progress_->setObjectName(QStringLiteral("ProgressBar"));
  progress_->setTextVisible(false);
  progress_->hide();
  run_row->addWidget(status_, 2);
  run_row->addWidget(progress_, 1);
  more_ = new QPushButton(tr("Details"), results_area_);
  more_->setObjectName(QStringLiteral("ParseDetails"));
  more_->setProperty("link", true);
  more_->setCursor(Qt::PointingHandCursor);
  run_row->addWidget(more_, 0, Qt::AlignTop);
  lower->addLayout(run_row);
  // The messages, one a row: which file and line, and what's wrong there.
  messages_ = new MessageList(results_area_);
  messages_->setObjectName(QStringLiteral("FormTable"));
  messages_->setHeaderLabels({tr("File"), tr("Line"), tr("Message")});
  messages_->setRootIsDecorated(false);
  messages_->setUniformRowHeights(true);
  messages_->setSelectionMode(QAbstractItemView::SingleSelection);
  messages_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  messages_->header()->setStretchLastSection(true);
  messages_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
  messages_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
  fit_to_rows(messages_, 2, 7, {});
  connect(messages_, &QTreeWidget::itemClicked, this, [this](const QTreeWidgetItem* item) { open_message(item); });
  lower->addWidget(messages_);
  results_ = new QTextBrowser(results_area_);
  results_->setObjectName(QStringLiteral("ParseResults"));
  results_->setOpenLinks(false);
  results_->setFrameShape(QFrame::NoFrame);
  results_->viewport()->setAutoFillBackground(false);
  results_->document()->setDocumentMargin(0);
  // As tall as what it says, up to nine lines.
  connect(results_->document()->documentLayout(), &QAbstractTextDocumentLayout::documentSizeChanged, results_, [this](const QSizeF& size) {
    results_->ensurePolished();
    const int around = results_->height() - results_->contentsRect().height();  // the sheet's padding
    results_->setFixedHeight(around + std::clamp(static_cast<int>(std::ceil(size.height())), fontMetrics().lineSpacing(), 9 * fontMetrics().lineSpacing()));
  });
  connect(more_, &QPushButton::clicked, this, [this] { results_->setVisible(results_->isHidden()); });
  connect(results_, &QTextBrowser::anchorClicked, this, [this](const QUrl& url) {
    if (url.scheme() != QStringLiteral("header") || !ctx_.open_file) return;
    ctx_.open_file(std::filesystem::path(s8(url.path())), url.fragment().toInt());
  });
  lower->addWidget(results_);
  results_area_->hide();
  body()->addWidget(results_area_);

  // The footer: the profile's acts on the left; Close, Cancel parse while one runs, and Parse.
  new_ = add_secondary(tr("New profile…"), false, "plus");
  new_->setToolTip(tr("An empty profile of your own"));
  connect(new_, &QPushButton::clicked, this, &ParseCDialog::new_profile);
  duplicate_ = add_secondary(tr("Duplicate…"), false, "copy");
  duplicate_->setToolTip(tr("A copy of this profile among yours, as it is now"));
  connect(duplicate_, &QPushButton::clicked, this, &ParseCDialog::duplicate_profile);
  rename_ = add_secondary(tr("Rename…"), false, "pencil");
  rename_->setToolTip(tr("A new name for this profile of yours (Ghidra's keep theirs)"));
  connect(rename_, &QPushButton::clicked, this, &ParseCDialog::rename_profile);
  delete_ = add_secondary(tr("Delete profile"), true, "trash");
  delete_->setToolTip(tr("This profile of yours and its path maps, for good (Ghidra's can't be deleted)"));
  connect(delete_, &QPushButton::clicked, this, &ParseCDialog::delete_profile);
  stop_ = add_button(tr("Stop"));
  stop_->setToolTip(tr("Stop the parse: what it parses into stays as it was"));
  stop_->hide();
  connect(stop_, &QPushButton::clicked, this, &ParseCDialog::cancel);
  set_parse_words(tr("Parse"));
  // Parse (and Enter) start the parse and keep the dialog open: what it says comes here.
  set_accept_check([this] {
    (void)start();
    return false;
  });
  loading_ = false;
}

QWidget* ParseCDialog::build_details() {
  auto* page = new QWidget;
  page->setObjectName(QStringLiteral("FormPaneContent"));
  auto* column = new QVBoxLayout(page);
  column->setContentsMargins(body_margins());
  column->setSpacing(space(Space::S));
  profile_title_ = new QLabel(page);
  profile_title_->setObjectName(QStringLiteral("ParseProfileTitle"));
  profile_title_->setTextFormat(Qt::PlainText);
  set_text_role(profile_title_, TextRole::Strong);
  column->addWidget(profile_title_);
  origin_ = new QLabel(page);
  origin_->setObjectName(QStringLiteral("ParseProfileOrigin"));
  origin_->setTextFormat(Qt::PlainText);
  origin_->setWordWrap(true);
  origin_->setProperty("quiet", true);
  column->addWidget(origin_);

  files_ = path_section(page, column, tr("Source files"), tr("Filter source files…"), files_filter_, true);
  files_->setObjectName(QStringLiteral("ParseFiles"));
  files_filter_->setObjectName(QStringLiteral("ParseFilesFilter"));
  fit_to_rows(files_, 2, 8, tr("No source files: add some"));
  includes_ = path_section(page, column, tr("Include paths"), tr("Filter include paths…"), includes_filter_, false);
  includes_->setObjectName(QStringLiteral("ParseIncludes"));
  includes_filter_->setObjectName(QStringLiteral("ParseIncludesFilter"));
  fit_to_rows(includes_, 2, 8, tr("No include paths"));

  // The options, each a row saying what it does.
  column->addSpacing(space(Space::S));
  column->addWidget(form_heading(tr("Options"), page));
  // The segments are set as profiles change, and Ghidra's profiles hold the first.
  QButtonGroup* modes = nullptr;
  mode_control_ = segmented_switch({tr("Ghidra-compatible"), tr("Standards (C17)")}, page, modes);
  mode_control_->setObjectName(QStringLiteral("ParseMode"));
  mode_group_ = modes;
  modes->button(0)->setToolTip(tr("Ghidra's preprocessor and parser, quirks and all: what Ghidra makes of these headers"));
  modes->button(1)->setToolTip(tr("C17 with the GNU and MSVC extensions headers use, layouts as the compiler has them"));
  connect(modes, &QButtonGroup::idClicked, this, [this] {
    if (!loading_) edited();
  });
  column->addWidget(option_row(tr("Parser"), tr("Ghidra's, to make what Ghidra makes of these headers, or C17 as a compiler reads them"), mode_control_, page));
  has_architecture_ = new Switch(page);
  has_architecture_->setObjectName(QStringLiteral("ParseArchitecture"));
  column->addWidget(option_row(tr("Program architecture"), tr("Sizes, alignments and bit-fields as the language and compiler below have them"),
                               has_architecture_, page));
  // Hundreds of languages: a combo that completes what's typed.
  language_ = new QComboBox(page);
  language_->setObjectName(QStringLiteral("ParseLanguage"));
  language_->setEditable(true);
  language_->setInsertPolicy(QComboBox::NoInsert);
  language_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
  language_->setMinimumContentsLength(26);
  new Completions(language_);
  column->addWidget(option_row(tr("Language"), tr("The processor: its family, byte order, size and variant"), language_, page));
  compiler_box_ = new QWidget(page);
  auto* holder = new QHBoxLayout(compiler_box_);
  holder->setContentsMargins(0, 0, 0, 0);
  column->addWidget(option_row(tr("Compiler"), tr("Its compiler spec, whose data organization lays the types out"), compiler_box_, page));
  connect(has_architecture_, &Switch::toggled, this, [this](bool on) {
    language_->setEnabled(on);
    compiler_box_->setEnabled(on);
    edited();
  });
  connect(language_, &QComboBox::currentTextChanged, this, [this](const QString& text) {
    fill_compilers(text, compiler_, false);
    edited();
  });
  fill_languages();
  fill_compilers(language_->currentText(), {}, false);
  column->addWidget(option_row(tr("Defines and arguments"), tr("-DNAME=VALUE, -UNAME, -Ipath: one a line, as the preprocessor takes them"), nullptr, page));
  options_ = new QPlainTextEdit(page);
  options_->setObjectName(QStringLiteral("ParseOptions"));
  if (ctx_.store != nullptr) options_->setFont(code_font(*ctx_.store));
  options_->setPlaceholderText(tr("-DNAME=VALUE"));
  options_->setTabChangesFocus(true);
  options_->setMinimumHeight(options_->fontMetrics().lineSpacing() * 6);
  connect(options_, &QPlainTextEdit::textChanged, this, [this] { edited(); });
  column->addWidget(options_);

  // The path maps: where this machine has what the profile names.
  column->addSpacing(space(Space::S));
  column->addWidget(form_heading(tr("Path maps"), page));
  auto* maps_note = new QLabel(tr("Where this profile's paths are on this machine: a file or include path starting with the first column starts with "
                                  "the second instead. Kept for the profile, a shipped one too, without copying it."),
                               page);
  maps_note->setWordWrap(true);
  maps_note->setProperty("quiet", true);
  column->addWidget(maps_note);
  maps_ = new QTableWidget(0, 2, page);
  maps_->setObjectName(QStringLiteral("ParseMaps"));
  maps_->setHorizontalHeaderLabels({tr("Path in the profile"), tr("Here")});
  maps_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
  maps_->verticalHeader()->hide();
  maps_->setMinimumHeight(maps_->fontMetrics().lineSpacing() * 6);
  column->addWidget(maps_);
  auto* map_buttons = new QHBoxLayout;
  map_buttons->setSpacing(space(Space::S));
  auto* add_map = new QPushButton(tr("Add map"), page);
  auto* choose_map = new QPushButton(tr("Choose…"), page);
  choose_map->setToolTip(tr("Choose the folder the chosen map's path is in here"));
  auto* remove_map = new QPushButton(tr("Remove"), page);
  map_buttons->addWidget(add_map);
  map_buttons->addWidget(choose_map);
  map_buttons->addWidget(remove_map);
  map_buttons->addStretch(1);
  column->addLayout(map_buttons);
  connect(add_map, &QPushButton::clicked, this, [this] {
    const int row = maps_->rowCount();
    maps_->insertRow(row);
    // A path the profile names that isn't there is the likeliest to map.
    const auto miss = missing();
    maps_->setItem(row, 0, new QTableWidgetItem(miss.empty() ? QString() : q(miss.front().given)));
    maps_->setItem(row, 1, new QTableWidgetItem());
    maps_->editItem(maps_->item(row, miss.empty() ? 0 : 1));
  });
  connect(choose_map, &QPushButton::clicked, this, [this] {
    const int row = maps_->currentRow();
    if (row < 0) return;
    const QString dir = QFileDialog::getExistingDirectory(this, tr("Choose where it is here"));
    if (dir.isEmpty()) return;
    maps_->setItem(row, 1, new QTableWidgetItem(dir));
    maps_edited();
  });
  connect(remove_map, &QPushButton::clicked, this, [this] {
    if (maps_->currentRow() >= 0) maps_->removeRow(maps_->currentRow());
    maps_edited();
  });
  connect(maps_, &QTableWidget::itemChanged, this, [this] { maps_edited(); });

  column->addStretch(1);
  auto* clear = new QPushButton(tr("Clear this profile"), page);
  clear->setObjectName(QStringLiteral("ParseClear"));
  clear->setProperty("link", true);
  clear->setCursor(Qt::PointingHandCursor);
  clear->setToolTip(tr("Its files, include paths, options and path maps emptied (one of Ghidra's is copied first)"));
  connect(clear, &QPushButton::clicked, this, [this] {
    const cparse::ParserProfile before = edited_profile();
    const auto maps = table_maps();
    clear_profile();
    if (!current_) return;
    Note back;
    back.undo = [self = QPointer<ParseCDialog>(this), before, maps, name = current_->name] {
      if (self == nullptr || !self->current_ || self->current_->name != name) return;
      self->extras_.maps = maps;
      (void)cparse::save_profile(self->current_->file, before);
      (void)cparse::save_extras(cparse::extras_file(self->ctx_.user_dir, *self->current_), self->extras_);
      self->show_profile();
    };
    notify(this, tr("Cleared %1").arg(q(current_->name)), Tone::Neutral, std::move(back));
  });
  column->addWidget(clear, 0, Qt::AlignLeft);
  return page;
}

QTreeWidget* ParseCDialog::path_section(QWidget* page, QVBoxLayout* column, const QString& heading, const QString& filter_words, QLineEdit*& filter,
                                        bool files) {
  column->addSpacing(space(Space::S));
  column->addWidget(form_heading(heading, page));
  auto* list = new QTreeWidget(page);
  list->setHeaderHidden(true);
  list->setRootIsDecorated(false);
  list->setIndentation(0);
  list->setUniformRowHeights(true);
  list->setAlternatingRowColors(true);
  list->setDragDropMode(QAbstractItemView::InternalMove);
  list->setDefaultDropAction(Qt::MoveAction);
  list->setSelectionMode(QAbstractItemView::ExtendedSelection);
  list->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed);
  filter = form_filter(page, filter_words, list);
  filter->hide();
  column->addWidget(filter);
  column->addWidget(list);

  auto* buttons = new QHBoxLayout;
  buttons->setSpacing(space(Space::S));
  if (files) {
    auto* add = new QPushButton(tr("Add files…"), page);
    buttons->addWidget(add);
    connect(add, &QPushButton::clicked, this, [this, list] {
      const QStringList chosen = QFileDialog::getOpenFileNames(this, tr("Choose header files"), {}, tr("Headers (*.h *.hpp *.hh *.inc);;All files (*)"));
      if (chosen.isEmpty()) return;
      for (const QString& f : chosen) list->addTopLevelItem(path_item(f));
      edited();
    });
  }
  auto* folder = new QPushButton(files ? tr("Add folder…") : tr("Add path…"), page);
  buttons->addWidget(folder);
  connect(folder, &QPushButton::clicked, this, [this, list] {
    const QString dir = QFileDialog::getExistingDirectory(this, tr("Choose a folder"));
    if (dir.isEmpty()) return;
    list->addTopLevelItem(path_item(dir));
    edited();
  });
  auto* remove = new QPushButton(tr("Remove"), page);
  buttons->addWidget(remove);
  connect(remove, &QPushButton::clicked, this, [this, list] {
    const QList<QTreeWidgetItem*> chosen = list->selectedItems();
    if (chosen.isEmpty()) return;
    QStringList before;
    for (int i = 0; i < list->topLevelItemCount(); ++i) before << list->topLevelItem(i)->text(0);
    const auto gone = chosen.size();
    for (QTreeWidgetItem* item : chosen) delete item;
    edited();
    Note back;
    back.undo = [self = QPointer<ParseCDialog>(this), list = QPointer<QTreeWidget>(list), before, name = current_ ? current_->name : std::string()] {
      if (self == nullptr || list == nullptr || !self->current_ || self->current_->name != name) return;
      list->clear();
      for (const QString& path : before) list->addTopLevelItem(path_item(path));
      self->edited();
    };
    notify(this, tr("Removed %n path(s)", nullptr, static_cast<int>(gone)), Tone::Neutral, std::move(back));
  });
  buttons->addStretch(1);
  std::array<QPushButton*, 2> moves{};
  for (const auto& [label, glyph, delta] : {std::tuple{tr("Up"), "arrow-up", -1}, std::tuple{tr("Down"), "arrow-down", 1}}) {
    auto* move = new QPushButton(icon(glyph, "ui.status_text"), label, page);
    buttons->addWidget(move);
    moves[delta < 0 ? 0 : 1] = move;
    connect(move, &QPushButton::clicked, this, [this, list, d = delta] {
      QTreeWidgetItem* item = list->currentItem();
      const int row = item != nullptr ? list->indexOfTopLevelItem(item) : -1;
      const int to = row + d;
      if (row < 0 || to < 0 || to >= list->topLevelItemCount()) return;
      list->takeTopLevelItem(row);
      list->insertTopLevelItem(to, item);
      list->setCurrentItem(item);
      edited();
    });
  }
  column->addLayout(buttons);
  // The buttons are for what's chosen: a row to take out, or one with a row to change places with.
  const auto follow = [list, remove, moves] {
    QTreeWidgetItem* item = list->currentItem();
    const int row = item != nullptr && item->isSelected() ? list->indexOfTopLevelItem(item) : -1;
    remove->setEnabled(!list->selectedItems().isEmpty());
    moves[0]->setEnabled(row > 0);
    moves[1]->setEnabled(row >= 0 && row + 1 < list->topLevelItemCount());
  };
  connect(list, &QTreeWidget::itemSelectionChanged, this, follow);
  follow();
  // Dragged rows and rows edited in place are edits once the change is whole.
  connect(list->model(), &QAbstractItemModel::rowsInserted, this, [this] { list_edited(); });
  connect(list->model(), &QAbstractItemModel::rowsRemoved, this, [this] { list_edited(); });
  connect(list->model(), &QAbstractItemModel::rowsMoved, this, [this] { list_edited(); });
  connect(list, &QTreeWidget::itemChanged, this, [this] { list_edited(); });
  return list;
}

QWidget* ParseCDialog::build_destination() {
  auto* strip = new QWidget(this);
  strip->setObjectName(QStringLiteral("ParseDestination"));
  auto* rows = new QVBoxLayout(strip);
  rows->setContentsMargins(space(Space::XL), space(Space::M), space(Space::XL), space(Space::M));
  QFormLayout* form = form_rows(rows);
  auto* where = new QWidget(strip);
  auto* line = new QHBoxLayout(where);
  line->setContentsMargins(0, 0, 0, 0);
  line->setSpacing(space(Space::M));
  // Its segments are turned off one by one where there's no program or project to parse into.
  QButtonGroup* targets = nullptr;
  QWidget* choice = segmented_switch({tr("Program"), tr("Archive file"), tr("Project archive")}, where, targets);
  choice->setObjectName(QStringLiteral("ParseTarget"));
  targets_ = targets;
  targets->button(1)->setToolTip(tr("A new data type archive file (.gdt), written once the parse has made types"));
  targets->button(2)->setToolTip(tr("A new data type archive in the project"));
  connect(targets, &QButtonGroup::idClicked, this, [this] { update_state(); });
  line->addWidget(choice);
  program_note_ = new QLabel(where);
  program_note_->setObjectName(QStringLiteral("ParseProgram"));
  program_note_->setTextFormat(Qt::PlainText);
  program_note_->setProperty("quiet", true);
  line->addWidget(program_note_, 1);
  file_path_ = new QLineEdit(where);
  file_path_->setObjectName(QStringLiteral("ParseFilePath"));
  file_path_->setPlaceholderText(tr("/path/to/new.gdt"));
  file_box_ = path_control(file_path_, PathKind::SaveNew, tr("Data type archives (*.gdt)"));
  // A file chosen without its extension gets one: a parse writes a .gdt.
  if (auto* choose = file_box_->findChild<QPushButton*>(QStringLiteral("PathChoose"))) {
    auto before = std::make_shared<QString>();
    connect(choose, &QPushButton::pressed, this, [this, before] { *before = file_path_->text(); });
    connect(choose, &QPushButton::clicked, this, [this, before] {
      const QString file = file_path_->text();
      if (file != *before && !file.isEmpty() && !file.endsWith(QStringLiteral(".gdt"))) file_path_->setText(file + QStringLiteral(".gdt"));
    });
  }
  line->addWidget(file_box_, 1);
  project_path_ = new QLineEdit(where);
  project_path_->setObjectName(QStringLiteral("ParseProjectPath"));
  project_path_->setPlaceholderText(tr("/folder/name in the project"));
  line->addWidget(project_path_, 1);
  connect(file_path_, &QLineEdit::textChanged, this, [this] { update_state(); });
  connect(project_path_, &QLineEdit::textChanged, this, [this] { update_state(); });
  form->addRow(tr("Parse into"), where);
  return strip;
}

void ParseCDialog::fill_languages() {
  language_->clear();
  if (ctx_.languages == nullptr) return;
  std::vector<std::string> ids;
  for (const lang::LanguageDescription& d : ctx_.languages->all()) {
    if (!d.deprecated) ids.push_back(d.id);
  }
  std::ranges::sort(ids);
  for (const std::string& id : ids) language_->addItem(q(id));
}

void ParseCDialog::fill_compilers(const QString& language, const QString& keep, bool add_missing) {
  compilers_.clear();
  if (ctx_.languages != nullptr) {
    if (const lang::LanguageDescription* d = ctx_.languages->find(s8(language))) {
      for (const lang::CompilerSpecRef& c : d->compiler_specs) compilers_ << q(c.id);
    }
  }
  if (add_missing && !keep.isEmpty() && !compilers_.contains(keep)) compilers_ << keep;
  compiler_ = compilers_.contains(keep) ? keep : compilers_.value(0);
  // Made again for each language: a few specs are segments, more a combo. The old one goes once
  // its own signal (a choice that led here) has returned.
  QWidget* fresh = choice_control(compilers_, static_cast<int>(compilers_.indexOf(compiler_)), compiler_box_, [this, ids = compilers_](int i) {
    if (i < 0 || i >= ids.size()) return;
    compiler_ = ids.at(i);
    edited();
  });
  fresh->setObjectName(QStringLiteral("ParseCompiler"));
  if (compiler_control_ != nullptr) {
    compiler_control_->hide();
    compiler_control_->deleteLater();
  }
  compiler_box_->layout()->addWidget(fresh);
  compiler_control_ = fresh;
}

void ParseCDialog::reload_profiles(const std::optional<cparse::ProfileEntry>& select_after) {
  profiles_ = cparse::list_profiles(ctx_.shipped_dir, ctx_.user_dir);
  const bool quiet = std::exchange(loading_, true);
  profile_filter_->clear();
  list_->clear();
  // A heading is a row of its own above its profiles, not their parent: rows under a disabled
  // row are disabled too, drawn dim and never made current. Disabled, the keys pass it by; its
  // words are its widget's to draw, so while the filter has words it hides.
  const auto heading = [this](const QString& text) {
    auto* item = new QTreeWidgetItem(list_);
    item->setFlags(Qt::NoItemFlags);
    auto* holder = new QWidget(list_);
    auto* line = new QHBoxLayout(holder);
    line->setContentsMargins(split_row_pad(), space(Space::M), space(Space::S), space(Space::XS));
    line->addWidget(form_heading(text, holder));
    list_->setItemWidget(item, 0, holder);
    item->setSizeHint(0, QSize(0, holder->sizeHint().height()));
  };
  bool shipped_heading = false;
  bool mine_heading = false;
  QTreeWidgetItem* chosen = nullptr;
  QTreeWidgetItem* first = nullptr;
  for (std::size_t i = 0; i < profiles_.size(); ++i) {
    const cparse::ProfileEntry& p = profiles_[i];
    const bool is_shipped = p.origin == cparse::ProfileOrigin::Shipped;
    if (is_shipped && !std::exchange(shipped_heading, true)) heading(tr("Ghidra's, read-only"));
    if (!is_shipped && !std::exchange(mine_heading, true)) heading(tr("Yours"));
    auto* item = new QTreeWidgetItem(list_, QStringList{q(p.name)});
    item->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled);
    item->setData(0, kProfileRole, static_cast<qulonglong>(i));
    item->setToolTip(0, q(p.file.string()));
    if (first == nullptr) first = item;
    if (select_after && select_after->name == p.name && select_after->origin == p.origin) chosen = item;
  }
  if (profiles_.empty()) {
    auto* none = new QTreeWidgetItem(list_, QStringList{tr("No profiles yet: New profile makes one")});
    none->setFlags(Qt::ItemIsEnabled);
  }
  QTreeWidgetItem* pick = chosen != nullptr ? chosen : first;
  if (pick != nullptr) {
    list_->setCurrentItem(pick);
    current_ = profiles_.at(pick->data(0, kProfileRole).toULongLong());
  } else {
    current_.reset();
  }
  filter_if_long(profile_filter_, static_cast<qsizetype>(profiles_.size()));
  loading_ = quiet;
  show_profile();
}

void ParseCDialog::choose(QTreeWidgetItem* item) {
  if (loading_ || item == nullptr) return;
  const QVariant v = item->data(0, kProfileRole);
  if (!v.isValid()) return;
  save_now();
  current_ = profiles_.at(v.toULongLong());
  show_profile();
}

bool ParseCDialog::select(const std::string& name, cparse::ProfileOrigin origin) {
  for (QTreeWidgetItemIterator it(list_); *it != nullptr; ++it) {
    const QVariant v = (*it)->data(0, kProfileRole);
    if (!v.isValid()) continue;
    const cparse::ProfileEntry p = profiles_.at(v.toULongLong());
    if (p.name != name || p.origin != origin) continue;
    save_now();
    const bool quiet = std::exchange(loading_, true);
    list_->setCurrentItem(*it);
    loading_ = quiet;
    current_ = p;
    show_profile();
    return true;
  }
  return false;
}

void ParseCDialog::show_profile() {
  if (keep_form_) return;
  const bool quiet = std::exchange(loading_, true);
  // The controls are filled from the profile as it's stored: an edit still waiting is moot.
  edit_queued_ = false;
  files_filter_->clear();
  includes_filter_->clear();
  files_->clear();
  includes_->clear();
  options_->clear();
  maps_->setRowCount(0);
  extras_ = {};
  cparse::ParserProfile p;
  QString why;
  if (current_) {
    auto loaded = cparse::load_profile(current_->file);
    if (loaded) {
      p = std::move(*loaded);
    } else {
      why = q(loaded.error().message);
    }
    auto extras = cparse::load_extras(cparse::extras_file(ctx_.user_dir, *current_));
    if (extras) {
      extras_ = std::move(*extras);
    } else {
      why = q(extras.error().message);
    }
  }
  for (const auto& f : p.files) files_->addTopLevelItem(path_item(q(f)));
  for (const auto& i : p.include_paths) includes_->addTopLevelItem(path_item(q(i)));
  options_->setPlainText(q(p.options));
  for (const cparse::PathMap& m : extras_.maps) {
    const int row = maps_->rowCount();
    maps_->insertRow(row);
    maps_->setItem(row, 0, new QTableWidgetItem(q(m.from)));
    maps_->setItem(row, 1, new QTableWidgetItem(q(m.to)));
  }
  has_architecture_->setChecked(p.language.has_value());
  language_->setEnabled(p.language.has_value());
  compiler_box_->setEnabled(p.language.has_value());
  if (p.language) {
    const QString language = q(*p.language);
    const QString compiler = p.compiler ? q(*p.compiler) : QString();
    compiler_ = compiler;
    if (language_->findText(language) < 0) language_->addItem(language);
    language_->setCurrentText(language);
    // The profile's compiler is kept as it is, one the language doesn't list too.
    fill_compilers(language, compiler, true);
  }
  const std::string named = ctx_.store != nullptr ? std::string(ctx_.store->get(keys::parser_mode)) : std::string();
  const cparse::ParseMode fallback = cparse::mode_named(named).value_or(cparse::ParseMode::Standard);
  const cparse::ParseMode m = current_ ? cparse::profile_mode(*current_, extras_, fallback) : fallback;
  mode_group_->button(m == cparse::ParseMode::Ghidra ? 0 : 1)->setChecked(true);
  profile_title_->setText(current_ ? q(current_->name) : tr("No profile"));
  QString note;
  if (!why.isEmpty()) {
    note = tr("Can't read this profile: %1").arg(why);
  } else if (current_ && current_->origin == cparse::ProfileOrigin::Shipped) {
    note = tr("One of Ghidra's profiles, read-only: your first change to it makes a copy among your profiles. Its path maps are kept without one.");
  } else if (current_) {
    note = tr("Yours, in %1: changes are kept as you make them.").arg(q(current_->file.string()));
  }
  origin_->setText(note);
  loading_ = quiet;
  // From its top, wherever the last one was looked at.
  pane_->verticalScrollBar()->setValue(0);
  update_missing();
  update_state();
}

cparse::ParserProfile ParseCDialog::edited_profile() const {
  cparse::ParserProfile p;
  for (const QString& f : list_items(files_)) {
    if (!f.trimmed().isEmpty()) p.files.push_back(s8(f.trimmed()));
  }
  for (const QString& i : list_items(includes_)) {
    if (!i.trimmed().isEmpty()) p.include_paths.push_back(s8(i.trimmed()));
  }
  // As ParseDialog reads them back: each line trimmed and ended by a newline, blank ones dropped.
  for (const QString& line : options_->toPlainText().split(QLatin1Char('\n'))) {
    if (!line.trimmed().isEmpty()) p.options += s8(line.trimmed()) + "\n";
  }
  if (has_architecture_->isChecked() && !language_->currentText().isEmpty()) {
    p.language = s8(language_->currentText());
    if (!compiler_.isEmpty()) p.compiler = s8(compiler_);
  }
  return p;
}

std::vector<cparse::PathMap> ParseCDialog::table_maps() const {
  std::vector<cparse::PathMap> out;
  for (int row = 0; row < maps_->rowCount(); ++row) {
    const QTableWidgetItem* from = maps_->item(row, 0);
    const QTableWidgetItem* to = maps_->item(row, 1);
    if (from == nullptr || from->text().isEmpty()) continue;
    out.push_back({s8(from->text()), to != nullptr ? s8(to->text()) : std::string()});
  }
  return out;
}

cparse::ParseMode ParseCDialog::mode() const { return mode_group_->checkedId() == 1 ? cparse::ParseMode::Standard : cparse::ParseMode::Ghidra; }

cparse::ParseJob ParseCDialog::job() const {
  cparse::ParseJob job;
  job.profile = edited_profile();
  job.maps = table_maps();
  job.mode = mode();
  // Java's user.dir: where #include "x" looks first. The profile's own folder for one of the
  // user's, the output's for the rest.
  job.working_dir = ctx_.output_dir.empty() ? std::filesystem::current_path() : ctx_.output_dir;
  if (ctx_.store != nullptr) {
    // The standards mode's settings.
    const settings::Store& st = *ctx_.store;
    cparse::StandardSettings& s = job.standard;
    s.predefined = st.get(keys::parser_predefined);
    s.sizes = st.get(keys::parser_sizes);
    s.error_limit = static_cast<int>(st.get(keys::parser_error_limit));
    s.apply_with_errors = st.get(keys::parser_apply_with_errors);
    s.compiler_layouts = st.get(keys::parser_compiler_layouts);
    s.categories_by_header = st.get(keys::parser_categories);
    s.functions_category = st.get(keys::parser_functions_category);
    s.defines = st.get(keys::parser_defines);
    s.name_function_objects = st.get(keys::parser_name_function_objects);
    s.rename_typedef_enums = st.get(keys::parser_rename_typedef_enums);
    s.write_output = st.get(keys::parser_write_output);
    s.includes_case = st.get(keys::parser_includes_case);
  }
  return job;
}

std::vector<cparse::MissingPath> ParseCDialog::missing() const { return cparse::missing_paths(job()); }

void ParseCDialog::edited() {
  // An edit made now takes in any a path list was still waiting to make.
  edit_queued_ = false;
  if (loading_ || running_) return;
  if (current_ && current_->origin == cparse::ProfileOrigin::Shipped) {
    // The first edit of a shipped profile: a copy of it becomes the one being edited.
    const cparse::ProfileEntry shipped = *current_;
    auto copy = cparse::copy_to_user(shipped, ctx_.user_dir);
    if (!copy) {
      origin_->setText(tr("Can't copy %1 to your profiles: %2").arg(q(shipped.name), q(copy.error().message)));
      return;
    }
    const cparse::ParserProfile now = edited_profile();
    const auto maps = table_maps();
    const cparse::ParseMode m = mode();
    current_ = *copy;
    extras_.maps = maps;
    extras_.mode = m;
    (void)cparse::save_profile(current_->file, now);
    (void)cparse::save_extras(cparse::extras_file(ctx_.user_dir, *current_), extras_);
    // The list has the copy; the form stays as it's being typed in.
    keep_form_ = true;
    reload_profiles(current_);
    keep_form_ = false;
    update_missing();
    update_state();
    origin_->setText(tr("Copied Ghidra's %1 to your profiles as %2: your changes go there.").arg(q(shipped.name), q(current_->name)));
    return;
  }
  save_timer_->start();
  update_missing();
  update_state();
}

void ParseCDialog::list_edited() {
  if (loading_ || running_ || edit_queued_) return;
  edit_queued_ = true;
  QMetaObject::invokeMethod(
      this,
      [this] {
        // Taken in already by an edit made since, or dropped with the profile it was for.
        if (std::exchange(edit_queued_, false)) edited();
      },
      Qt::QueuedConnection);
}

void ParseCDialog::maps_edited() {
  if (loading_ || running_) return;
  extras_.maps = table_maps();
  if (current_) (void)cparse::save_extras(cparse::extras_file(ctx_.user_dir, *current_), extras_);
  update_missing();
  update_state();
}

void ParseCDialog::save_now() {
  save_timer_->stop();
  if (loading_ || !current_ || current_->origin != cparse::ProfileOrigin::User) return;
  if (auto r = cparse::save_profile(current_->file, edited_profile()); !r) origin_->setText(tr("Can't save %1: %2").arg(q(current_->name), q(r.error().message)));
  extras_.maps = table_maps();
  extras_.mode = mode();
  (void)cparse::save_extras(cparse::extras_file(ctx_.user_dir, *current_), extras_);
}

void ParseCDialog::update_missing() {
  // Parse reads Parse anyway while some of the profile's paths aren't there; update_state() says so.
  missing_.clear();
  if (ctx_.store != nullptr && !ctx_.store->get(keys::parser_check_paths)) {
    set_parse_words(tr("Parse"));
    return;
  }
  const auto miss = missing();
  set_parse_words(miss.empty() ? tr("Parse") : tr("Parse anyway"));
  // Each list's rows that aren't there are marked: a change of color, not an edit.
  std::set<std::string> gone;
  for (const auto& m : miss) gone.insert(m.given);
  const bool quiet = std::exchange(loading_, true);
  auto* themes = ThemeManager::instance();
  const QColor themed = themes != nullptr ? themes->color("ui.warning") : QColor();
  const QColor warning = themed.isValid() ? themed : palette().color(QPalette::Highlight);
  for (QTreeWidget* list : {files_, includes_}) {
    for (int i = 0; i < list->topLevelItemCount(); ++i) {
      QTreeWidgetItem* item = list->topLevelItem(i);
      const bool absent = gone.contains(s8(item->text(0).trimmed()));
      item->setForeground(0, absent ? QBrush(warning) : QBrush());
      item->setToolTip(0, absent ? tr("Not there, even mapped: add a path map, or an include path that holds it") : QString());
    }
  }
  loading_ = quiet;
  for (const auto& m : miss) missing_ << q(m.mapped);
}

ParseCDialog::Target ParseCDialog::target() const {
  switch (targets_->checkedId()) {
    case 1: return Target::File;
    case 2: return Target::Project;
    default: return Target::Program;
  }
}

bool ParseCDialog::have_program() const { return ctx_.program != nullptr && ctx_.program->loaded() && ctx_.program->read_only_reason().isEmpty(); }

void ParseCDialog::set_target(Target target, const QString& where) {
  targets_->button(target == Target::File ? 1 : target == Target::Project ? 2 : 0)->setChecked(true);
  if (target == Target::File && !where.isEmpty()) file_path_->setText(where);
  if (target == Target::Project && !where.isEmpty()) project_path_->setText(where);
  update_state();
}

QString ParseCDialog::destination() const {
  switch (target()) {
    case Target::Program: return have_program() ? ctx_.program->name() : tr("the open program");
    case Target::File: {
      const QString file = file_path_->text().trimmed();
      return file.isEmpty() ? tr("a new archive file") : QFileInfo(file).fileName();
    }
    case Target::Project: {
      const QString path = project_path_->text().trimmed();
      return path.startsWith(QLatin1Char('/')) && path.size() > 1 ? path : tr("a new project archive");
    }
  }
  return {};
}

void ParseCDialog::update_state() {
  const bool program = have_program();
  const QString program_says = program ? tr("%1, as one step of undo").arg(ctx_.program->name()) : tr("No program is open that can be changed");
  targets_->button(0)->setEnabled(program && !running_);
  targets_->button(0)->setToolTip(program_says);
  targets_->button(1)->setEnabled(!running_);
  targets_->button(2)->setEnabled(ctx_.project != nullptr && !running_);
  const Target where = target();
  program_note_->setText(program_says);
  program_note_->setVisible(where == Target::Program);
  file_box_->setVisible(where == Target::File);
  project_path_->setVisible(where == Target::Project);
  file_box_->setEnabled(!running_);
  project_path_->setEnabled(!running_);
  const bool shipped = current_ && current_->origin == cparse::ProfileOrigin::Shipped;
  const bool mine = current_ && current_->origin == cparse::ProfileOrigin::User;
  mode_control_->setEnabled(!shipped);
  mode_control_->setToolTip(shipped ? tr("Ghidra's profiles parse as Ghidra does: a copy of yours can parse as C17") : QString());
  const bool sources = named_rows(files_) > 0;
  bool ready = current_.has_value() && sources && !running_;
  switch (where) {
    case Target::Program: ready = ready && program; break;
    case Target::File: ready = ready && file_path_->text().endsWith(QStringLiteral(".gdt")); break;
    case Target::Project: ready = ready && ctx_.project != nullptr && project_path_->text().startsWith(QLatin1Char('/')); break;
  }
  // What Parse waits for, said beside it.
  QString waits;
  if (current_ && !running_) {
    const QString file = file_path_->text().trimmed();
    if (where == Target::Program && !program) waits = tr("No program is open that can be changed");
    if (where == Target::File && file.isEmpty()) waits = tr("Choose where the archive goes");
    if (where == Target::File && !file.isEmpty() && !file.endsWith(QStringLiteral(".gdt"))) waits = tr("The file's name ends in .gdt");
    if (where == Target::File && file.endsWith(QStringLiteral(".gdt")) && QFileInfo::exists(file)) waits = tr("%1 is there already: choose another name").arg(QFileInfo(file).fileName());
    if (where == Target::Project && !project_path_->text().startsWith(QLatin1Char('/'))) waits = tr("A path in the project starts with /");
  }
  if (!waits.isEmpty()) {
    set_check(waits);
  } else if (current_ && !sources && !running_) {
    set_waiting(tr("Add a source file to parse"));
  } else if (!missing_.isEmpty() && !running_) {
    // Parse goes on without them: said, with the way to put it right.
    set_check(missing_.size() == 1 ? tr("1 of its paths isn't on this machine") : tr("%L1 of its paths aren't on this machine").arg(missing_.size()), false);
    constexpr qsizetype kNamed = 8;
    set_check_tip(missing_.mid(0, kNamed).join(QLatin1Char('\n')) + (missing_.size() > kNamed ? QStringLiteral("\n…") : QString()));
    set_check_act(tr("Set path maps…"), [this] {
      pane_->ensureWidgetVisible(maps_);
      maps_->setFocus();
    });
  } else {
    set_check({});
  }
  if (accept_button() != nullptr) accept_button()->setEnabled(ready && waits.isEmpty());
  stop_->setVisible(running_);
  // While a parse runs the profile stays as it went in: its edits would wait for it.
  list_->setEnabled(!running_);
  profile_filter_->setEnabled(!running_);
  if (QWidget* details = pane_->widget()) details->setEnabled(!running_);
  new_->setEnabled(!running_);
  duplicate_->setEnabled(current_.has_value() && !running_);
  rename_->setEnabled(mine && !running_);
  delete_->setEnabled(mine && !running_);
  filter_if_long(files_filter_, files_->topLevelItemCount());
  filter_if_long(includes_filter_, includes_->topLevelItemCount());
  update_header();
}

void ParseCDialog::update_header() {
  const int files = named_rows(files_);
  const int includes = named_rows(includes_);
  const QString into = destination();
  set_title(files == 0   ? tr("Parse C files into %1").arg(into)
            : files == 1 ? tr("Parse 1 C file into %1").arg(into)
                         : tr("Parse %L1 C files into %2").arg(files).arg(into));
  if (!current_) {
    set_state(tr("No profile: New profile makes one"));
    return;
  }
  QStringList parts;
  parts << (current_->origin == cparse::ProfileOrigin::Shipped ? tr("%1 (Ghidra's)").arg(q(current_->name)) : q(current_->name));
  const QString file_count = files == 1 ? tr("1 source file") : tr("%L1 source files").arg(files);
  const QString include_count = includes == 1 ? tr("1 include path") : tr("%L1 include paths").arg(includes);
  parts << tr("%1, %2").arg(file_count, include_count);
  const QString language = language_->currentText();
  if (!has_architecture_->isChecked() || language.isEmpty()) {
    parts << tr("no architecture");
  } else {
    parts << (compiler_.isEmpty() ? language : tr("%1 (%2)").arg(language, compiler_));
  }
  set_state(parts.join(QStringLiteral(" · ")));
}

void ParseCDialog::set_parse_words(const QString& words) {
  if (accept_button() != nullptr && accept_button()->text() == words) return;
  set_accept(words);
  cancel_button()->setText(tr("Close"));
}

void ParseCDialog::clear_profile() {
  // The lists emptied quietly: the options' change below is the edit, and the one after.
  const bool quiet = std::exchange(loading_, true);
  files_->clear();
  includes_->clear();
  maps_->setRowCount(0);
  loading_ = quiet;
  options_->clear();  // textChanged: edited(), which keeps it
  edited();
}

void ParseCDialog::new_profile() {
  Prompt p;
  p.title = tr("Name the new parser profile?");
  p.accept = tr("Create profile");
  p.hint = tr("It starts empty, and is kept with your own.");
  p.check = [this](const QString& typed) { return profile_name_problem(ctx_.user_dir, typed); };
  const std::optional<QString> typed = prompt(this, p);
  if (!typed) return;
  save_now();
  cparse::ProfileEntry mine{cparse::unused_profile_name(ctx_.user_dir, s8(typed->trimmed())), cparse::ProfileOrigin::User, {}};
  mine.file = ctx_.user_dir / (mine.name + ".prf");
  if (auto r = cparse::save_profile(mine.file, {}); !r) {
    notify_error(this, tr("Couldn't create the profile %1").arg(q(mine.name)), q(r.error().message));
    return;
  }
  reload_profiles(mine);
}

void ParseCDialog::duplicate_profile() {
  if (!current_) return;
  save_now();
  const QString original = q(current_->name);
  Prompt p;
  p.title = tr("Duplicate the profile %1?").arg(original);
  p.value = q(cparse::unused_profile_name(ctx_.user_dir, current_->name));
  p.accept = tr("Duplicate");
  p.hint = tr("The copy is yours to change; %1 stays as it is.").arg(original);
  p.check = [this](const QString& typed) { return profile_name_problem(ctx_.user_dir, typed); };
  const std::optional<QString> typed = prompt(this, p);
  if (!typed) return;
  cparse::ProfileEntry mine{cparse::unused_profile_name(ctx_.user_dir, s8(typed->trimmed())), cparse::ProfileOrigin::User, {}};
  mine.file = ctx_.user_dir / (mine.name + ".prf");
  cparse::ProfileExtras extras = extras_;
  extras.maps = table_maps();
  extras.mode = mode();
  if (auto r = cparse::save_profile(mine.file, edited_profile()); !r) {
    notify_error(this, tr("Couldn't duplicate the profile %1").arg(original), q(r.error().message));
    return;
  }
  (void)cparse::save_extras(cparse::extras_file(ctx_.user_dir, mine), extras);
  reload_profiles(mine);
}

void ParseCDialog::rename_profile() {
  if (!current_ || current_->origin != cparse::ProfileOrigin::User) return;
  save_now();
  const std::string own = current_->name;
  Prompt p;
  p.title = tr("Rename the profile %1?").arg(q(own));
  p.value = q(own);
  p.accept = tr("Rename");
  p.hint = tr("Its file is renamed with it.");
  p.check = [this, own](const QString& typed) { return profile_name_problem(ctx_.user_dir, typed, own); };
  const std::optional<QString> typed = prompt(this, p);
  if (!typed || s8(typed->trimmed()) == own) return;
  auto renamed = cparse::rename_user_profile(ctx_.user_dir, *current_, s8(typed->trimmed()));
  if (!renamed) {
    notify_error(this, tr("Couldn't rename the profile %1").arg(q(own)), q(renamed.error().message));
    return;
  }
  reload_profiles(*renamed);
}

void ParseCDialog::delete_profile() {
  if (!current_ || current_->origin != cparse::ProfileOrigin::User) return;
  const QString name = q(current_->name);
  Ask a;
  a.kind = AskKind::Destructive;
  a.title = tr("Delete the profile %1?").arg(name);
  a.body = tr("Its files, include paths, options and path maps go with it. Undo can't bring it back.");
  a.accept = tr("Delete profile");
  if (!ask(this, a).accepted()) return;
  save_timer_->stop();
  if (auto r = cparse::delete_user_profile(ctx_.user_dir, *current_); !r) {
    notify_error(this, tr("Couldn't delete the profile %1").arg(name), q(r.error().message));
    return;
  }
  reload_profiles(std::nullopt);
}

void ParseCDialog::set_options(const QString& text) { options_->setPlainText(text); }

void ParseCDialog::add_file(const QString& path) {
  files_->addTopLevelItem(path_item(path));
  edited();
}

void ParseCDialog::set_maps(const std::vector<cparse::PathMap>& maps) {
  const bool quiet = std::exchange(loading_, true);
  maps_->setRowCount(0);
  for (const cparse::PathMap& m : maps) {
    const int row = maps_->rowCount();
    maps_->insertRow(row);
    maps_->setItem(row, 0, new QTableWidgetItem(q(m.from)));
    maps_->setItem(row, 1, new QTableWidgetItem(q(m.to)));
  }
  loading_ = quiet;
  maps_edited();
}

bool ParseCDialog::start() {
  if (running_ || !current_) return false;
  save_now();
  const cparse::ParseJob job = this->job();
  // Paths that aren't there are said under the lists, and Parse reads Parse anyway: nothing to ask.
  messages_->clear();
  for (QWidget* w : {static_cast<QWidget*>(messages_), static_cast<QWidget*>(more_), static_cast<QWidget*>(results_), static_cast<QWidget*>(status_mark_)}) w->hide();
  results_->clear();
  outcome_.reset();
  results_rule_->show();
  results_area_->show();
  auto run = std::make_shared<Run>();
  run_ = run;
  // Its thread says where it is; this one shows the last of it, once per turn of the event loop.
  QPointer<ParseCDialog> self(this);
  // The run owns its monitor: held weakly here, or the two keep each other.
  run->monitor.progress = [weak = std::weak_ptr<Run>(run), self](const cparse::ParseProgress& at) {
    const std::shared_ptr<Run> held = weak.lock();
    if (held == nullptr) return;
    {
      const std::lock_guard lock(held->mutex);
      held->latest = at;
      if (std::exchange(held->posted, true)) return;
    }
    QMetaObject::invokeMethod(
        qApp,
        [held, self] {
          cparse::ParseProgress latest;
          {
            const std::lock_guard lock(held->mutex);
            latest = held->latest;
            held->posted = false;
          }
          if (self != nullptr) self->progress(latest);
        },
        Qt::QueuedConnection);
  };
  const Target where = target();
  if (ctx_.store != nullptr) {
    // What's chosen is what the dialog opens with next time.
    (void)ctx_.store->set(keys::parser_last_profile.name, (current_->origin == cparse::ProfileOrigin::Shipped ? "shipped:" : "user:") + current_->name,
                          settings::Scope::User);
    (void)ctx_.store->set(keys::parser_target.name, std::string(where == Target::File ? "file" : where == Target::Project ? "project" : "program"),
                          settings::Scope::User);
    (void)settings::save_scope(*ctx_.store, settings::Scope::User, settings::standard_dirs().user);
  }
  running_ = true;
  progress_->setRange(0, 0);
  progress_->show();
  status_->setText(tr("Starting…"));
  update_state();

  if (where == Target::Program) {
    const QString name = ctx_.program->name();
    const std::filesystem::path output = ctx_.output_dir / (s8(name) + "_CParser.out");
    auto outcome = std::make_shared<Result<cparse::ParseOutcome>>(fail(Errc::Internal, "the parse didn't run"));
    begin_task(name);
    auto started = ctx_.program->edit_in_background(
        [run, job, name = s8(name), outcome](edit::Editor& editor, const std::atomic<bool>& cancel) -> Result<void> {
          run->monitor.cancel = &cancel;
          *outcome = cparse::parse_into(editor, job, name, &run->monitor);
          if (!*outcome) return std::unexpected(outcome->error());
          return {};
        },
        [self, outcome, name, output](Result<void>) {
          if (self == nullptr) return;
          if (*outcome) (void)write_file_atomic(output, (*outcome)->output);
          self->parse_done(std::move(*outcome), name, output);
        });
    if (!started) {
      parse_done(std::unexpected(started.error()), name, {});
      return false;
    }
    return true;
  }

  // A new archive, made and parsed on a thread of the dialog's, written only once it's whole.
  std::optional<edit::ArchiveArchitecture> architecture;
  if (job.profile.language && job.profile.compiler && ctx_.languages != nullptr) {
    if (const lang::LanguageDescription* d = ctx_.languages->find(*job.profile.language)) {
      architecture = edit::ArchiveArchitecture{d->id, d->version, *job.profile.compiler};
    }
  }
  std::filesystem::path file;
  std::filesystem::path item_dir;
  std::string name;
  std::string project_path;
  if (where == Target::File) {
    file = s8(file_path_->text());
    name = file.stem().string();
    std::error_code ec;
    if (std::filesystem::exists(file, ec)) {
      parse_done(fail(Errc::InvalidArgument, file.string() + " is there already: a parse makes a new archive"), q(name), {});
      return false;
    }
  } else {
    project_path = s8(project_path_->text());
    const auto [folder, leaf] = project::split_path(project_path);
    name = leaf;
    auto entry = ctx_.project->create_database_file(folder, leaf, "Archive");
    if (!entry) {
      parse_done(std::unexpected(entry.error()), q(name), {});
      return false;
    }
    item_dir = entry->item.data_dir;
  }
  run->monitor.cancel = &run->cancel;
  begin_task(q(name));
  const compat::Profile* profile = ctx_.profile;
  const std::filesystem::path output = where == Target::File ? std::filesystem::path(file.string() + "_CParser.out") : ctx_.output_dir / (name + "_CParser.out");
  const db::StoreOptions options = ctx_.store != nullptr ? db::store_options(*ctx_.store) : db::StoreOptions{};
  run->thread = std::thread([run, self, job, architecture, profile, file, item_dir, name, output, options, project_path] {
    Result<cparse::ParseOutcome> result = [&]() -> Result<cparse::ParseOutcome> {
      if (profile == nullptr) return fail(Errc::NotFound, "no compatibility profile: set ghidra.install_dir");
      const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
      auto made = file.empty() ? edit::create_project_archive_database(architecture, *profile, now) : edit::create_file_archive_database(architecture, *profile, now);
      if (!made) return std::unexpected(made.error());
      auto editor = file.empty() ? edit::Editor::open_archive(*made, name, edit::ArchiveKind::Project, *profile, options, item_dir)
                                 : edit::Editor::open_archive(*made, name, edit::ArchiveKind::File, *profile);
      if (!editor) return std::unexpected(editor.error());
      auto parsed = cparse::parse_into(**editor, job, name, &run->monitor);
      if (!parsed) return parsed;
      if (auto w = write_file_atomic(output, parsed->output); !w) return std::unexpected(w.error());
      // As CParserTask: an archive is written only where the parse made types.
      if (parsed->count != 0) {
        auto saved = file.empty() ? (*editor)->save({}) : edit::save_file_archive((*editor)->writer(), file);
        if (!saved) return std::unexpected(saved.error());
      }
      return parsed;
    }();
    QMetaObject::invokeMethod(
        qApp,
        [self, result = std::move(result), name, output, project_path]() mutable {
          if (self == nullptr) return;
          self->run_->thread.join();
          // A project archive the parse didn't fill isn't left behind.
          if (!project_path.empty() && (!result || result->count == 0) && self->ctx_.project != nullptr) (void)self->ctx_.project->delete_file(project_path);
          self->parse_done(std::move(result), QString::fromStdString(name), output);
        },
        Qt::QueuedConnection);
  });
  return true;
}

void ParseCDialog::cancel() {
  if (run_ == nullptr) return;
  run_->cancel = true;
  if (ctx_.program != nullptr && ctx_.program->editing_in_background()) ctx_.program->cancel_background();
  status_->setText(tr("Canceling…"));
}

void ParseCDialog::progress(const cparse::ParseProgress& at) {
  if (!running_) return;
  const auto file = std::filesystem::path(at.file).filename().string();
  if (at.stage == cparse::ParseProgress::Stage::Preprocessing) {
    progress_->setRange(0, 0);
    status_->setText(tr("Preprocessing %1, line %2").arg(q(file)).arg(at.line));
  } else {
    progress_->setRange(0, std::max(1, at.total));
    progress_->setValue(std::min(at.line, at.total));
    status_->setText(tr("Parsing line %L1 of %L2").arg(at.line).arg(at.total));
  }
  if (task_ != 0) {
    const bool preprocessing = at.stage == cparse::ParseProgress::Stage::Preprocessing;
    ctx_.tasks->step(task_, preprocessing ? tr("Preprocessing").toStdString() : tr("Parsing").toStdString());
    ctx_.tasks->progress(task_, preprocessing ? 0 : std::min(at.line, at.total), preprocessing ? 0 : at.total, status_->text().toStdString());
  }
}

void ParseCDialog::parse_done(Result<cparse::ParseOutcome> outcome, const QString& target_name, const std::filesystem::path& output) {
  const double seconds = run_ != nullptr ? std::chrono::duration<double>(std::chrono::steady_clock::now() - run_->started).count() : 0.0;
  running_ = false;
  run_.reset();
  progress_->hide();
  if (task_ != 0) {
    const bool canceled = !outcome && outcome.error().code == Errc::Canceled;
    const TaskState state = canceled ? TaskState::Canceled : !outcome ? TaskState::Failed : TaskState::Succeeded;
    const QString said = canceled ? tr("Canceled: %1 is as it was").arg(target_name)
                         : !outcome ? q(outcome.error().message)
                                    : tr("%L1 types in %2, %Ln error(s)", nullptr, outcome->errors).arg(outcome->count).arg(target_name);
    ctx_.tasks->finish(std::exchange(task_, 0), state, said.toStdString());
  }
  if (!outcome) {
    const bool canceled = outcome.error().code == Errc::Canceled;
    if (canceled) say_result(tr("Canceled after %1 s: %2 is as it was").arg(seconds, 0, 'f', 1).arg(target_name), "info", "ui.secondary_text");
    else say_result(tr("The parse failed: %1").arg(q(outcome.error().message)), "triangle-alert", "ui.error");
  } else {
    const cparse::ParseOutcome& o = *outcome;
    const bool standard = o.mode == cparse::ParseMode::Standard;
    QStringList made;
    std::size_t total = 0;
    for (const auto& [kind, n] : o.made) {
      if (kind == "built-in") continue;
      made << QStringLiteral("%L1 %2").arg(n).arg(kind_plural(kind, n));
      total += n;
    }
    // How it went. What parsed is applied, each declaration with an error left out, unless the
    // setting says to apply nothing.
    const bool stopped = !standard && !o.ok, dropped = standard && o.errors > 0 && !o.applied;
    QString how;
    if (stopped) {
      how = o.preprocessed ? tr("The C parser stopped part way into %1: what it made before is kept").arg(target_name)
                           : tr("The preprocessor stopped, so nothing was parsed into %1").arg(target_name);
    } else if (dropped) {
      how = tr("%Ln error(s): nothing was applied to %1, as the settings say", nullptr, o.errors).arg(target_name);
    } else if (o.errors > 0) {
      how = tr("Parsed into %1, with %Ln error(s)", nullptr, o.errors).arg(target_name);
    } else if (o.warnings > 0) {
      how = tr("Parsed into %1, with %Ln warning(s)", nullptr, o.warnings).arg(target_name);
    } else {
      how = tr("Parsed into %1").arg(target_name);
    }
    if (!dropped && (o.preprocessed || standard)) how += QStringLiteral(" · ") + (total == 0 ? tr("no new types") : tr("%Ln type(s) made", nullptr, static_cast<int>(total)));
    if (o.skipped > 0) how += QStringLiteral(" · ") + tr("%Ln declaration(s) left out", nullptr, static_cast<int>(o.skipped));
    const bool bad = stopped || dropped, some = o.errors > 0 || o.warnings > 0;
    say_result(how, bad || some ? "triangle-alert" : "circle-check", bad ? "ui.error" : some ? "ui.warning" : "ui.success");
    if (o.thrown) add_messages(*o.thrown, output);
    add_messages(o.c_messages, output);
    add_messages(o.cpp_messages, output);
    // The rest, behind Details: how it was parsed, what was made of it, and the types whose layout
    // wants a look.
    QString html;
    const auto line = [&](const QString& text) { html += QStringLiteral("<p>%1</p>").arg(text); };
    line(standard ? tr("Standards mode, predefined %1, in %2 s").arg(q(o.predefined).toHtmlEscaped()).arg(seconds, 0, 'f', 1)
                  : tr("Ghidra-compatible mode, in %1 s").arg(seconds, 0, 'f', 1));
    line((total == 0 ? tr("No new types") : tr("Made %Ln type(s): %1", nullptr, static_cast<int>(total)).arg(made.join(QStringLiteral(", ")))) + QStringLiteral(" · ") +
         tr("%Ln type(s) in %1 now", nullptr, static_cast<int>(o.count)).arg(target_name.toHtmlEscaped()));
    if (!output.empty()) {
      line(QStringLiteral("%1 <a href=\"header://%2#1\">%3</a>").arg(tr("Preprocessed output:"), q(output.string()).toHtmlEscaped(), q(output.filename().string()).toHtmlEscaped()));
    }
    // What was laid out as the compiler does, and where Ghidra's layout still differs.
    const auto list = [&](const QString& title, const std::vector<std::string>& items) {
      if (items.empty()) return;
      html += QStringLiteral("<p><b>%1</b></p><ul>").arg(title);
      for (const std::string& item : items) html += QStringLiteral("<li>%1</li>").arg(q(item).toHtmlEscaped());
      html += QStringLiteral("</ul>");
    };
    list(tr("Not made (%L1)").arg(o.problems.size()), o.problems);
    list(tr("Laid out as the compiler does, not packed (%L1)").arg(o.laid_out.size()), o.laid_out);
    list(tr("Packed, though Ghidra's layout differs from the compiler's (%L1)").arg(o.differ.size()), o.differ);
    results_->setHtml(html);
    more_->show();
  }
  messages_->setVisible(messages_->topLevelItemCount() > 0);
  outcome_ = std::move(outcome);
  update_state();
  Q_EMIT finished();
}

void ParseCDialog::say_result(const QString& words, const char* glyph, const char* color) {
  status_->setText(words);
  seat_mark(status_mark_, status_);
  set_label_icon(status_mark_, glyph, icon_px(IconSize::Chip), color);
  status_mark_->show();
}

void ParseCDialog::add_messages(const std::string& raw, const std::filesystem::path& output) {
  // A compiler's own form; else a header and a line named within the words, as Ghidra's parser
  // names them, or a line of the preprocessed output.
  static const QRegularExpression kPlaced(QStringLiteral(R"(^(.+?):(\d+)(?::\d+)?: (?:fatal )?(error|warning|note): (.*)$)"));
  static const QRegularExpression kNamed(QStringLiteral(R"((/[^\s'",:]+?\.(?:h|hh|hpp|hxx|inc|c|H))(?: near line |'|, line |:)(\d+))"));
  static const QRegularExpression kAround(QStringLiteral(R"(around line: (\d+))"));
  constexpr int kMostExpected = 8;
  int expected = 0;     // how many lines of what the parser would have taken, for the last message's tip
  QStringList through;  // the files that include the next message's, for its tip
  for (const QString& written : q(raw).split(QLatin1Char('\n'))) {
    QString text = written.trimmed();
    if (text.isEmpty()) continue;
    if (text.startsWith(QLatin1String("In file included from ")) || text.startsWith(QLatin1String("from "))) {
      through << text;
      continue;
    }
    // "Was expecting one of:" and a line for each: there can be a hundred, so they're no rows.
    QTreeWidgetItem* last = messages_->topLevelItem(messages_->topLevelItemCount() - 1);
    if (last != nullptr && (text.startsWith(QLatin1String("Was expecting")) || (expected > 0 && text.endsWith(QLatin1String("..."))))) {
      if (++expected <= kMostExpected) last->setToolTip(2, last->toolTip(2) + QLatin1Char('\n') + text);
      else if (expected == kMostExpected + 1) last->setToolTip(2, last->toolTip(2) + QStringLiteral("\n\u2026"));
      continue;
    }
    expected = 0;
    QString file, kind;
    int at = 0;
    if (const auto placed = kPlaced.match(text); placed.hasMatch()) {
      file = placed.captured(1);
      at = placed.captured(2).toInt();
      kind = placed.captured(3);
      text = placed.captured(4);
    } else if (const auto named = kNamed.match(text); named.hasMatch()) {
      file = named.captured(1);
      at = named.captured(2).toInt();
      text.replace(file, QFileInfo(file).fileName());
    } else if (const auto around = kAround.match(text); around.hasMatch() && !output.empty()) {
      file = q(output.string());
      at = around.captured(1).toInt();
    }
    auto* row = new QTreeWidgetItem(messages_, {QFileInfo(file).fileName(), at > 0 ? QString::number(at) : QString(), text});
    row->setData(0, kFileRole, file);
    row->setData(0, kLineRole, at);
    row->setFont(0, code_face(messages_->font()));
    row->setTextAlignment(1, Qt::AlignRight | Qt::AlignVCenter);
    if (kind == QLatin1String("error")) row->setIcon(0, icon("triangle-alert", "ui.error"));
    else if (kind == QLatin1String("warning")) row->setIcon(0, icon("triangle-alert", "ui.warning"));
    const QString whole = (QStringList{text} + through).join(QLatin1Char('\n'));
    row->setToolTip(0, file);
    row->setToolTip(1, file);
    row->setToolTip(2, whole);
    through.clear();
  }
  // Where no message names a place, there are no columns for one.
  bool placed = false;
  for (int i = 0; i < messages_->topLevelItemCount(); ++i) placed = placed || !messages_->topLevelItem(i)->text(0).isEmpty();
  messages_->setColumnHidden(0, !placed);
  messages_->setColumnHidden(1, !placed);
}

void ParseCDialog::open_message(const QTreeWidgetItem* item) {
  const QString file = item != nullptr ? item->data(0, kFileRole).toString() : QString();
  if (!file.isEmpty() && ctx_.open_file) ctx_.open_file(std::filesystem::path(s8(file)), item->data(0, kLineRole).toInt());
}

QString ParseCDialog::results_text() const {
  QStringList said{status_->text()};
  for (int i = 0; i < messages_->topLevelItemCount(); ++i) {
    const QTreeWidgetItem* row = messages_->topLevelItem(i);
    said << (row->text(0).isEmpty() ? row->text(2) : QStringLiteral("%1 line %2: %3").arg(row->text(0), row->text(1), row->text(2)));
  }
  said << results_->toPlainText();
  return said.join(QLatin1Char('\n'));
}

std::vector<std::pair<std::filesystem::path, int>> ParseCDialog::result_links() const {
  std::vector<std::pair<std::filesystem::path, int>> out;
  for (int i = 0; i < messages_->topLevelItemCount(); ++i) {
    const QTreeWidgetItem* row = messages_->topLevelItem(i);
    if (const QString file = row->data(0, kFileRole).toString(); !file.isEmpty()) out.emplace_back(std::filesystem::path(s8(file)), row->data(0, kLineRole).toInt());
  }
  static const QRegularExpression kLink(QStringLiteral(R"re(href="header://([^"#]+)#(\d+)")re"));
  const QString html = results_->toHtml();
  for (auto it = kLink.globalMatch(html); it.hasNext();) {
    const auto m = it.next();
    out.emplace_back(std::filesystem::path(s8(QUrl::fromPercentEncoding(m.captured(1).toUtf8()))), m.captured(2).toInt());
  }
  return out;
}

}  // namespace geryon::ui
