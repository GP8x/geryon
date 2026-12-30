// A Function ID database in a tab: see fid_tab.hh.

#include "geryon/ui/editor_area.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/fid_tab.hh"
#include "geryon/ui/components.hh"

#include <QApplication>
#include <QClipboard>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QJsonObject>
#include <QLabel>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QItemSelectionModel>
#include <QSplitter>
#include <QToolButton>
#include <QTreeView>
#include <QUndoCommand>
#include <QUndoStack>
#include <QVBoxLayout>
#include <cinttypes>
#include <cstdio>
#include <map>
#include <random>
#include <utility>

#include "geryon/analysis/analyzer.hh"
#include "geryon/analysis/fid.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/base/paths.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/packed.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/edit/overwrite.hh"
#include "geryon/formats/fid/fid.hh"
#include "geryon/formats/fid/fid_writer.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/fid_populate.hh"
#include "geryon/importer/importer.hh"
#include "geryon/lang/language.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/fid_dialogs.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/words.hh"
#include "folding_row.hh"

namespace geryon::ui {

namespace fid = formats::fid;

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

QString hex(std::int64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%016" PRIx64, static_cast<std::uint64_t>(v));
  return QString::fromLatin1(buf);
}

/// The flags a record can have, by their bits. The last is the function's own, not a mitigation: shown,
/// not changed.
struct Flag {
  int bit;
  const char* name;  ///< as a menu has it
  const char* chip;  ///< as a row does
  const char* about;
};
constexpr std::array<Flag, 5> kFlags = {{{fid::FunctionRecord::kAutoPass, "Auto Pass", "auto pass", "It matches by its hash alone, whatever its score"},
                                         {fid::FunctionRecord::kAutoFail, "Auto Fail", "auto fail", "It's never matched"},
                                         {fid::FunctionRecord::kForceSpecific, "Force Specific", "force specific", "It matches only by its specific hash"},
                                         {fid::FunctionRecord::kForceRelation, "Force Relation", "force relation", "It matches only where a function it calls, or one that calls it, does too"},
                                         {fid::FunctionRecord::kHasTerminator, "Terminator", "terminator", ""}}};
constexpr std::size_t kSettable = 4;

/// Whether `file` is one of the Ghidra install's own (under its Ghidra directory).
bool in_install(const std::filesystem::path& file, const settings::Store& store) {
  const auto found = ghidra_env::discover(store);
  if (!found.selected) return false;
  const std::string root = (found.selected->root / "Ghidra").lexically_normal().string() + "/";
  return std::filesystem::absolute(file).lexically_normal().string().starts_with(root);
}

std::filesystem::path scratch_file() {
  std::random_device random;
  const std::filesystem::path dir = paths::user_cache_dir() / "fid";
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  return dir / ("populate-" + std::to_string(random()) + ".fidb");
}

}  // namespace

/// The function records, as the table shows them.
struct FidFunctions {
  struct Row {
    fid::FunctionRecord record;
    QString name, library, path;
  };
  std::vector<Row> rows;
  std::map<std::int64_t, int> by_id;
};

/// A flag set or cleared: a step of undo.
class FidFlagCommand : public QUndoCommand {
 public:
  FidFlagCommand(FidTab* tab, std::int64_t id, int bit, bool on, bool was)
      : QUndoCommand(QObject::tr("%1 %2").arg(on ? QObject::tr("Set") : QObject::tr("Clear"), QString::fromLatin1(name_of(bit)))), tab_(tab), id_(id), bit_(bit), on_(on), was_(was) {}
  void redo() override { set(on_); }
  void undo() override { set(was_); }

 private:
  static const char* name_of(int bit) {
    for (const Flag& f : kFlags) {
      if (f.bit == bit) return f.name;
    }
    return "flag";
  }
  void set(bool value) {
    auto r = tab_->writer_->set_flags(id_, bit_, value);
    if (!r) {
      notify_refusal(tab_, QString::fromStdString(r.error().message));
      return;
    }
    tab_->show_flags(id_, r->flags);
  }
  FidTab* tab_;
  std::int64_t id_;
  int bit_;
  bool on_, was_;
};

/// A populate kept: the database as it was, or as the populate made it.
class FidPopulateCommand : public QUndoCommand {
 public:
  FidPopulateCommand(FidTab* tab, std::shared_ptr<fid::Writer> before, std::shared_ptr<fid::Writer> after, const QString& library)
      : QUndoCommand(QObject::tr("Populate %1").arg(library)), tab_(tab), before_(std::move(before)), after_(std::move(after)) {}
  void redo() override { tab_->swap_writer(after_); }
  void undo() override { tab_->swap_writer(before_); }

 private:
  FidTab* tab_;
  std::shared_ptr<fid::Writer> before_, after_;
};

FidTab::FidTab(settings::Store& store, std::filesystem::path file, ProjectOf project, QWidget* parent)
    : EditorTab(parent), store_(store), file_(std::move(file)), project_(std::move(project)) {
  setObjectName(QStringLiteral("FidTab"));
  undo_ = new QUndoStack(this);
  auto* layout = new QVBoxLayout(this);
  set_bar_metrics(layout);
  banner_ = new QLabel(this);
  banner_->setObjectName(QStringLiteral("FidBanner"));
  banner_->setWordWrap(true);
  banner_->hide();
  layout->addWidget(banner_);
  auto* head = new FoldingRow(this);
  std::vector<std::pair<QPushButton*, QString>> named;
  const auto button = [&](std::string_view glyph, const QString& text, const char* name, const QString& tip) {
    auto* b = new QPushButton(icon(glyph), text, this);
    b->setObjectName(QLatin1String(name));
    b->setAccessibleName(text);
    b->setToolTip(tip);
    head->add(b);
    named.emplace_back(b, text);
    return b;
  };
  populate_ = button("database", tr("Populate…"), "FidPopulate", tr("Add a library from a project folder's programs, or from object files and static libraries analyzed in memory"));
  save_ = button("save", tr("Save"), "FidSave", tr("Save the changes to its file"));
  auto* save_as = button("save-all", tr("Save as…"), "FidSaveAs", tr("Write it as a packed .fidb elsewhere, and edit that from then on"));
  auto* read_only_copy = button("copy", tr("Save read-only copy…"), "FidSaveReadOnly", tr("Write a raw .fidbf, as Ghidra ships its own databases (RepackFid)"));
  auto* undo = new QToolButton(this);
  undo->setIcon(icon("undo-2"));
  undo->setAutoRaise(true);
  undo->setToolTip(tr("Undo"));
  auto* redo = new QToolButton(this);
  redo->setIcon(icon("redo-2"));
  redo->setAutoRaise(true);
  redo->setToolTip(tr("Redo"));
  head->add_right(undo);
  head->add_right(redo);
  head->add_step([named](bool given_up) {
    for (const auto& [b, text] : named) b->setText(given_up ? QString() : text);
  });
  layout->addWidget(head);

  auto* split = new QSplitter(Qt::Vertical, this);
  libraries_ = new TablePanel(store_, "fid_libraries", tr("No libraries"), split);
  libraries_->setObjectName(QStringLiteral("FidLibraries"));
  functions_ = new TablePanel(store_, "fid_functions", tr("No functions"), split);
  functions_->setObjectName(QStringLiteral("FidFunctions"));
  functions_->view()->setTextElideMode(Qt::ElideMiddle);  // a mangled name differs at its end as often as at its start
  // The chosen functions' flags, from the bar and from their menu.
  flags_ = new QToolButton(functions_);
  flags_->setObjectName(QStringLiteral("FidFlags"));
  flags_->setText(tr("Flags"));
  flags_->setAutoRaise(true);
  flags_->setPopupMode(QToolButton::InstantPopup);
  auto* choices = new ItemMenu(flags_);
  connect(choices, &QMenu::aboutToShow, this, [this, choices] {
    choices->clear();
    add_flags(*choices);
  });
  flags_->setMenu(choices);
  functions_->bar()->addWidget(flags_);
  connect(functions_, &TablePanel::chosen_changed, this, &FidTab::update_flags);
  connect(functions_, &TablePanel::context_requested, this, [this](QPoint global) {
    ItemMenu menu(this);
    add_flags(menu);
    menu.addSeparator();
    menu.addAction(icon("copy"), tr("Copy"), this, [this] { QApplication::clipboard()->setText(functions_->selected_text()); });
    menu.exec(global);
  });
  split->addWidget(libraries_);
  split->addWidget(functions_);
  split->setStretchFactor(0, 1);
  split->setStretchFactor(1, 3);
  stack_ = new EmptyStack(split, this);
  layout->addWidget(stack_, 1);

  auto* foot = new QHBoxLayout;
  status_ = new QLabel(this);
  status_->setObjectName(QStringLiteral("FidStatus"));
  foot->addWidget(status_, 1);
  progress_ = new QProgressBar(this);
  progress_->setObjectName(QStringLiteral("FidProgress"));
  progress_->setMaximumWidth(260);
  progress_->hide();
  foot->addWidget(progress_);
  cancel_ = new QPushButton(icon("square"), tr("Stop"), this);
  cancel_->setObjectName(QStringLiteral("FidCancel"));
  cancel_->hide();
  foot->addWidget(cancel_);
  layout->addLayout(foot);

  connect(populate_, &QPushButton::clicked, this, &FidTab::ask_populate);
  connect(save_, &QPushButton::clicked, this, &FidTab::save_now);
  connect(save_as, &QPushButton::clicked, this, &FidTab::save_as_asked);
  connect(read_only_copy, &QPushButton::clicked, this, &FidTab::save_read_only_asked);
  connect(undo, &QToolButton::clicked, undo_, &QUndoStack::undo);
  connect(redo, &QToolButton::clicked, undo_, &QUndoStack::redo);
  connect(undo_, &QUndoStack::canUndoChanged, undo, &QWidget::setEnabled);
  connect(undo_, &QUndoStack::canRedoChanged, redo, &QWidget::setEnabled);
  connect(cancel_, &QPushButton::clicked, this, &FidTab::cancel_populate);
  connect(undo_, &QUndoStack::cleanChanged, this, [this](bool clean) {
    save_->setEnabled(writer_ != nullptr && read_only_.isEmpty() && !clean);
    Q_EMIT modified_changed(!clean);
    Q_EMIT title_changed();
  });
  undo->setEnabled(false);
  redo->setEnabled(false);
  load();
}

FidTab::~FidTab() {
  // The undo stack is one of the children, which go after this: as it goes it clears, and a
  // stack with changes then says it's clean, which would reach the handlers above on what's no
  // longer a FidTab.
  disconnect(undo_, nullptr, this, nullptr);
  if (worker_.joinable()) {
    if (monitor_) monitor_->cancel();
    worker_.join();
  }
  if (task_ != 0) tasks_->finish(task_, TaskState::Canceled, tr("The tab was closed").toStdString());
}

void FidTab::load() {
  packed_ = db::read_packed_header(file_).has_value();
  read_only_ = in_install(file_, store_) ? tr("One of the Ghidra install's own databases: Save as… makes a copy that can be changed.") : QString();
  auto opened = fid::Writer::open(file_);
  if (!opened) {
    load_error_ = qs(opened.error().message);
    writer_.reset();
  } else {
    writer_ = std::make_shared<fid::Writer>(std::move(*opened));
    load_error_.clear();
  }
  refresh();
}

void FidTab::swap_writer(std::shared_ptr<fid::Writer> writer) {
  writer_ = std::move(writer);
  refresh();
}

void FidTab::refresh() {
  const bool usable = writer_ != nullptr;
  banner_->setVisible(!read_only_.isEmpty() || !load_error_.isEmpty());
  banner_->setText(!load_error_.isEmpty() ? tr("Can't read %1: %2").arg(qs(file_.string()), load_error_) : read_only_);
  populate_->setEnabled(usable && read_only_.isEmpty() && !busy());
  save_->setEnabled(usable && read_only_.isEmpty() && modified());
  stack_->show_content();
  auto shown = std::make_shared<FidFunctions>();
  rows_ = shown;
  if (!usable) {
    show_functions();
    libraries_->clear();
    status_->clear();
    return;
  }
  auto libraries = writer_->libraries();
  auto functions = writer_->functions();
  if (!libraries || !functions) {
    show_functions();
    libraries_->clear();
    status_->setText(qs((!libraries ? libraries.error() : functions.error()).message));
    return;
  }
  std::map<std::int64_t, QString> names;
  std::map<std::int64_t, int> counts;
  for (const fid::FunctionRecord& f : *functions) ++counts[f.library_id];
  for (const fid::LibraryRecord& l : *libraries) names[l.id] = qs(l.str());

  TableRows t;
  t.count = static_cast<int>(libraries->size());
  const auto library = [all = std::make_shared<std::vector<fid::LibraryRecord>>(*libraries)](int i) -> const fid::LibraryRecord& { return (*all)[static_cast<std::size_t>(i)]; };
  t.columns = {
      {"library", tr("Library"), [library](int i) { return qs(library(i).str()); }},
      {"language", tr("Language"), [library](int i) {
         const fid::LibraryRecord& l = library(i);
         return qs(l.language_id.value_or("")) + QStringLiteral(" (%1.%2)").arg(l.language_version).arg(l.language_minor_version);
       }},
      {"compiler", tr("Compiler Specs"), [library](int i) { return qs(library(i).compiler_specs().value_or("")); }},
      {"source", tr("Source Languages"), [library](int i) { return qs(library(i).source_languages().value_or("")); }},
      {"ghidra", tr("Ghidra"), [library](int i) { return qs(library(i).ghidra_version.value_or("")); }},
  };
  const auto count = [library, counts](int i) {
    const auto it = counts.find(library(i).id);
    return it == counts.end() ? 0 : it->second;
  };
  t.columns.emplace_back("functions", tr("Functions"), [count](int i) { return number_text(count(i)); }, std::function<bool(int, int)>{}, true);
  t.columns.back().sort_number = [count](int i) { return static_cast<std::int64_t>(count(i)); };
  t.stretch = "library";
  t.noun = tr("libraries");
  t.noun_one = tr("library");
  libraries_->set_rows(std::move(t));

  shown->rows.reserve(functions->size());
  for (const fid::FunctionRecord& f : *functions) {
    FidFunctions::Row r;
    r.record = f;
    r.name = qs(writer_->string(f.name_id).value_or(std::nullopt).value_or(""));
    r.path = qs(writer_->string(f.domain_path_id).value_or(std::nullopt).value_or(""));
    r.library = names[f.library_id];
    shown->by_id[f.id] = static_cast<int>(shown->rows.size());
    shown->rows.push_back(std::move(r));
  }
  show_functions();
  if (libraries->empty() && functions->empty()) {
    stack_->show_empty(EmptyPicture::Table, tr("Nothing in this database yet"),
                       read_only_.isEmpty() ? tr("Populate it from a project's programs: their functions are then recognized in others.") : QString());
  }
  status_->clear();
}

void FidTab::show_functions() {
  TableRows t;
  t.count = static_cast<int>(rows_->rows.size());
  const auto row = [rows = rows_](int i) -> const FidFunctions::Row& { return rows->rows[static_cast<std::size_t>(i)]; };
  const auto column = [&t](const char* id, const QString& title, std::function<QString(int)> text, bool code = false) -> TableColumn& {
    return t.columns.emplace_back(id, title, std::move(text), std::function<bool(int, int)>{}, false, code);
  };
  column("name", tr("Name"), [row](int i) { return row(i).name; });
  column("library", tr("Library"), [row](int i) { return row(i).library; });
  column("path", tr("Domain Path"), [row](int i) { return row(i).path; });
  column("entry", tr("Entry"), [row](int i) { return hex(row(i).record.entry_point); }, true);
  TableColumn& units = column("units", tr("Code Units"), [row](int i) { return number_text(row(i).record.hash.code_unit_size); });
  units.numeric = true;
  units.sort_number = [row](int i) { return static_cast<std::int64_t>(row(i).record.hash.code_unit_size); };
  column("full_hash", tr("Full Hash"), [row](int i) { return hex(row(i).record.hash.full_hash); }, true);
  column("specific_hash", tr("Specific Hash"), [row](int i) {
    const fid::HashQuad& h = row(i).record.hash;
    return QStringLiteral("%1+%2").arg(hex(h.specific_hash)).arg(static_cast<int>(h.specific_hash_additional_size));
  }, true);
  const auto flags = [row](int i) {
    QStringList out;
    for (const Flag& f : kFlags) {
      if ((row(i).record.flags & f.bit) != 0) out << tr(f.chip);
    }
    return out;
  };
  TableColumn& chips = column("flags", tr("Flags"), [flags](int i) { return flags(i).join(QStringLiteral(", ")); });
  chips.look = CellLook::Tags;
  chips.items = flags;
  column("id", tr("Id"), [row](int i) { return hex(row(i).record.id); }, true);
  t.stretch = "name";
  t.noun = tr("functions");
  t.noun_one = tr("function");
  functions_->set_rows(std::move(t));
  update_flags();
}

void FidTab::show_flags(std::int64_t id, std::int8_t flags) {
  const auto it = rows_->by_id.find(id);
  if (it == rows_->by_id.end()) return;
  rows_->rows[static_cast<std::size_t>(it->second)].record.flags = flags;
  functions_->cells_changed("flags");
}

void FidTab::update_flags() {
  const bool chosen = !functions_->selected_rows().empty();
  flags_->setEnabled(chosen && read_only_.isEmpty());
  flags_->setToolTip(!read_only_.isEmpty() ? read_only_ : chosen ? tr("How the chosen functions are matched") : tr("Choose the functions whose flags to change first"));
}

void FidTab::add_flags(ItemMenu& menu) {
  const std::vector<int> chosen = functions_->selected_rows();
  menu.setToolTipsVisible(true);
  for (std::size_t i = 0; i < kSettable; ++i) {
    const Flag& f = kFlags[i];
    const bool on = std::ranges::all_of(chosen, [&](int r) { return (rows_->rows[static_cast<std::size_t>(r)].record.flags & f.bit) != 0; });
    QAction* a = menu.addAction(tr(f.name));
    a->setToolTip(tr(f.about));
    a->setCheckable(true);
    a->setChecked(on && !chosen.empty());
    a->setEnabled(!chosen.empty() && read_only_.isEmpty());
    connect(a, &QAction::triggered, this, [this, chosen, bit = f.bit, on] { set_flags(chosen, bit, !on); });
  }
}

void FidTab::set_flags(const std::vector<int>& rows, int bit, bool on) {
  // Those it isn't so for yet, as one step of undo.
  std::vector<std::int64_t> ids;
  for (const int r : rows) {
    const fid::FunctionRecord& f = rows_->rows[static_cast<std::size_t>(r)].record;
    if (((f.flags & bit) != 0) != on) ids.push_back(f.id);
  }
  if (ids.empty() || !read_only_.isEmpty()) return;
  if (ids.size() == 1) return undo_->push(new FidFlagCommand(this, ids.front(), bit, on, !on));
  undo_->beginMacro(tr("Flags of %1").arg(count_text(std::ssize(ids), "function(s)")));
  for (const std::int64_t id : ids) undo_->push(new FidFlagCommand(this, id, bit, on, !on));
  undo_->endMacro();
}

QString FidTab::title() const { return QString::fromStdString(file_.filename().string()); }

QString FidTab::tip() const { return tr("Function ID database %1").arg(qs(file_.string())); }

QJsonObject FidTab::save() const {
  QJsonObject out;
  out[QStringLiteral("kind")] = QStringLiteral("fid");
  out[QStringLiteral("file")] = qs(file_.string());
  return out;
}

bool FidTab::modified() const { return !undo_->isClean(); }

Result<void> FidTab::save_file() {
  if (!writer_) return fail(Errc::InvalidArgument, "nothing to save");
  if (!read_only_.isEmpty()) return fail(Errc::PermissionDenied, read_only_.toStdString());
  Result<void> r;
  if (packed_) {
    r = writer_->save_packed(file_);
  } else {
    const std::filesystem::path next = file_.string() + ".new";
    r = writer_->save_raw(next);
    if (r) {
      std::error_code ec;
      std::filesystem::rename(next, file_, ec);
      if (ec) r = fail(Errc::Io, "can't replace " + file_.string() + ": " + ec.message());
    }
  }
  if (r) undo_->setClean();
  return r;
}

Result<void> FidTab::save_as(const std::filesystem::path& to) {
  if (!writer_) return fail(Errc::InvalidArgument, "nothing to save");
  if (auto r = writer_->save_packed(to); !r) return r;
  file_ = to;
  packed_ = true;
  read_only_.clear();
  undo_->setClean();
  refresh();
  Q_EMIT title_changed();
  return {};
}

Result<void> FidTab::save_read_only(const std::filesystem::path& to) const {
  if (!writer_) return fail(Errc::InvalidArgument, "nothing to save");
  return writer_->save_raw(to);
}

void FidTab::save_now() {
  if (auto r = save_file(); !r) couldnt_save(qs(file_.filename().string()), r.error());
}

void FidTab::couldnt_save(const QString& name, const Error& error) {
  Note note;
  note.action = tr("Choose another file");
  note.act = [self = QPointer<FidTab>(this)] {
    if (self != nullptr) self->save_as_asked();
  };
  notify_failure(this, tr("Couldn't save %1").arg(name), plain_cause(error), qs(error.message), std::move(note));
}

void FidTab::save_as_asked() {
  const QString to = QFileDialog::getSaveFileName(this, tr("Save Function ID Database As"), qs((file_.parent_path() / (file_.stem().string() + ".fidb")).string()),
                                                  tr("Function ID databases (*.fidb)"));
  if (to.isEmpty()) return;
  if (auto r = save_as(to.toStdString()); !r) couldnt_save(QFileInfo(to).fileName(), r.error());
}

void FidTab::save_read_only_asked() {
  const QString to = QFileDialog::getSaveFileName(this, tr("Save Read-only Copy"), qs((file_.parent_path() / (file_.stem().string() + ".fidbf")).string()),
                                                  tr("Read-only Function ID databases (*.fidbf)"));
  if (to.isEmpty()) return;
  if (auto r = save_read_only(to.toStdString()); !r) {
    notify_failure(this, tr("Couldn't write %1").arg(QFileInfo(to).fileName()), plain_cause(r.error()), qs(r.error().message));
  } else {
    notify(this, tr("Wrote %1").arg(QFileInfo(to).fileName()), Tone::Success);
  }
}

bool FidTab::settle() {
  const QString database = qs(file_.filename().string());
  if (busy()) {
    Ask a;
    a.kind = AskKind::Destructive;
    a.title = tr("Stop populating %1 and close it?").arg(database);
    a.body = tr("What the populate has done so far isn't kept.");
    a.accept = tr("Stop and close");
    if (!ask(this, a).accepted()) return false;
    cancel_populate();
    worker_.join();
  }
  if (!modified()) return true;
  Ask a;
  a.title = tr("Save changes to %1?").arg(database);
  a.accept = tr("Save");
  a.lose = tr("Don't save");
  const Answered answered = ask(this, a);
  if (answered.answer == Answer::Cancel) return false;
  if (answered.accepted()) {
    if (auto r = save_file(); !r) {
      // The close has stopped: Save As is a click away.
      Note note;
      note.action = tr("Choose another file");
      note.act = [self = QPointer<FidTab>(this)] {
        if (self != nullptr) self->save_as_asked();
      };
      notify_error(this, tr("Couldn't save %1, so the tab stays open").arg(database), qs(r.error().message), std::move(note));
      return false;
    }
  }
  return true;
}

void FidTab::ask_populate() {
  if (!writer_ || busy()) return;
  std::vector<std::string> libraries;
  if (auto l = writer_->libraries()) {
    for (const fid::LibraryRecord& r : *l) libraries.push_back(r.str());
  }
  std::vector<std::string> folders;
  if (const project::Project* p = project_ ? project_() : nullptr) {
    (void)p->walk([&](std::string_view folder, const std::vector<project::FileEntry>&) { folders.emplace_back(folder); });
  }
  std::vector<std::string> languages;
  const auto found = ghidra_env::discover(store_);
  if (found.selected) {
    if (auto registry = lang::LanguageRegistry::scan(found.selected->root / "Ghidra" / "Processors")) {
      for (const lang::LanguageDescription& d : registry->all()) languages.push_back(d.id);
    }
  }
  FidPopulateDialog dialog(libraries, folders, languages, this);
  if (dialog.exec() != QDialog::Accepted) return;
  populate(dialog.request());
}

void FidTab::cancel_populate() {
  if (monitor_) monitor_->cancel();
}

void FidTab::populate(FidPopulateRequest request, bool keep_directly) {
  if (!writer_ || busy()) return;
  const auto found = ghidra_env::discover(store_);
  if (!found.selected || found.selected->profile == nullptr) {
    notify_refusal(this, tr("Couldn't populate: it reads the Ghidra install's languages, and none was found"));
    return;
  }
  // The populate works on a copy, so the tab can be read meanwhile; what it made is kept, or
  // not, once it's done.
  const std::filesystem::path copy = scratch_file();
  if (auto r = writer_->save_packed(copy); !r) {
    notify_refusal(this, tr("Couldn't populate: %1").arg(qs(r.error().message)));
    return;
  }
  // What the worker needs of the settings, read here.
  struct Setup {
    ghidra_env::Install install;
    const compat::Profile* profile = nullptr;
    std::filesystem::path decompiler;
    decomp::DecompilerPool::Options pool;
    edit::OverwritePolicy policy;
    db::StoreOptions store_options;
    std::vector<std::string> default_off, off, on;
    std::optional<project::Locator> project;
  };
  auto setup = std::make_shared<Setup>();
  setup->install = *found.selected;
  setup->profile = found.selected->profile;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") setup->decompiler = ghidra_env::find_native(*found.selected, tool).path.value_or(std::filesystem::path{});
  }
  setup->pool = decomp::pool_options(store_);
  setup->pool.binary = setup->decompiler;
  setup->policy = analysis::overwrite_policy(store_);
  setup->store_options = db::store_options(store_);
  setup->default_off = store_.get(analysis::keys::default_off);
  setup->off = store_.get(analysis::keys::fid_populate_off);
  setup->on = store_.get(analysis::keys::fid_populate_on);
  if (request.from_project) {
    const project::Project* p = project_ ? project_() : nullptr;
    if (p == nullptr) {
      notify_refusal(this, tr("Open a project to populate from first"));
      return;
    }
    setup->project = p->locator();
  }
  monitor_ = std::make_shared<analysis::Monitor>();
  progress_->setRange(0, 0);
  progress_->show();
  cancel_->show();
  populate_->setEnabled(false);
  status_->setText(tr("Populating %1…").arg(qs(request.family + " " + request.version + " " + request.variant)));
  QPointer<FidTab> self(this);
  if (tasks_ != nullptr) {
    Task t;
    t.kind = TaskKind::FunctionId;
    t.title = tr("Populating %1").arg(qs(request.family + " " + request.version + " " + request.variant).simplified()).toStdString();
    t.subject = file_.string();
    t.origin = "fid:" + file_.string();
    t.state = TaskState::Running;
    TaskRegistry::Controls controls;
    controls.cancel = [self] {
      if (self != nullptr) self->cancel_populate();
    };
    task_ = tasks_->add(std::move(t), std::move(controls));
  }
  std::shared_ptr<analysis::Monitor> monitor = monitor_;
  worker_ = std::thread([self, setup, monitor, copy, request, keep_directly] {
    std::shared_ptr<fid::Writer> made;
    auto result = std::make_shared<analysis::FidPopulateResult>();
    std::vector<std::string> skipped;
    QString error;
    const auto report = [&](std::size_t i, std::size_t total, const std::string& path) {
      QMetaObject::invokeMethod(
          qApp,
          [self, i, total, path] {
            if (self == nullptr) return;
            self->progress_->setRange(0, static_cast<int>(total));
            self->progress_->setValue(static_cast<int>(i));
            self->status_->setText(tr("Populating: %1").arg(QString::fromStdString(path)));
            if (self->task_ != 0) self->tasks_->progress(self->task_, static_cast<std::int64_t>(i), static_cast<std::int64_t>(total), path);
          },
          Qt::QueuedConnection);
    };
    [&] {
      auto opened = fid::Writer::open(copy);
      if (!opened) {
        error = QString::fromStdString(opened.error().message);
        return;
      }
      made = std::make_shared<fid::Writer>(std::move(*opened));
      std::vector<fid::LibraryRecord> link;
      if (!request.base_library.empty()) {
        if (auto libraries = made->libraries()) {
          for (const fid::LibraryRecord& l : *libraries) {
            if (l.str() == request.base_library) link.push_back(l);
          }
        }
      }
      auto languages = lang::LanguageRegistry::scan(setup->install.root / "Ghidra" / "Processors");
      if (!languages) {
        error = QString::fromStdString(languages.error().message);
        return;
      }
      analysis::FidLibrary library{request.family, request.version, request.variant, request.language, request.compiler_specs, request.source_languages,
                                   setup->install.version};
      auto ingest = analysis::FidIngest::create(*made, library, link, request.common_symbols);
      if (!ingest) {
        error = QString::fromStdString(ingest.error().message);
        return;
      }
      Result<importer::FidPopulateRun> run = fail(Errc::Internal, "not run");
      if (setup->project) {
        auto project = project::Project::open(*setup->project);
        if (!project) {
          error = QString::fromStdString(project.error().message);
          return;
        }
        run = importer::fid_populate_project(**project, request.folder, *languages, *setup->profile, setup->install.root, **ingest, *monitor, report);
      } else {
        auto opinions = lang::read_opinions(setup->install.root / "Ghidra");
        if (!opinions) {
          error = QString::fromStdString(opinions.error().message);
          return;
        }
        const lang::OpinionService service = lang::OpinionService::build(*opinions, *languages);
        const importer::Importer importer(*languages, service, *setup->profile, setup->store_options, setup->install.root);
        std::vector<std::string> problems;
        const std::vector<importer::FidSource> sources = importer::fid_sources(request.files, problems);
        for (std::string& p : problems) skipped.push_back(std::move(p));
        importer::FidAnalysis analysis;
        analysis.install = setup->install.root;
        analysis.default_off = setup->default_off;
        analysis.off = setup->off;
        analysis.on = setup->on;
        analysis.configure = [setup](analysis::Manager& manager) {
          manager.set_decompiler(setup->pool);
          manager.set_overwrite_policy(setup->policy);
        };
        run = importer::fid_populate_files(importer, **ingest, sources, analysis, *monitor, report);
      }
      if (!run) {
        error = QString::fromStdString(run.error().message);
        return;
      }
      for (const importer::FidSkipped& s : run->skipped) skipped.push_back(s.domain_path + ": " + s.reason);
      auto finished = (*ingest)->finish();
      if (!finished) {
        error = QString::fromStdString(finished.error().message);
        return;
      }
      *result = std::move(*finished);
    }();
    std::error_code ec;
    std::filesystem::remove(copy, ec);
    QMetaObject::invokeMethod(
        qApp,
        [self, made, result, skipped = std::move(skipped), error, request, keep_directly]() mutable {
          if (self == nullptr) return;
          self->finish_populate(std::move(made), std::move(result), std::move(skipped), error, std::move(request), keep_directly);
        },
        Qt::QueuedConnection);
  });
  Q_EMIT state_changed();
}

void FidTab::finish_populate(std::shared_ptr<fid::Writer> made, std::shared_ptr<analysis::FidPopulateResult> result, std::vector<std::string> skipped, QString error,
                             FidPopulateRequest request, bool keep_directly) {
  if (worker_.joinable()) worker_.join();
  Q_EMIT state_changed();
  const bool canceled = monitor_ && monitor_->canceled();
  monitor_.reset();
  progress_->hide();
  cancel_->hide();
  refresh();
  if (task_ != 0) {
    const TaskState state = canceled ? TaskState::Canceled : !error.isEmpty() ? TaskState::Failed : TaskState::Succeeded;
    const QString said = canceled ? tr("Stopped; nothing was kept") : !error.isEmpty() ? error
                         : result->library ? tr("%1: %n function(s)", nullptr, result->count(analysis::FidDisposition::Included)).arg(qs(result->library->str()))
                                           : tr("No library made: no program matched");
    tasks_->finish(std::exchange(task_, 0), state, said.toStdString());
  }
  if (canceled) {
    Q_EMIT message(tr("The populate was stopped; nothing was kept."));
    Q_EMIT populated();
    return;
  }
  if (!error.isEmpty()) {
    notify_error(this, tr("Couldn't populate the library"), error);
    Q_EMIT populated();
    return;
  }
  if (!result->library) {
    notify_refusal(this, tr("No library made: no program has the language and compiler asked for"));
    Q_EMIT populated();
    return;
  }
  const QString name = qs(result->library->str());
  if (keep_directly) {
    undo_->push(new FidPopulateCommand(this, writer_, made, name));
    Q_EMIT populated();
    return;
  }
  // Asked when there's someone to ask: over other work it waits in the task list instead.
  const auto wait = [&] {
    Note later;
    later.action = tr("Review");
    later.act = [self = QPointer<FidTab>(this), made, result, skipped, request] {
      if (self == nullptr) return;
      if (auto* w = qobject_cast<MainWindow*>(self->window())) w->editor().show_tab(self);
      self->finish_populate(made, result, skipped, {}, request, false);
    };
    notify(this, tr("%1 is made and waits to be kept").arg(name), Tone::Warning, std::move(later));
    Q_EMIT populated();
  };
  if (!isVisible()) return wait();
  FidResultAnswer answer = ask_fid_result(*result, skipped, qs(file_.filename().string()), this);
  switch (answer.choice) {
    case FidResultAnswer::Choice::Keep: {
      undo_->push(new FidPopulateCommand(this, writer_, made, name));
      // Undo takes the library out again while its step is still the last.
      Note note;
      note.undo = [stack = QPointer<QUndoStack>(undo_), where = QPointer<FidTab>(this), step = undo_->undoText()] {
        if (stack == nullptr) return;
        if (!stack->canUndo() || stack->undoText() != step) return notify_refusal(where, tr("%1 isn't the last change any more: undo it from the Edit menu").arg(step));
        stack->undo();
      };
      const int added = result->count(analysis::FidDisposition::Included);
      notify(this, added == 1 ? tr("%1 added: 1 function; save to keep it.").arg(name) : tr("%1 added: %2 functions; save to keep it.").arg(name).arg(added), Tone::Success,
             std::move(note));
      break;
    }
    case FidResultAnswer::Choice::Again: {
      std::vector<std::string> common = std::move(answer.common_symbols);
      for (const std::string& s : request.common_symbols) {
        if (std::ranges::find(common, s) == common.end()) common.push_back(s);
      }
      request.common_symbols = std::move(common);
      populate(std::move(request));
      return;
    }
    case FidResultAnswer::Choice::Later: return wait();
    case FidResultAnswer::Choice::Discard: Q_EMIT message(tr("The populate's library wasn't kept.")); break;
  }
  Q_EMIT populated();
}

int FidTab::shown_rows() const { return functions_->shown_rows(); }

int FidTab::library_count() const { return libraries_->shown_rows(); }

void FidTab::set_filter(const QString& text) { functions_->set_filter(text); }

int FidTab::choose(int row) const {
  QTreeView* view = functions_->view();
  const QModelIndex at = view->model()->index(row, 0);
  view->selectionModel()->setCurrentIndex(at, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
  return functions_->selected_rows().front();
}

void FidTab::set_flag(int row, int flag, bool on) { set_flags({choose(row)}, flag, on); }

int FidTab::flags_of(int row) const { return rows_->rows[static_cast<std::size_t>(choose(row))].record.flags; }

}  // namespace geryon::ui
