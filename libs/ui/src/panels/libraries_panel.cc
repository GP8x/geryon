#include "libraries_panel.hh"

#include <QHBoxLayout>
#include <QStatusBar>
#include <QToolButton>
#include <QTreeView>

#include <algorithm>
#include <map>

#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_session.hh"

namespace geryon::ui {

namespace {

using changeset::Value;

changeset::Item item(std::string op, Value::Object fields) {
  changeset::Item i;
  i.op = std::move(op);
  i.fields = std::move(fields);
  return i;
}

constexpr std::string_view kUnknown = "<EXTERNAL>";

}  // namespace

LibrariesPanel::LibrariesPanel(settings::Store& store, TablePanel& panel, MainWindow& window, QObject* parent)
    : QObject(parent), store_(store), panel_(panel), window_(window) {
  CommandRegistry& commands = window_.commands();
  const QString category = tr("Libraries");
  QWidget* scope = panel_.view();
  const auto say = [this](const QString& failure) {
    if (!failure.isEmpty()) Q_EMIT message(failure);
  };
  struct Command {
    const char* id;
    QString title;
    std::string_view icon;
    std::function<QString()> run;
    QString tip;
    bool scoped;
  };
  const std::vector<Command> all = {
      {"libraries.add", tr("Add Library Name…"), "plus", [this] { return add(); }, tr("name a library the program needs"), false},
      {"libraries.delete", tr("Delete Library Names"), "trash", [this] { return remove(); }, tr("the selected libraries that hold no external locations"), true},
      {"libraries.set_program", tr("Set Library's Program…"), "link", [this] { return set_program(); }, tr("the program of this project the library is"), false},
      {"libraries.clear_program", tr("Clear Library's Program"), "unlink", [this] { return clear_program(); }, tr("the selected libraries stand for no program"), false},
      {"libraries.move_up", tr("Move Library Up"), "arrow-up", [this] { return move(true); }, tr("earlier in the search order"), false},
      {"libraries.move_down", tr("Move Library Down"), "arrow-down", [this] { return move(false); }, tr("later in the search order"), false},
  };
  for (const Command& c : all) {
    const auto run = [this, act = c.run] {
      if (fresh_) fresh_();
      return act();
    };
    commands.add(QString::fromLatin1(c.id), c.title, category, [run, say] { say(run()); }, c.icon, c.scoped ? scope : nullptr);
    QToolButton* b = bar_icon(c.icon, c.title, c.tip, &panel_);
    b->setObjectName(QString::fromLatin1(c.id));
    panel_.bar()->addWidget(b);
    connect(b, &QToolButton::clicked, this, [run, say] { say(run()); });
  }
}

LibrariesPanel::~LibrariesPanel() = default;

TableRows LibrariesPanel::rows(ListingView& view, std::shared_ptr<ProgramDocument> document) {
  view_ = &view;
  document_ = document;
  const program::SymbolTable& st = view.model().symbols();
  rows_ = std::make_shared<std::vector<Row>>();
  std::map<std::int64_t, int> held;
  for (const program::Symbol& s : st.all()) {
    if (s.type == st.label_type || s.type == st.function_type) ++held[s.parent];
  }
  std::vector<std::pair<std::pair<int, std::int64_t>, Row>> libraries;
  for (const program::Symbol& s : st.all()) {
    if (s.type != st.library_type) continue;
    Row r;
    r.name = st.name(s);
    r.path = s.library_path.value_or(std::string());
    r.locations = held[s.id];
    // getLibrarySymbolList's order: the stored ordinal, then the id.
    libraries.push_back({{s.library_ordinal.value_or(-1), s.id}, std::move(r)});
  }
  std::ranges::sort(libraries, {}, [](const auto& l) { return l.first; });
  for (std::size_t i = 0; i < libraries.size(); ++i) {
    libraries[i].second.ordinal = static_cast<int>(i);
    rows_->push_back(std::move(libraries[i].second));
  }
  const auto row = [rows = rows_](int r) -> const Row& { return (*rows)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows_->size());
  t.columns = {
      {"order", tr("Order"), [row](int r) { return QString::number(row(r).ordinal); }, [row](int a, int b) { return row(a).ordinal < row(b).ordinal; }, true},
      {"name", tr("Name"), [row](int r) { return QString::fromStdString(row(r).name); }, {}, false, true},
      {"program", tr("Program"), [row](int r) { return QString::fromStdString(row(r).path); }},
      {"locations", tr("Locations"), [row](int r) { return QString::number(row(r).locations); }, [row](int a, int b) { return row(a).locations < row(b).locations; }, true},
  };
  t.stretch = "program";
  t.identity = [row](int r) { return QString::fromStdString(row(r).name); };
  if (reselect_) {
    const auto it = std::ranges::find_if(*rows_, [&](const Row& r) { return r.name == *reselect_; });
    if (it != rows_->end()) {
      const int at = static_cast<int>(it - rows_->begin());
      QMetaObject::invokeMethod(this, [this, at] { panel_.select_row(at); }, Qt::QueuedConnection);
    }
    reselect_.reset();
  }
  return t;
}

std::vector<const LibrariesPanel::Row*> LibrariesPanel::selected() const {
  std::vector<const Row*> out;
  for (const int r : panel_.selected_rows()) {
    if (r >= 0 && static_cast<std::size_t>(r) < rows_->size()) out.push_back(&(*rows_)[static_cast<std::size_t>(r)]);
  }
  return out;
}

QString LibrariesPanel::ask(const ui::Prompt& p) {
  if (!answers_.empty()) {
    QString a = answers_.front();
    answers_.erase(answers_.begin());
    return a;
  }
  return ui::prompt(&window_, p).value_or(QString());
}

QString LibrariesPanel::apply(const changeset::ChangeSet& cs) {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  if (doc == nullptr || view_ == nullptr) return tr("No program is open");
  if (cs.items.empty()) return {};
  auto done = doc->apply_changeset(cs);
  return done ? QString() : QString::fromStdString(done.error().message);
}

QString LibrariesPanel::add() {
  if (view_ == nullptr) return tr("No program is open");
  const auto taken = [this](const QString& name) {
    return std::ranges::any_of(*rows_, [&](const Row& r) { return r.name == name.toStdString(); }) ? tr("A library named %1 already exists").arg(name) : QString();
  };
  ui::Prompt p;
  p.title = tr("Add an external library?");
  p.accept = tr("Add library");
  p.hint = tr("As programs ask for it: libc.so.6, KERNEL32.DLL");
  p.check = [taken](const QString& typed) { return taken(typed.trimmed()); };
  const QString name = ask(p).trimmed();
  if (name.isEmpty()) return {};
  // AddExternalNameCmd: a name that's there already is left as it is.
  if (const QString why = taken(name); !why.isEmpty()) return why;
  changeset::ChangeSet cs;
  cs.label = "Add External Program Name";
  cs.items.push_back(item("external_library", {{"name", Value::text(name.toStdString())}}));
  return apply(cs);
}

QString LibrariesPanel::remove() {
  // Delete External Program Name: those holding locations stay, said so.
  changeset::ChangeSet cs;
  cs.label = "Delete External Program Name";
  QStringList kept;
  if (selected().empty()) return tr("Choose a library first");
  for (const Row* r : selected()) {
    if (r->locations > 0) {
      kept << QString::fromStdString(r->name);
      continue;
    }
    cs.items.push_back(item("library_remove", {{"name", Value::text(r->name)}}));
  }
  const QString failed = apply(cs);
  if (!failed.isEmpty()) return failed;
  if (!kept.isEmpty()) return tr("These hold external locations, so they stay: %1").arg(kept.join(QStringLiteral(", ")));
  return {};
}

QString LibrariesPanel::set_program() {
  const auto chosen = selected();
  if (chosen.size() != 1) return tr("Choose one library");
  // Kept apart from the rows, which can be read again while the pick is open.
  const std::string name = chosen.front()->name;
  const std::string linked_path = chosen.front()->path;
  if (name == kUnknown) return tr("%1 stands for no program").arg(QString::fromStdString(name));
  // A program of this project (SetExternalNameCmd), the one named like the library first, or none.
  QStringList programs;
  if (const project::Project* p = window_.session().project()) {
    (void)p->walk([&](std::string_view, const std::vector<project::FileEntry>& files) {
      for (const project::FileEntry& f : files) {
        if (f.item.content_type == "Program") programs << QString::fromStdString(f.path);
      }
    });
  }
  QString path;
  if (!answers_.empty()) {
    path = answers_.front().trimmed();
    answers_.erase(answers_.begin());
  } else {
    // None first, then each program by its name, its folder beside it.
    const QString like = QString::fromStdString(name);
    const QString now = QString::fromStdString(linked_path);
    ui::Pick k;
    k.title = tr("Which program is %1?").arg(like);
    k.icon = "link";
    k.rows.push_back({tr("None"), tr("%1 stands for no program").arg(like), {}, std::nullopt});
    int named = -1, linked = -1;
    for (qsizetype i = 0; i < programs.size(); ++i) {
      const QString& program = programs.at(i);
      const qsizetype slash = program.lastIndexOf(QLatin1Char('/'));
      k.rows.push_back({program.mid(slash + 1), slash <= 0 ? QStringLiteral("/") : program.left(slash), {}, std::nullopt});
      if (named < 0 && program.endsWith(QLatin1Char('/') + like)) named = static_cast<int>(i) + 1;
      if (program == now) linked = static_cast<int>(i) + 1;
    }
    k.current = named >= 0 ? named : std::max(linked, 0);
    const std::optional<int> picked = ui::pick(&window_, k);
    if (!picked) return {};
    if (*picked == 0) {
      if (linked_path.empty()) return {};
      changeset::ChangeSet cs;
      cs.label = "Clear External Program Associations";
      cs.items.push_back(item("external_library", {{"name", Value::text(name)}}));
      return apply(cs);
    }
    path = programs.at(*picked - 1);
  }
  if (path.isEmpty() || path.toStdString() == linked_path) return {};
  changeset::ChangeSet cs;
  cs.label = "Set External Name Association";
  cs.items.push_back(item("external_library", {{"name", Value::text(name)}, {"path", Value::text(path.toStdString())}}));
  return apply(cs);
}

QString LibrariesPanel::clear_program() {
  changeset::ChangeSet cs;
  cs.label = "Clear External Program Associations";
  for (const Row* r : selected()) {
    if (r->name != kUnknown && !r->path.empty()) cs.items.push_back(item("external_library", {{"name", Value::text(r->name)}}));
  }
  if (cs.items.empty()) return selected().empty() ? tr("Choose a library first") : tr("No program is set there to clear");
  return apply(cs);
}

bool LibrariesPanel::can_move(bool up) const {
  const auto chosen = selected();
  if (chosen.size() != 1) return false;
  const Row& row = *chosen.front();
  if (row.name == kUnknown) return false;  // UNKNOWN keeps its place
  if (up) return row.ordinal > 0 && (*rows_)[static_cast<std::size_t>(row.ordinal - 1)].name != kUnknown;
  return row.ordinal + 1 < static_cast<int>(rows_->size());
}

QString LibrariesPanel::move(bool up) {
  if (selected().size() != 1) return tr("Choose one library first");
  if (!can_move(up)) return up ? tr("%1 can't go further up").arg(QString::fromStdString(selected().front()->name)) : tr("%1 can't go further down").arg(QString::fromStdString(selected().front()->name));
  const Row& row = *selected().front();
  const std::string name = row.name;
  changeset::ChangeSet cs;
  cs.label = "Adjust Library Order";
  cs.items.push_back(item("library_order", {{"name", Value::text(name)}, {"ordinal", Value::integer(row.ordinal + (up ? -1 : 1))}}));
  // The row follows the library to its new place once the rows are read again.
  reselect_ = name;
  const QString failed = apply(cs);
  if (!failed.isEmpty()) reselect_.reset();
  return failed;
}

}  // namespace geryon::ui
