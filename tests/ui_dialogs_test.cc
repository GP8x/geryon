// What the GUI asks before it changes or removes something: Enter keeps things as they are,
// Escape or closing a box goes nowhere, a failure keeps what was typed, and nothing is asked
// twice.
#include <doctest/doctest.h>

#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QRadioButton>
#include <QSpinBox>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QInputDialog>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QSignalSpy>
#include <QTest>
#include <QToolButton>
#include <QTreeWidget>

#include <archive.h>
#include <archive_entry.h>

#include <algorithm>
#include <chrono>
#include <atomic>
#include <thread>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "geryon/edit/editor.hh"
#include "geryon/formats/fid/fid_writer.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/cparse/parser_profiles.hh"
#include "geryon/compat/compat.hh"
#include "geryon/project/lock.hh"
#include "geryon/project/project.hh"
#include "geryon/project/project_state.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/archive_registry.hh"
#include "geryon/ui/code_editor_tab.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/container_tab.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/fid_tab.hh"
#include "geryon/ui/field_header.hh"
#include "geryon/ui/finder_rows.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/layout_manager.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/native_import_dialog.hh"
#include "geryon/ui/parse_c_dialog.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/tasks.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::answer_modals;
using test::click;
using test::press;
using test::type_in;
using test::wait_until;

namespace {

/// The corpus's hello in a copy of its project, open in the window; null without the corpus.
std::shared_ptr<ui::ProgramDocument> open_hello(Gui& gui, TempDir& d) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr"))) return nullptr;
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  REQUIRE(gui.window->open_project(d.path() / (stem + ".gpr")));
  const QString program = QString::fromStdString("/" + stem + "/O2g/hello");
  gui.window->open_program(program);
  REQUIRE(wait_until([&] { return gui.window->has_program(program) && gui.window->current_document() != nullptr && gui.window->current_document()->loaded(); }));
  gui.window->show();
  return gui.window->current_document();
}

std::string read(const std::filesystem::path& file) {
  std::ifstream in(file, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void write(const std::filesystem::path& file, const std::string& text) {
  std::filesystem::create_directories(file.parent_path());
  std::ofstream(file, std::ios::binary) << text;
}

/// A .tgz of these files.
std::string tgz(const std::vector<std::pair<std::string, std::string>>& files) {
  std::vector<char> out(1 << 20);
  std::size_t used = 0;
  archive* a = archive_write_new();
  archive_write_set_format(a, ARCHIVE_FORMAT_TAR_PAX_RESTRICTED);
  archive_write_add_filter(a, ARCHIVE_FILTER_GZIP);
  archive_write_open_memory(a, out.data(), out.size(), &used);
  for (const auto& [path, data] : files) {
    archive_entry* e = archive_entry_new();
    archive_entry_set_pathname(e, path.c_str());
    archive_entry_set_filetype(e, AE_IFREG);
    archive_entry_set_perm(e, 0644);
    archive_entry_set_size(e, static_cast<la_int64_t>(data.size()));
    archive_write_header(a, e);
    archive_write_data(a, data.data(), data.size());
    archive_entry_free(e);
  }
  archive_write_close(a);
  archive_write_free(a);
  return {out.data(), used};
}

/// Picks a file or folder in a file dialog.
test::Answer choose_path(const std::filesystem::path& path) {
  return [path](QWidget* w) {
    auto* chooser = qobject_cast<QFileDialog*>(w);
    if (chooser == nullptr) {
      FAIL_CHECK("not a file dialog: " << w->windowTitle().toStdString());
      return;
    }
    // A folder is chosen by going into it, a file by its name there.
    if (std::filesystem::is_directory(path)) {
      chooser->setDirectory(QString::fromStdString(path.string()));
    } else {
      chooser->setDirectory(QString::fromStdString(path.parent_path().string()));
      chooser->selectFile(QString::fromStdString(path.filename().string()));
    }
    QMetaObject::invokeMethod(chooser, "accept");
  };
}

/// What a run of answers met, for a failure's message.
std::string seen(const test::Met& met) {
  return (met.titles.join(QStringLiteral(" | ")) + QStringLiteral(" (defaults: ") + met.defaults.join(QStringLiteral(", ")) +
          QStringLiteral("; stuck %1, extra %2)").arg(met.stuck).arg(met.extra))
      .toStdString();
}

QAction* action_named(QMenu& menu, const QString& text) {
  for (QAction* a : menu.actions()) {
    if (a->text() == text) return a;
    if (a->menu() != nullptr) {
      if (QAction* inner = action_named(*a->menu(), text)) return inner;
    }
  }
  return nullptr;
}

/// Does `then` after `first`, in one answer.
test::Answer both(test::Answer first, test::Answer then) {
  return [first = std::move(first), then = std::move(then)](QWidget* w) {
    first(w);
    then(w);
  };
}

template <typename T>
T* child(QWidget* w, const char* name) {
  T* found = w->findChild<T*>(QString::fromLatin1(name));
  if (found == nullptr) FAIL_CHECK("no " << name << " in " << w->windowTitle().toStdString());
  return found;
}


}  // namespace

TEST_CASE("Enter on Delete Memory Block keeps the block" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  auto* view = gui.window->current_view();
  REQUIRE(view != nullptr);
  const program::MemoryBlock* block = doc->program().block_at(view->cursor_address());
  REQUIRE(block != nullptr);
  const std::string name = block->name;
  const auto met = answer_modals({press(Qt::Key_Return)});
  gui.window->commands().action(QStringLiteral("memory.remove"))->trigger();
  CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
  CHECK(met->stuck == 0);
  CHECK(doc->program().block_at(view->cursor_address()) != nullptr);
  CHECK_FALSE(doc->can_undo());
  // Its own button still deletes it.
  const auto yes = answer_modals({click(QStringLiteral("Delete block"))});
  gui.window->commands().action(QStringLiteral("memory.remove"))->trigger();
  CHECK_MESSAGE(yes->titles.size() == 1, seen(*yes));
  CHECK(doc->can_undo());
  CHECK(std::ranges::none_of(doc->program().blocks(), [&](const program::MemoryBlock& b) { return b.name == name; }));
}

TEST_CASE("Enter on Reset Format and Delete Layout keeps the format and the layout" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr || !test::real_ghidra()) return;
  REQUIRE(gui.store->set(ui::keys::field_header_show.name, true, settings::Scope::User));
  QCoreApplication::processEvents();
  auto* view = gui.window->current_view();
  REQUIRE(view != nullptr);
  ui::FieldHeader* header = view->field_header();
  REQUIRE(header != nullptr);
  using listing::Formats;
  // A field gone: the layout in use is one of the user's from then on.
  header->edit([](Formats& out) { out.remove_field(Formats::CodeUnit, 0, 0); });
  const std::string edited = view->model().formats().to_toml("x");
  REQUIRE(edited != view->model().default_formats().to_toml("x"));
  ui::LayoutManager& layouts = gui.window->layouts();
  const QString mine = layouts.current_id();
  REQUIRE(std::ranges::any_of(layouts.layouts(), [&](const ui::LayoutManager::Entry& e) { return e.id == mine && !e.builtin; }));
  {
    ui::ItemMenu menu;
    header->fill_menu(menu, header->place_at(header->box(0, 0).center().toPoint()));
    QAction* reset = action_named(menu, QStringLiteral("Reset Format"));
    REQUIRE(reset != nullptr);
    const auto met = answer_modals({press(Qt::Key_Return)});
    reset->trigger();
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK(view->model().formats().to_toml("x") == edited);
  }
  {
    ui::ItemMenu menu;
    header->fill_layouts(menu);
    QAction* remove = action_named(menu, QStringLiteral("Delete Layout"));
    REQUIRE(remove != nullptr);
    const auto met = answer_modals({press(Qt::Key_Return)});
    remove->trigger();
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK(layouts.current_id() == mine);
    CHECK(std::ranges::any_of(layouts.layouts(), [&](const ui::LayoutManager::Entry& e) { return e.id == mine; }));
  }
}

TEST_CASE("Edit Library Paths: Enter on Reset keeps the list, Escape on Add adds nothing, and a failed save keeps the dialog") {
  TempDir d;
  auto project = project::Project::create({d.path(), "Paths"});
  REQUIRE(project);
  const auto rows = [](QWidget* dialog) {
    std::vector<std::string> out;
    auto* table = dialog->findChild<QTreeWidget*>();
    if (table == nullptr) return out;
    for (int i = 0; i < table->topLevelItemCount(); ++i) out.push_back(table->topLevelItem(i)->text(0).toStdString());
    return out;
  };
  const auto press_tip = [](QWidget* dialog, const char* tip) {
    for (QPushButton* b : dialog->findChildren<QPushButton*>()) {
      if (b->toolTip() == QString::fromUtf8(tip)) return b->click();
    }
    FAIL_CHECK("no button " << tip);
  };
  const auto remove_first = [&](QWidget* dialog) {
    auto* table = dialog->findChild<QTreeWidget*>();
    table->setCurrentItem(table->topLevelItem(0));
    press_tip(dialog, "Take the selected paths off the list");
  };
  // Save paths, or Cancel.
  const auto finish = [](bool save) {
    return [save](QWidget* dialog) {
      auto* form = qobject_cast<ui::FormDialog*>(dialog);
      if (form != nullptr) {
        (save ? form->accept_button() : form->cancel_button())->click();
      } else {
        FAIL_CHECK("not the paths' dialog: " << dialog->windowTitle().toStdString());
      }
    };
  };
  const auto saved = [&] {
    auto paths = project::saved_strings((*project)->locator(), project::kLoaderOptionsState, project::kLibrarySearchPaths);
    REQUIRE(paths);
    return *paths ? **paths : std::vector<std::string>{};
  };

  // Defaults fills the list; only Save paths saves it.
  {
    std::vector<std::string> after, meanwhile;
    const auto met = answer_modals({[&](QWidget* w) {
      remove_first(w);
      press_tip(w, "Fill the list with the default paths; nothing is saved until you save it");
      after = rows(w);
      meanwhile = saved();
      finish(true)(w);
    }});
    ui::edit_library_paths(nullptr, **project, {"/a", "/b", "/c"});
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK(met->stuck == 0);
    CHECK(after == std::vector<std::string>{"/a", "/b", "/c"});
    CHECK(meanwhile.empty());
    CHECK(saved() == std::vector<std::string>{"/a", "/b", "/c"});
  }
  // Add, then Escape: neither way of adding is taken.
  {
    std::vector<std::string> after;
    const auto met = answer_modals({[&](QWidget* w) { press_tip(w, "Add a path"); }, press(Qt::Key_Escape),
                                    [&](QWidget* w) {
                                      after = rows(w);
                                      finish(false)(w);
                                    }});
    ui::edit_library_paths(nullptr, **project, {"/a", "/b", "/c"});
    REQUIRE_MESSAGE(met->titles.size() == 3, seen(*met));
    CHECK(met->titles[1] == QStringLiteral("Add which path?"));
    CHECK(met->titles[2] == QStringLiteral("Library search paths for Paths"));
    CHECK(met->stuck == 0);
    CHECK(met->extra == 0);
    CHECK(after == std::vector<std::string>{"/a", "/b", "/c"});
  }
  // The project's state can't be written: Save paths says so in a strip, and the dialog stays
  // with the list as edited.
  {
    const std::filesystem::path state = (*project)->locator().sidecar() / "projectState";
    std::filesystem::remove(state);
    std::filesystem::create_directories(state / "in-the-way");
    std::vector<std::string> after;
    bool said = false;
    const auto met = answer_modals({[&](QWidget* w) {
      remove_first(w);
      finish(true)(w);
      const QWidget* strip = w->findChild<QWidget*>(QStringLiteral("LibraryPathsUnsaved"));
      said = strip != nullptr && strip->isVisible();
      after = rows(w);
      finish(false)(w);
    }});
    ui::edit_library_paths(nullptr, **project, {"/a", "/b", "/c"});
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK(said);
    CHECK(met->stuck == 0);
    CHECK(met->extra == 0);
    CHECK(after == std::vector<std::string>{"/b", "/c"});  // from the defaults, the saved list gone
  }
}

TEST_CASE("Enter on an extract that would write over files keeps them") {
  Gui gui;
  TempDir d;
  d.write("pack.tgz", tgz({{"a.txt", "from the archive\n"}, {"b.txt", "b\n"}}));
  ui::ProjectSession& session = gui.window->session();
  REQUIRE(session.create(d.path(), "Containers"));
  ui::ContainerTab* tab = gui.window->open_container(QString::fromStdString((d.path() / "pack.tgz").string()));
  REQUIRE(tab != nullptr);
  REQUIRE(wait_until([&] { return tab->rows().size() == 2; }, 30000));
  write(d.path() / "out/a.txt", "mine\n");
  QToolButton* extract = nullptr;
  for (QToolButton* b : tab->findChildren<QToolButton*>()) {
    if (b->text() == QStringLiteral("Extract…")) extract = b;
  }
  REQUIRE(extract != nullptr);
  const auto met = answer_modals({choose_path(d.path() / "out"), press(Qt::Key_Return)});
  extract->click();
  REQUIRE_MESSAGE(met->titles.size() == 2, (seen(*met) + " / " + tab->status().toStdString()));
  CHECK(met->titles[1].startsWith(QStringLiteral("Replace 1 file in ")));
  CHECK(met->defaults.value(1) == QStringLiteral("Cancel"));
  CHECK(read(d.path() / "out/a.txt") == "mine\n");
  CHECK_FALSE(std::filesystem::exists(d.path() / "out/b.txt"));
}

TEST_CASE("Escape on Stack Depth Change or Function Purge sets neither" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  auto* view = gui.window->current_view();
  REQUIRE(view != nullptr);
  const listing::ListingModel& m = doc->listing();
  // A call to a function's entry.
  std::optional<program::Address> call;
  for (const auto& [from, refs] : m.references().from()) {
    for (const program::Reference& r : refs) {
      if (m.ref_type_name(r.type).find("CALL") == std::string::npos) continue;
      if (const program::Function* f = m.function_containing(r.to); f != nullptr && f->entry == r.to && m.defined_unit(from) && m.defined_unit(from)->instruction) call = from;
    }
    if (call) break;
  }
  REQUIRE(call);
  view->go_to(*call);
  REQUIRE(view->cursor_address() == *call);
  QAction* set = gui.window->commands().action(QStringLiteral("edit.stack_depth"));
  REQUIRE(set != nullptr);
  // One card: the value, and which of the two it sets.
  const auto met = answer_modals({both(
      [](QWidget* w) {
        if (auto* field = child<QSpinBox>(w, "PromptField")) field->setValue(8);
      },
      press(Qt::Key_Escape))});
  set->trigger();
  CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
  CHECK(met->stuck == 0);
  CHECK_FALSE(doc->can_undo());
  // Closing it is the same.
  const auto closed = answer_modals({[](QWidget* w) { w->close(); }});
  set->trigger();
  CHECK_MESSAGE(closed->titles.size() == 1, seen(*closed));
  CHECK_FALSE(doc->can_undo());
  // Its choices still set what they say.
  const auto chosen = answer_modals({type_in(QStringLiteral("8"))});
  set->trigger();
  CHECK_MESSAGE(chosen->titles.size() == 1, seen(*chosen));
  CHECK(doc->can_undo());
  CHECK(doc->undo_name() == QStringLiteral("Set Stack Depth Change"));
  REQUIRE(doc->undo());
  const auto purge = answer_modals({[](QWidget* w) {
    for (QRadioButton* r : w->findChildren<QRadioButton*>()) {
      if (r->text().endsWith(QStringLiteral("'s purge"))) r->click();
    }
    if (auto* field = child<QSpinBox>(w, "PromptField")) field->setValue(4);
    click(QStringLiteral("Set change"))(w);
  }});
  set->trigger();
  CHECK_MESSAGE(purge->titles.size() == 1, seen(*purge));
  CHECK(doc->undo_name() == QStringLiteral("Set Function Purge"));
}

TEST_CASE("Delete Archive removes a file archive open for editing, and one someone else holds stays open with its file") {
  Gui gui;
  TempDir d;
  ui::ArchiveRegistry& archives = gui.window->workspace().archives();
  ui::DataTypesPanel* panel = gui.window->program_panels().data_types();
  const std::filesystem::path alpha_file = d.path() / "alpha.gdt";
  auto alpha = archives.create({false, alpha_file.string()}, std::nullopt);
  REQUIRE(alpha);
  REQUIRE((*alpha)->editable());
  REQUIRE(std::filesystem::exists(alpha_file));
  // The selection's menu, kept while its action runs.
  const auto delete_it = [&](const char* root, ui::ItemMenu& menu) {
    REQUIRE(panel->select(QString::fromUtf8(root), "/"));
    panel->fill_menu(menu);
    QAction* remove = action_named(menu, QStringLiteral("Delete Archive…"));
    REQUIRE(remove != nullptr);
    return remove;
  };
  {
    ui::ItemMenu menu;
    QAction* remove = delete_it("alpha", menu);
    const auto met = answer_modals({click(QStringLiteral("Delete archive"))});
    remove->trigger();
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK(met->extra == 0);
    CHECK_FALSE(std::filesystem::exists(alpha_file));
    CHECK(archives.find({false, alpha_file.string()}) == nullptr);
  }
  // Another holds beta's update lock: it can't be deleted, and stays open.
  const std::filesystem::path beta_file = d.path() / "beta.gdt";
  auto beta = archives.create({false, beta_file.string()}, std::nullopt);
  REQUIRE(beta);
  REQUIRE(archives.profile() != nullptr);
  REQUIRE((*beta)->close_for_editing(*archives.profile(), db::unpack_options(*gui.store)));
  auto other = project::FileLock::acquire(beta_file, "u");
  REQUIRE(other);
  {
    ui::ItemMenu menu;
    QAction* remove = delete_it("beta", menu);
    // Why not is a toast: no second card.
    const auto met = answer_modals({click(QStringLiteral("Delete archive"))});
    remove->trigger();
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK(met->extra == 0);
    CHECK(std::filesystem::exists(beta_file));
    CHECK(archives.find({false, beta_file.string()}) != nullptr);
  }
}

TEST_CASE("Save As in a code editor asks before it writes over a file") {
  Gui gui;
  TempDir d;
  d.write("a.h", "int a;\n");
  d.write("b.h", "keep me\n");
  ui::CodeEditorTab* tab = gui.window->open_code_editor(d.path() / "a.h", 1);
  REQUIRE(tab != nullptr);
  const QString b = QString::fromStdString((d.path() / "b.h").string());
  {
    // Enter doesn't take the red Replace: the prompt stays up until it's closed.
    const auto met = answer_modals({type_in(b)});
    tab->save_as_asked();
    CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
    CHECK(met->stuck == 1);
    CHECK(read(d.path() / "b.h") == "keep me\n");
    CHECK(tab->file() == d.path() / "a.h");
  }
  {
    // Its click does.
    const auto met = answer_modals({[&](QWidget* w) {
      if (auto* field = child<QLineEdit>(w, "PromptField")) field->setText(b);
      click("Replace")(w);
    }});
    tab->save_as_asked();
    CHECK(read(d.path() / "b.h") == "int a;\n");
    CHECK(tab->file() == d.path() / "b.h");
  }
  // A new name asks nothing more.
  const QString c = QString::fromStdString((d.path() / "c.h").string());
  const auto met = answer_modals({type_in(c)});
  tab->save_as_asked();
  CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
  CHECK(read(d.path() / "c.h") == "int a;\n");
}

TEST_CASE("Revert to Saved Version asks once, and a revert that fails leaves the program open" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  const QString path = doc->path();
  REQUIRE(doc->back_up());
  ui::ProjectSession& session = gui.window->session();
  auto entry = session.project()->real_file(path.toStdString());
  REQUIRE(entry);
  const std::vector<int> kept = session.project()->backups(*entry);
  REQUIRE_FALSE(kept.empty());
  const auto reopened = [&] {
    return wait_until([&] { return gui.window->has_program(path) && gui.window->current_document() != nullptr && gui.window->current_document()->loaded(); });
  };

  // The kept version can't be copied in: the program opens again, as it was.
  int newest = -1;
  for (const auto& e : std::filesystem::directory_iterator(entry->item.data_dir)) {
    const std::string name = e.path().filename().string();
    if (name.starts_with("db.") && name.ends_with(".gbf")) newest = std::max(newest, std::stoi(name.substr(3)));
  }
  REQUIRE(newest >= 0);
  const std::filesystem::path in_the_way = entry->item.data_dir / ("db." + std::to_string(newest + 1) + ".gbf.tmp");
  std::filesystem::create_directories(in_the_way / "x");
  CHECK_FALSE(gui.window->edit_commands().revert_to_saved(doc, kept.back()).isEmpty());
  std::filesystem::remove_all(in_the_way);
  doc.reset();
  REQUIRE(reopened());
  doc = gui.window->current_document();

  // Unsaved changes: the picker says they're lost, and nothing asks again.
  const program::Function* some = nullptr;
  for (const program::Function& f : doc->listing().functions().all()) {
    if (!f.external && !f.thunked) some = &f;
  }
  REQUIRE(some != nullptr);
  REQUIRE(doc->edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(some->entry, edit::CommentKind::Pre, std::string("gone after the revert")); }));
  REQUIRE(doc->unsaved());
  QString accepted;
  const auto met = answer_modals({[&](QWidget* w) {
    auto* accept = child<QPushButton>(w, "PickerAccept");
    if (accept == nullptr) {
      FAIL_CHECK("not the picker: " << w->windowTitle().toStdString());
      return press(Qt::Key_Escape)(w);
    }
    accepted = accept->text();
    accept->click();
  }});
  gui.window->commands().action(QStringLiteral("program.revert_saved"))->trigger();
  CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
  CHECK(met->extra == 0);
  CHECK(accepted == QStringLiteral("Revert and lose changes"));
  CHECK(met->defaults == QStringList{QStringLiteral("Cancel")});  // red: Enter keeps the changes
  doc.reset();
  REQUIRE(reopened());
  CHECK_FALSE(gui.window->current_document()->unsaved());
}

TEST_CASE("Enter on Populate Running keeps the populate going" * doctest::timeout(600)) {
  namespace fid = formats::fid;
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path library = corpus / "bin/archive/x86_64-w64-mingw32/O2g/libcorpus.a";
  if (!std::filesystem::exists(library) || !test::real_ghidra()) return;
  Gui gui;
  TempDir d;
  const std::filesystem::path file = d.path() / "made.fidb";
  {
    auto w = fid::Writer::create();
    REQUIRE(w);
    auto lib = w->add_library("libc", "1", "x64", "12.2", "x86:LE:64:default", 1, 4, "", "");
    REQUIRE(lib);
    REQUIRE(w->add_function(*lib, fid::HashQuad{12, 77, 3, -5}, "memcpy", 0x1000, "/libc/memcpy.o", true));
    REQUIRE(w->save_packed(file));
  }
  ui::FidTab* tab = gui.window->open_fid(file);
  REQUIRE(tab != nullptr);
  ui::FidPopulateRequest request;
  request.family = "corpus";
  request.version = "1";
  request.variant = "O2g";
  request.language = "x86:LE:64:default";
  request.files = {library};
  QSignalSpy done(tab, &ui::FidTab::populated);
  tab->populate(request, true);
  REQUIRE(tab->busy());
  const auto met = answer_modals({press(Qt::Key_Return)});
  const bool closed = tab->settle();
  CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
  CHECK_FALSE(closed);
  // Not stopped: it ends as it would have.
  REQUIRE(wait_until([&] { return !done.isEmpty(); }, 300000));
  CHECK(tab->library_count() == 2);
}

TEST_CASE("A Function ID database's tab closed without saving goes without a word about its changes") {
  namespace fid = formats::fid;
  Gui gui;
  TempDir d;
  const std::filesystem::path file = d.path() / "made.fidb";
  {
    auto w = fid::Writer::create();
    REQUIRE(w);
    auto lib = w->add_library("libc", "1", "x64", "12.2", "x86:LE:64:default", 1, 4, "", "");
    REQUIRE(lib);
    REQUIRE(w->add_function(*lib, fid::HashQuad{12, 77, 3, -5}, "memcpy", 0x1000, "/libc/memcpy.o", true));
    REQUIRE(w->save_packed(file));
  }
  ui::FidTab* tab = gui.window->open_fid(file);
  REQUIRE(tab != nullptr);
  tab->set_flag(0, fid::FunctionRecord::kForceSpecific, true);
  REQUIRE(tab->modified());
  const auto met = answer_modals({click(QStringLiteral("Don't save"))});
  Q_EMIT gui.window->editor().close_requested(tab);
  CHECK_MESSAGE(met->titles == QStringList{QStringLiteral("Save changes to made.fidb?")}, seen(*met));
  // What it says from here on is said by a tab half gone.
  QPointer<ui::FidTab> going(tab);
  QObject watcher;
  int said = 0;
  QObject::connect(tab, &ui::FidTab::modified_changed, &watcher, [&said] { ++said; });
  QObject::connect(tab, &ui::FidTab::title_changed, &watcher, [&said] { ++said; });
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  REQUIRE(going == nullptr);
  CHECK(said == 0);
  auto db = fid::Database::open(file, false);
  REQUIRE(db);
  auto found = (*db)->functions_by_full_hash(77);
  REQUIRE(found);
  REQUIRE(found->size() == 1);
  CHECK_FALSE(found->front().force_specific());  // not kept
}

// --- The shared card, prompt and pick ------------------------------------------------------


TEST_CASE("A card: Enter takes its act, Escape and its close button cancel, and Enter on a destructive card cancels") {
  Gui gui;
  QWidget* w = gui.window.get();
  ui::Ask a;
  a.title = QStringLiteral("Open links in the program they point into?");
  a.body = QStringLiteral("<b>0x00401a20</b> is in <b>libc.so.6</b>.");
  a.accept = QStringLiteral("Open libc.so.6");
  auto met = answer_modals({press(Qt::Key_Return)});
  CHECK(ui::ask(w, a).answer == ui::Answer::Accept);
  CHECK(met->titles == QStringList{a.title});
  CHECK(met->defaults == QStringList{a.accept});
  met = answer_modals({press(Qt::Key_Escape)});
  CHECK(ui::ask(w, a).answer == ui::Answer::Cancel);
  met = answer_modals({[](QWidget* card) {
    if (auto* close = child<QToolButton>(card, "CardClose")) close->click();
  }});
  CHECK(ui::ask(w, a).answer == ui::Answer::Cancel);
  CHECK(met->stuck == 0);

  ui::Ask d;
  d.kind = ui::AskKind::Destructive;
  d.title = QStringLiteral("Delete 3 bookmarks?");
  d.accept = QStringLiteral("Delete");
  met = answer_modals({press(Qt::Key_Return)});
  CHECK(ui::ask(w, d).answer == ui::Answer::Cancel);
  CHECK(met->defaults == QStringList{QStringLiteral("Cancel")});
  met = answer_modals({click(QStringLiteral("Delete"))});
  CHECK(ui::ask(w, d).answer == ui::Answer::Accept);

  // The way out that loses something, on the left.
  ui::Ask s;
  s.kind = ui::AskKind::Warning;
  s.title = QStringLiteral("Save heap_lists before closing?");
  s.accept = QStringLiteral("Save");
  s.lose = QStringLiteral("Don't Save");
  met = answer_modals({click(QStringLiteral("Don't Save"))});
  CHECK(ui::ask(w, s).answer == ui::Answer::Lose);
  CHECK(met->stuck == 0);
  CHECK(met->extra == 0);
}

TEST_CASE("A card's rows: the one chosen comes back, a red one makes Enter cancel, and the tick is kept") {
  Gui gui;
  QWidget* w = gui.window.get();
  ui::Ask a;
  a.title = QStringLiteral("Paste 3 functions into heap_lists?");
  a.rows = {{QStringLiteral("Keep both"), QStringLiteral("Those of the same name get a number.")},
            {QStringLiteral("Replace"), QStringLiteral("Those of the same name are replaced."), true}};
  a.accept = QStringLiteral("Paste");
  a.tick = QStringLiteral("Don't ask again");
  a.tick_setting = QStringLiteral("Settings › Editing › Ask before pasting");
  auto met = answer_modals({press(Qt::Key_Return)});
  ui::Answered got = ui::ask(w, a);
  CHECK(got.answer == ui::Answer::Accept);
  CHECK(got.row == 0);
  CHECK_FALSE(got.ticked);
  met = answer_modals({both(click(QStringLiteral("Replace")), press(Qt::Key_Return))});
  got = ui::ask(w, a);
  CHECK(got.answer == ui::Answer::Cancel);
  CHECK(got.row == 1);
  met = answer_modals({both(click(QStringLiteral("Replace")), click(QStringLiteral("Paste")))});
  got = ui::ask(w, a);
  CHECK(got.answer == ui::Answer::Accept);
  CHECK(got.row == 1);
  met = answer_modals({both(click(QStringLiteral("Don't ask again")), press(Qt::Key_Return))});
  got = ui::ask(w, a);
  CHECK(got.answer == ui::Answer::Accept);
  CHECK(got.ticked);
  // Where to turn it back is on the card.
  met = answer_modals({[&](QWidget* card) {
    bool named = false;
    for (QLabel* l : card->findChildren<QLabel*>()) named = named || l->text() == a.tick_setting;
    CHECK(named);
    press(Qt::Key_Escape)(card);
  }});
  CHECK(ui::ask(w, a).answer == ui::Answer::Cancel);
  CHECK(met->stuck == 0);
}

TEST_CASE("A prompt holds its button while the value won't do, says why, and gives back what was typed") {
  Gui gui;
  QWidget* w = gui.window.get();
  ui::Prompt p;
  p.title = QStringLiteral("Rename the project");
  p.subject = QStringLiteral("heap_lab");
  p.value = QStringLiteral("heap_lab");
  p.hint = QStringLiteral("The folder on disk is renamed too.");
  p.accept = QStringLiteral("Rename");
  p.check = [](const QString& v) { return v.contains(QLatin1Char('/')) ? QStringLiteral("A name can't have a slash.") : QString(); };
  auto met = answer_modals({[](QWidget* card) {
    auto* field = child<QLineEdit>(card, "PromptField");
    auto* hint = child<QLabel>(card, "PromptHint");
    if (field == nullptr || hint == nullptr) return press(Qt::Key_Escape)(card);
    CHECK(field->selectedText() == "heap_lab");  // typing replaces it
    CHECK(hint->text() == "The folder on disk is renamed too.");
    field->setText(QStringLiteral("a/b"));
    CHECK(hint->text() == "A name can't have a slash.");
    press(Qt::Key_Return)(card);  // held: stays open
    CHECK(card->isVisible());
    field->setText(QString());
    press(Qt::Key_Return)(card);  // an empty name too
    CHECK(card->isVisible());
    field->setText(QStringLiteral("heap_lab2"));
    CHECK(hint->text() == "The folder on disk is renamed too.");
    press(Qt::Key_Return)(card);
  }});
  CHECK(ui::prompt(w, p) == std::optional<QString>(QStringLiteral("heap_lab2")));
  CHECK(met->defaults == QStringList{QStringLiteral("Rename")});
  met = answer_modals({press(Qt::Key_Escape)});
  CHECK_FALSE(ui::prompt(w, p).has_value());
  met = answer_modals({type_in(QStringLiteral("lab"))});
  CHECK(ui::prompt(w, p) == std::optional<QString>(QStringLiteral("lab")));
  // Several lines: Enter in the field is a new line.
  p.multiline = true;
  met = answer_modals({type_in(QStringLiteral("one\ntwo"))});
  CHECK(ui::prompt(w, p) == std::optional<QString>(QStringLiteral("one\ntwo")));
  // A number, kept in its range.
  met = answer_modals({type_in(QStringLiteral("12"))});
  CHECK(ui::prompt_number(w, p, 4, 0, 100) == std::optional<std::int64_t>(12));
  met = answer_modals({type_in(QStringLiteral("500"))});
  CHECK(ui::prompt_number(w, p, 4, 0, 100) == std::optional<std::int64_t>(100));
  CHECK(met->stuck == 0);
}

TEST_CASE("A quick pick filters as you type, takes a row by Enter, a click or its number, and Escape takes none") {
  Gui gui;
  QWidget* w = gui.window.get();
  ui::Pick k;
  k.title = QStringLiteral("Go to an open program");
  k.rows = {{QStringLiteral("heap_lists"), QStringLiteral("/samples"), QStringLiteral("x86-64")},
            {QStringLiteral("libc.so.6"), QStringLiteral("/lib"), QStringLiteral("x86-64")},
            {QStringLiteral("hello"), QStringLiteral("/O2g"), QStringLiteral("AArch64")}};
  k.current = 1;
  auto met = answer_modals({press(Qt::Key_Return)});
  CHECK(ui::pick(w, k) == std::optional<int>(1));
  met = answer_modals({type_in(QStringLiteral("hel"))});
  CHECK(ui::pick(w, k) == std::optional<int>(2));
  met = answer_modals({type_in(QStringLiteral("aarch"))});  // what tells rows apart is searched too
  CHECK(ui::pick(w, k) == std::optional<int>(2));
  met = answer_modals({press(Qt::Key_1)});
  CHECK(ui::pick(w, k) == std::optional<int>(0));
  met = answer_modals({both(press(Qt::Key_Down), press(Qt::Key_Return))});
  CHECK(ui::pick(w, k) == std::optional<int>(2));
  met = answer_modals({[](QWidget* card) {
    auto* list = child<QListWidget>(card, "PickList");
    auto* field = child<QLineEdit>(card, "PickField");
    if (list == nullptr || field == nullptr) return press(Qt::Key_Escape)(card);
    CHECK(dynamic_cast<ui::RowDelegate*>(list->itemDelegate()) == nullptr);  // its own rows: folder and trail
    CHECK(list->count() == 3);
    // Their folders stand in one column, past the longest name.
    for (int i = 0; i < 3; ++i) CHECK(ui::finder_row(*list->item(i)).quiet_from == list->fontMetrics().horizontalAdvance(QStringLiteral("heap_lists")));
    field->setText(QStringLiteral("nothing like it"));
    CHECK(list->count() == 0);
    press(Qt::Key_Return)(card);  // nothing to take: stays open
    CHECK(card->isVisible());
    field->clear();
    QTest::mouseClick(list->viewport(), Qt::LeftButton, {}, list->visualItemRect(list->item(1)).center());
  }});
  CHECK(ui::pick(w, k) == std::optional<int>(1));
  met = answer_modals({press(Qt::Key_Escape)});
  CHECK_FALSE(ui::pick(w, k).has_value());
  // The name typed in full is the first, whatever else holds it; a folder of that name comes last.
  k.rows = {{QStringLiteral("initializer_list<zoo::Animal*>"), QStringLiteral("/std")},
            {QStringLiteral("Cat"), QStringLiteral("/zoo/Animal")},
            {QStringLiteral("AnimalList"), QStringLiteral("/zoo")},
            {QStringLiteral("Animal"), QStringLiteral("/zoo")}};
  k.current = 0;
  met = answer_modals({[](QWidget* card) {
    child<QLineEdit>(card, "PickField")->setText(QStringLiteral("Animal"));
    const auto* list = child<QListWidget>(card, "PickList");
    REQUIRE(list->count() == 4);
    CHECK(list->item(3)->text() == QStringLiteral("Cat"));
    press(Qt::Key_Return)(card);
  }});
  CHECK(ui::pick(w, k) == std::optional<int>(3));
  CHECK(met->stuck == 0);
}

TEST_CASE("An error toast is kept in the task list, and its Details shows the raw message") {
  Gui gui;
  ui::TaskRegistry& tasks = gui.window->workspace().tasks();
  REQUIRE(ui::kept_notifications() == &tasks);
  ui::notify_error(gui.window.get(), QStringLiteral("Couldn't save heap_lists"), QStringLiteral("db.3.gbf: Permission denied"));
  ui::notify(gui.window.get(), QStringLiteral("Saved heap_lists"), ui::Tone::Success);  // gone with its toast
  const ui::Task* kept = nullptr;
  for (const ui::Task* t : tasks.tasks()) {
    CHECK(t->title != "Saved heap_lists");
    if (t->title == "Couldn't save heap_lists") kept = t;
  }
  REQUIRE(kept != nullptr);
  CHECK(kept->state == ui::TaskState::Failed);
  CHECK(kept->result == "db.3.gbf: Permission denied");
  CHECK(kept->action == "Details");
  const auto met = answer_modals({[](QWidget* card) {
    auto* text = child<QPlainTextEdit>(card, "CardDetailsText");
    if (text != nullptr) {
      CHECK(text->isVisible());
      CHECK(text->toPlainText() == "db.3.gbf: Permission denied");
    }
    press(Qt::Key_Escape)(card);
  }});
  CHECK(tasks.act(kept->id));
  CHECK(met->titles == QStringList{QStringLiteral("Couldn't save heap_lists")});
  CHECK(met->stuck == 0);
}

TEST_CASE("The swatch popover: number keys take a tint, 0 clears, Escape keeps, and a typed color is taken as it is") {
  Gui gui;
  QWidget* w = gui.window.get();
  const QColor red = gui.themes->color("tint.red");
  ui::Tint t;
  t.title = QStringLiteral("Background color");
  t.subject = QStringLiteral("4 lines");
  std::vector<std::optional<QColor>> shown;
  t.preview = [&](std::optional<QColor> c) { shown.push_back(c); };
  auto met = answer_modals({press(Qt::Key_3)});
  ui::TintChoice got = ui::pick_tint(w, w->mapToGlobal(QPoint(40, 40)), t);
  CHECK(got.chosen);
  REQUIRE(got.color.has_value());
  CHECK(got.color->rgb() == red.rgb());
  CHECK(met->titles == QStringList{QStringLiteral("Background color")});
  met = answer_modals({press(Qt::Key_0)});
  got = ui::pick_tint(w, w->mapToGlobal(QPoint(40, 40)), t);
  CHECK(got.chosen);
  CHECK_FALSE(got.color.has_value());
  t.current = red;
  shown.clear();
  met = answer_modals({press(Qt::Key_Escape)});
  got = ui::pick_tint(w, w->mapToGlobal(QPoint(40, 40)), t);
  CHECK_FALSE(got.chosen);
  CHECK(shown == std::vector<std::optional<QColor>>{red});  // put back as it was
  met = answer_modals({[](QWidget* pop) {
    auto* custom = child<QLineEdit>(pop, "TintCustom");
    if (custom == nullptr) return press(Qt::Key_Escape)(pop);
    custom->setText(QStringLiteral("#123456"));
    QTest::keyClick(custom, Qt::Key_Return);
  }});
  got = ui::pick_tint(w, w->mapToGlobal(QPoint(40, 40)), t);
  REQUIRE(got.color.has_value());
  CHECK(got.color->name() == "#123456");
  CHECK(met->stuck == 0);
}

TEST_CASE("A stored tint is drawn as the theme's own, faint; any other color as it was stored") {
  Gui gui;
  REQUIRE(gui.store->set(ui::keys::theme.name, std::string("paper"), settings::Scope::User));
  QCoreApplication::processEvents();
  const QColor paper_amber = gui.themes->color("tint.amber");
  REQUIRE(gui.store->set(ui::keys::theme.name, std::string("graphite"), settings::Scope::User));
  QCoreApplication::processEvents();
  const QColor amber = gui.themes->color("tint.amber");
  REQUIRE(amber.rgb() != paper_amber.rgb());
  // Picked in Paper, drawn in Graphite as Graphite's amber.
  const QColor drawn = gui.themes->drawn_background(paper_amber.rgba());
  CHECK(drawn.rgb() == amber.rgb());
  CHECK(drawn.alphaF() == doctest::Approx(ui::ThemeManager::kTintAlpha).epsilon(0.01));
  const QColor other = QColor::fromRgb(0x12, 0x34, 0x56);
  CHECK(gui.themes->drawn_background(other.rgba()) == other);
}

TEST_CASE("A prompt's live note: the button's words follow the value, red makes Enter wait, held keeps it off; a password is hidden") {
  Gui gui;
  QWidget* w = gui.window.get();
  ui::Prompt p;
  p.title = QStringLiteral("Save as");
  p.accept = QStringLiteral("Save");
  p.live = [](const QString& v) {
    ui::PromptLive live;
    if (v == QStringLiteral("taken")) {
      live.note = QStringLiteral("taken is on disk already");
      live.accept = QStringLiteral("Replace");
      live.red = true;
    } else if (v == QStringLiteral("same")) {
      live.hold = true;
    }
    return live;
  };
  QString words, note;
  auto met = answer_modals({[&](QWidget* card) {
    auto* field = child<QLineEdit>(card, "PromptField");
    if (field == nullptr) return press(Qt::Key_Escape)(card);
    field->setText(QStringLiteral("same"));
    press(Qt::Key_Return)(card);  // held
    CHECK(card->isVisible());
    field->setText(QStringLiteral("taken"));
    CHECK(card->property("enter").toString().isEmpty());  // red: Enter takes nothing
    press(Qt::Key_Return)(card);
    CHECK(card->isVisible());
    for (QPushButton* b : card->findChildren<QPushButton*>()) {
      if (b->text() == QStringLiteral("Replace")) words = b->text();
    }
    if (auto* hint = child<QLabel>(card, "PromptHint")) note = hint->text();
    click(QStringLiteral("Replace"))(card);
  }});
  CHECK(ui::prompt(w, p) == std::optional<QString>(QStringLiteral("taken")));
  CHECK(words == QStringLiteral("Replace"));
  CHECK(note == QStringLiteral("taken is on disk already"));
  CHECK(met->stuck == 0);
  // A password: typed, not shown.
  ui::Prompt key;
  key.title = QStringLiteral("Key");
  key.password = true;
  bool hidden = false;
  met = answer_modals({[&](QWidget* card) {
    if (auto* field = child<QLineEdit>(card, "PromptField")) hidden = field->echoMode() == QLineEdit::Password;
    type_in(QStringLiteral("s3cret"))(card);
  }});
  CHECK(ui::prompt(w, key) == std::optional<QString>(QStringLiteral("s3cret")));
  CHECK(hidden);
}

TEST_CASE("A quick pick's offered row: made from what's typed, chosen as rows.size(), last when asked") {
  Gui gui;
  QWidget* w = gui.window.get();
  ui::Pick k;
  k.title = QStringLiteral("Label the operand");
  k.rows = {{QStringLiteral("LAB_1"), {}, {}}, {QStringLiteral("loop_top"), {}, {}}};
  QString last_typed;
  k.offer = [&](const QString& typed) {
    last_typed = typed;
    return typed.isEmpty() ? ui::PickRow{} : ui::PickRow{QStringLiteral("New label %1").arg(typed), {}, {}};
  };
  k.offer_last = true;
  auto met = answer_modals({type_in(QStringLiteral("fresh"))});
  CHECK(ui::pick(w, k) == std::optional<int>(2));
  CHECK(last_typed == QStringLiteral("fresh"));
  // Typed so a row matches: that row is first, the offer after it.
  met = answer_modals({type_in(QStringLiteral("loop"))});
  CHECK(ui::pick(w, k) == std::optional<int>(1));
  // Not last: the offer leads.
  k.offer_last = false;
  met = answer_modals({type_in(QStringLiteral("loop"))});
  CHECK(ui::pick(w, k) == std::optional<int>(2));
  CHECK(met->stuck == 0);
}

TEST_CASE("A card's wire reaches its accept button, a row's own accept words show while it's chosen, and a tick names its setting's place") {
  Gui gui;
  QWidget* w = gui.window.get();
  ui::Ask a;
  a.title = QStringLiteral("Import sleigh?");
  a.accept = QStringLiteral("Import");
  a.rows = {{QStringLiteral("Keep both"), QStringLiteral("a second file")}, {QStringLiteral("Replace"), QStringLiteral("the old one goes")}};
  a.rows[1].accept = QStringLiteral("Replace sleigh");
  a.tick = QStringLiteral("Always do this");
  a.tick_setting = QStringLiteral("import.on_conflict");
  QPointer<QPushButton> wired;
  a.wire = [&](QPushButton* accept) { wired = accept; };
  QString first, second, place;
  auto met = answer_modals({[&](QWidget* card) {
    if (wired == nullptr) return press(Qt::Key_Escape)(card);
    first = wired->text();
    const auto radios = card->findChildren<QRadioButton*>();
    if (radios.size() == 2) radios[1]->click();
    second = wired->text();
    for (QLabel* l : card->findChildren<QLabel*>()) {
      if (l->text().startsWith(QStringLiteral("Settings "))) place = l->text();
    }
    press(Qt::Key_Escape)(card);
  }});
  CHECK_FALSE(ui::ask(w, a).accepted());
  CHECK(first == QStringLiteral("Import"));
  CHECK(second == QStringLiteral("Replace sleigh"));
  // Where to turn it back, as the settings window has it: its section, page and title.
  CHECK(place == QStringLiteral("Settings ▸ Projects and files ▸ Import ▸ “When a file's name is taken”"));
  CHECK(met->stuck == 0);
}

TEST_CASE("A picker dialog filters, takes a chip by Tab or a click, holds while live says so, and a red row makes Enter cancel") {
  Gui gui;
  QWidget* w = gui.window.get();
  ui::Picker k;
  k.title = QStringLiteral("Which language for heap_lists?");
  k.columns = {{QStringLiteral("Processor")}, {QStringLiteral("Bits")}, {QStringLiteral("Compiler")}};
  ui::PickerRow x64;
  x64.cells = {QStringLiteral("x86"), QStringLiteral("64"), QString()};
  x64.choices = {QStringLiteral("gcc"), QStringLiteral("clang"), QStringLiteral("Visual Studio")};
  x64.now = 0;
  ui::PickerRow x32;
  x32.cells = {QStringLiteral("x86"), QStringLiteral("32"), QString()};
  x32.choices = {QStringLiteral("gcc")};
  ui::PickerRow arm;
  arm.cells = {QStringLiteral("ARM"), QStringLiteral("32"), QString()};
  arm.choices = {QStringLiteral("default")};
  arm.fits = false;
  k.rows = {x64, x32, arm};
  k.scopes = {QStringLiteral("Same processor"), QStringLiteral("All")};
  k.accept = QStringLiteral("Change language");
  k.live = [](int row, int choice) {
    ui::PickerLive said;
    if (row == 0 && choice == 0) said.hold = true;  // what it has now
    if (row == 1) said.red = true;
    said.accept = row == 0 ? QStringLiteral("Change compiler") : QString();
    said.note = QStringLiteral("row %1 chip %2").arg(row).arg(choice);
    return said;
  };
  // Held on the pair it has; Tab takes the next chip, and Enter it.
  QString held_note;
  bool held_off = false;
  auto met = answer_modals({[&](QWidget* card) {
    auto* accept = child<QPushButton>(card, "PickerAccept");
    auto* note = child<QLabel>(card, "PickerNote");
    if (accept == nullptr || note == nullptr) return press(Qt::Key_Escape)(card);
    held_off = !accept->isEnabled();
    held_note = note->text();
    press(Qt::Key_Return)(card);  // held: stays
    CHECK(card->isVisible());
    press(Qt::Key_Tab)(card);
    CHECK(accept->isEnabled());
    CHECK(accept->text() == QStringLiteral("Change compiler"));
    press(Qt::Key_Return)(card);
  }});
  const auto clang = ui::pick_in_dialog(w, k);
  REQUIRE(clang);
  CHECK(clang->row == 0);
  CHECK(clang->choice == 1);
  CHECK(held_off);
  CHECK(held_note == QStringLiteral("row 0 chip 0"));
  // The first scope hides the rows that don't fit; All shows them; the count says so.
  QString counted;
  met = answer_modals({[&](QWidget* card) {
    auto* list = child<QTreeWidget>(card, "PickerList");
    auto* count = child<QLabel>(card, "PickerCount");
    if (list == nullptr || count == nullptr) return press(Qt::Key_Escape)(card);
    CHECK(dynamic_cast<ui::RowDelegate*>(list->itemDelegate()) == nullptr);  // its own rows: the chips
    CHECK(list->topLevelItemCount() == 2);
    for (QToolButton* b : card->findChildren<QToolButton*>()) {
      if (b->text() == QStringLiteral("All")) b->click();
    }
    CHECK(list->topLevelItemCount() == 3);
    counted = count->text();
    type_in(QStringLiteral("arm"))(card);
  }});
  const auto arm_picked = ui::pick_in_dialog(w, k);
  REQUIRE(arm_picked);
  CHECK(arm_picked->row == 2);
  CHECK(counted == QStringLiteral("3 of 3"));
  // A red row: Enter cancels, the button still takes it.
  QString enter_on_red;
  met = answer_modals({[&](QWidget* card) {
    if (auto* field = child<QLineEdit>(card, "PickField")) field->setText(QStringLiteral("32"));
    enter_on_red = card->property("enter").toString();
    press(Qt::Key_Return)(card);
  }});
  CHECK_FALSE(ui::pick_in_dialog(w, k).has_value());
  CHECK(enter_on_red == QStringLiteral("Cancel"));
  met = answer_modals({[&](QWidget* card) {
    if (auto* field = child<QLineEdit>(card, "PickField")) field->setText(QStringLiteral("32"));
    if (auto* accept = child<QPushButton>(card, "PickerAccept")) accept->click();
  }});
  const auto red = ui::pick_in_dialog(w, k);
  REQUIRE(red);
  CHECK(red->row == 1);
  CHECK(met->stuck == 0);
}

TEST_CASE("A progress card: a quick job finishes unseen, a slow one shows and its Stop reaches the worker") {
  Gui gui;
  QWidget* w = gui.window.get();
  ui::Progress shown;
  shown.title = QStringLiteral("Archiving heap_lab");
  shown.what = QStringLiteral("files");
  {
    ui::ProgressCard card(w, shown);
    std::thread worker([&] {
      card.step(QStringLiteral("one"), 1, 1);
      card.finish();
    });
    card.wait();
    worker.join();
    CHECK_FALSE(card.stopped());
  }
  {
    ui::ProgressCard card(w, shown);
    std::atomic<int> steps = 0;
    QString doing;
    // Stop pressed once the card is up; the worker sees it and finishes.
    auto met = answer_modals({[&](QWidget* c) {
      if (auto* label = child<QLabel>(c, "ProgressDoing")) doing = label->text();
      click(QStringLiteral("Stop"))(c);
    }});
    std::thread worker([&] {
      while (!card.stopped() && steps < 2000) {
        card.step(QStringLiteral("Packing"), steps, 2000);
        ++steps;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
      }
      card.finish();
    });
    card.wait();
    worker.join();
    CHECK(card.stopped());
    CHECK(steps < 2000);
    CHECK(met->titles == QStringList{QStringLiteral("Archiving heap_lab")});
  }
}

// --- The Data Types panel ------------------------------------------------------------------

TEST_CASE("New Typedef asks for the name and the type it names in one prompt, each checked as it's typed") {
  Gui gui;
  TempDir d;
  ui::ArchiveRegistry& archives = gui.window->workspace().archives();
  ui::DataTypesPanel* panel = gui.window->program_panels().data_types();
  auto made = archives.create({false, (d.path() / "kit.gdt").string()}, std::nullopt);
  REQUIRE(made);
  ui::ArchiveDocument& kit = **made;
  auto shapes = changeset::from_json(R"({"changeset": 1, "label": "Shapes", "items": [
    {"op": "type_define", "kind": "struct", "path": "/geo/point", "members": [{"name": "x", "type": "int"}, {"name": "y", "type": "int"}]}]})");
  REQUIRE(shapes);
  REQUIRE(kit.apply(*shapes));
  QCoreApplication::processEvents();
  REQUIRE(panel->select(QStringLiteral("kit"), "/geo"));
  QString taken, unknown;
  bool held_taken = false, held_unknown = false, stayed = false, free_at_last = false;
  const auto met = answer_modals({[&](QWidget* card) {
    const QList<QLineEdit*> fields{child<QLineEdit>(card, "TypedefName"), child<QLineEdit>(card, "TypedefBase")};
    QPushButton* create = nullptr;
    for (auto* b : card->findChildren<QPushButton*>()) {
      if (b->text() == QStringLiteral("Create")) create = b;
    }
    if (fields.contains(nullptr) || create == nullptr) {
      FAIL_CHECK("not a form with a name, a type and Create");
      return press(Qt::Key_Escape)(card);
    }
    // A name the category has: refused under its field, the button waiting.
    fields[0]->setText(QStringLiteral("point"));
    fields[1]->setText(QStringLiteral("int"));
    taken = ui::field_problem(fields[0]);
    held_taken = !create->isEnabled();
    // A type that isn't there.
    fields[0]->setText(QStringLiteral("pt_t"));
    fields[1]->setText(QStringLiteral("no_such_type"));
    unknown = ui::field_problem(fields[1]);
    held_unknown = !create->isEnabled();
    press(Qt::Key_Return)(card);  // held: stays open
    stayed = card->isVisible();
    fields[1]->setText(QStringLiteral("/geo/point *"));
    free_at_last = create->isEnabled();
    press(Qt::Key_Return)(card);
  }});
  panel->new_typedef_dialog();
  CHECK_MESSAGE(met->titles == QStringList{QStringLiteral("New typedef")}, seen(*met));
  CHECK(met->defaults == QStringList{QStringLiteral("Create")});
  CHECK(met->stuck == 0);
  CHECK(taken == QStringLiteral("A type named point already exists in /geo"));
  CHECK(held_taken);
  CHECK(unknown == QStringLiteral("There's no type no_such_type here"));
  CHECK(held_unknown);
  CHECK(stayed);
  CHECK(free_at_last);
  const program::DataTypeRecord* typedef_made = kit.types().listed_named("/geo/pt_t");
  REQUIRE(typedef_made != nullptr);
  CHECK(typedef_made->kind == program::TypeKind::Typedef);
  CHECK(kit.types().path(typedef_made->target) == "/geo/point *");
  CHECK(kit.undo_name() == QStringLiteral("Create Typedef /geo/pt_t"));
}

TEST_CASE("Deleting a category counts the uses of its types: on the toast, and in the question with editing.confirm_deletes") {
  Gui gui;
  TempDir d;
  ui::ArchiveRegistry& archives = gui.window->workspace().archives();
  ui::DataTypesPanel* panel = gui.window->program_panels().data_types();
  // The window and the panel shown, for the toast.
  gui.window->show();
  Q_EMIT panel->show_wanted();
  REQUIRE(wait_until([&] { return panel->isVisible(); }, 10000));
  auto made = archives.create({false, (d.path() / "kit.gdt").string()}, std::nullopt);
  REQUIRE(made);
  ui::ArchiveDocument& kit = **made;
  // line's uses of point go with the category; shape's two (one through a pointer) are counted;
  // the typedef pt goes with point.
  auto shapes = changeset::from_json(R"({"changeset": 1, "label": "Shapes", "items": [
    {"op": "type_define", "kind": "struct", "path": "/geo/point", "members": [{"name": "x", "type": "int"}, {"name": "y", "type": "int"}]},
    {"op": "type_define", "kind": "struct", "path": "/geo/line", "members": [{"name": "from", "type": "/geo/point"}, {"name": "to", "type": "/geo/point"}]},
    {"op": "type_define", "kind": "struct", "path": "/shape", "members": [{"name": "at", "type": "/geo/point"}, {"name": "next", "type": "/geo/point *"}]},
    {"op": "type_define", "kind": "typedef", "path": "/pt", "type": "/geo/point"}]})");
  REQUIRE(shapes);
  REQUIRE(kit.apply(*shapes));
  QCoreApplication::processEvents();
  const auto has = [&](const std::string& path) { return kit.types().listed_named(path) != nullptr; };
  // Not asked: done, the count on the toast, Undo on it.
  REQUIRE(panel->select(QStringLiteral("kit"), "/geo"));
  auto met = answer_modals({});
  panel->delete_selected();
  CHECK(met->extra == 0);
  CHECK_FALSE(has("/geo/point"));
  CHECK_FALSE(has("/pt"));
  const ui::Toast* toast = test::toast_in(panel->window());
  REQUIRE(toast != nullptr);
  CHECK(toast->text() == QStringLiteral("Deleted geo: 2 uses became undefined"));
  CHECK(test::press_toast(panel->window(), QStringLiteral("Undo")));
  CHECK(has("/geo/point"));
  CHECK(has("/pt"));
  // Asked first with editing.confirm_deletes on: the count in the question, Enter keeps it.
  REQUIRE(gui.store->set(ui::keys::editing_confirm_deletes.name, true, settings::Scope::User));
  REQUIRE(panel->select(QStringLiteral("kit"), "/geo"));
  met = answer_modals({press(Qt::Key_Return)});
  panel->delete_selected();
  CHECK_MESSAGE(met->titles == QStringList{QStringLiteral("Delete geo and change its 2 uses?")}, seen(*met));
  CHECK(met->defaults == QStringList{QStringLiteral("Cancel")});
  CHECK(has("/geo/point"));
  REQUIRE(panel->select(QStringLiteral("kit"), "/geo"));
  met = answer_modals({click(QStringLiteral("Delete geo"))});
  panel->delete_selected();
  CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
  CHECK_FALSE(has("/geo/point"));
  CHECK(kit.undo_name() == QStringLiteral("Delete"));
}

TEST_CASE("Associate: a read-only archive's row offers Open for editing, and is then chosen" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  ui::ArchiveRegistry& archives = gui.window->workspace().archives();
  ui::DataTypesPanel* panel = gui.window->program_panels().data_types();
  TempDir a;
  auto made = archives.create({false, (a.path() / "store.gdt").string()}, std::nullopt);
  REQUIRE(made);
  ui::ArchiveDocument& store = **made;
  REQUIRE(archives.profile() != nullptr);
  REQUIRE(store.close_for_editing(*archives.profile(), db::unpack_options(*gui.store)));
  REQUIRE_FALSE(store.editable());
  auto mine = changeset::from_json(R"({"changeset": 1, "label": "A type", "items": [{"op": "type_define", "kind": "struct", "path": "/mine/made_here", "members": [{"type": "int"}]}]})");
  REQUIRE(mine);
  REQUIRE(doc->apply_changeset(*mine));
  REQUIRE(wait_until([&] { return panel->select(QStringLiteral("hello"), "/mine/made_here"); }, 30000));
  QString before, after, offered;
  bool held = false, choosable = false;
  const auto met = answer_modals({[&](QWidget* card) {
    auto* field = child<QLineEdit>(card, "PickField");
    auto* list = child<QTreeWidget>(card, "PickerList");
    auto* accept = child<QPushButton>(card, "PickerAccept");
    auto* act = child<QPushButton>(card, "PickerAction");
    if (field == nullptr || list == nullptr || accept == nullptr || act == nullptr) return press(Qt::Key_Escape)(card);
    field->setText(QStringLiteral("store"));
    if (list->currentItem() == nullptr) {
      FAIL_CHECK("no store row");
      return press(Qt::Key_Escape)(card);
    }
    before = list->currentItem()->text(2);
    held = !accept->isEnabled();
    offered = act->isVisible() ? act->text() : QString();
    act->click();
    after = list->currentItem()->text(2);
    choosable = accept->isEnabled() && !act->isVisible();
    accept->click();
  }});
  panel->associate_selected();
  CHECK_MESSAGE(met->titles.size() == 1, seen(*met));
  CHECK(met->stuck == 0);
  CHECK(before == QStringLiteral("read-only"));
  CHECK(held);
  CHECK(offered == QStringLiteral("Open for editing"));
  CHECK(after == QStringLiteral("open for editing"));
  CHECK(choosable);
  CHECK(store.editable());
  CHECK(doc->undo_name() == QStringLiteral("Associate Data Types"));
  CHECK_FALSE(store.types().named_like("made_here").empty());
}
