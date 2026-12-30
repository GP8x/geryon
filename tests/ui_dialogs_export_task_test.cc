// An export in the background: Export closes the dialog and the export runs over a copy of the
// program as it was at the click, while the window goes on; it writes what the export wrote from
// the window itself; Stop and closing the program end it with no file left; once written its row
// offers Show in Folder, and a failure says why. The listing as PDF is drawn under a card.
#include <doctest/doctest.h>

#include <QCoreApplication>
#include <QEvent>
#include <QObject>
#include <QPointer>
#include <QPushButton>
#include <QString>
#include <QStringList>
#include <QTimer>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "export_dialog.hh"
#include "geryon/base/paths.hh"
#include "geryon/db/packed.hh"
#include "geryon/edit/editor.hh"
#include "geryon/export/export.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/background_copy.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/tasks.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;
using geryon::test::TempDir;
using test::answer_modals;
using test::press;
using test::wait_until;

namespace {

/// The corpus's hello in a copy of its project, open in the window, which is shown (its toasts
/// are seen); null without the corpus.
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

QString text_of(const std::filesystem::path& path) { return QString::fromStdString(path.string()); }

/// The export's row in the task list, or null.
const ui::Task* row_of(const Gui& gui, ui::CopyTaskId id) { return gui.window->workspace().tasks().from("copy:" + std::to_string(id)); }

/// How the export came to, once its row is over (two minutes at most); Queued when it has no row
/// or isn't over by then.
ui::TaskState over(const Gui& gui, ui::CopyTaskId id) {
  const auto ended = [&] {
    const ui::Task* row = row_of(gui, id);
    return row != nullptr && ui::is_over(row->state);
  };
  if (id == 0 || !wait_until(ended, 120000)) return ui::TaskState::Queued;
  return row_of(gui, id)->state;
}

/// Export pressed (Enter) in a dialog set up as the test wants: the export it started, or 0.
ui::CopyTaskId press_export(ui::ExportDialog& dialog) {
  const auto met = answer_modals({press(Qt::Key_Return)});
  CHECK(dialog.exec() == QDialog::Accepted);
  CHECK(met->stuck == 0);
  CHECK(dialog.task() != 0);
  return dialog.task();
}

/// The options the dialog passes on, as its command line says them.
std::map<std::string, std::string> options_of(const ui::ExportDialog& dialog) {
  std::map<std::string, std::string> out;
  const QStringList parts = dialog.command_line().split(QLatin1Char(' '));
  for (qsizetype i = 0; i + 1 < parts.size(); ++i) {
    if (parts[i] != QStringLiteral("--set")) continue;
    const QString& pair = parts[i + 1];
    const qsizetype eq = pair.indexOf(QLatin1Char('='));
    if (eq > 0) out.emplace(pair.left(eq).toStdString(), pair.mid(eq + 1).toStdString());
  }
  return out;
}

/// The export as the window wrote it before, over the document itself, on this thread: why it
/// failed, or empty.
std::string export_directly(ui::ProgramDocument& doc, const std::string& format, const std::filesystem::path& out, const std::map<std::string, std::string>& options,
                            const std::optional<program::AddressSet>& within = std::nullopt) {
  exporting::Source source;
  source.program = &doc.program();
  source.model = &doc.listing();
  const std::filesystem::path scratch = out.parent_path() / "direct.gbf";
  source.buffer_file = [&doc, scratch] { return doc.export_buffer(scratch); };
  source.decompiler = [&doc] { return doc.export_decompiler(); };
  source.decompile_setup = [&doc](const program::Function& f) { return doc.function_setup(f); };
  source.editor = [&doc] { return doc.editor(); };
  exporting::Request request;
  request.format = format;
  request.out = out;
  request.options = options;
  request.within = within;
  auto done = exporting::run(source, request);
  std::error_code ec;
  std::filesystem::remove(scratch, ec);
  return done ? std::string() : done.error().message;
}

/// What differs between two packed programs, or nothing: their headers but the item's id and the
/// archive's time, which each packing makes anew, and their buffer files buffer for buffer.
std::string packed_difference(const std::filesystem::path& a, const std::filesystem::path& b) {
  auto ha = db::read_packed_header(a);
  auto hb = db::read_packed_header(b);
  if (!ha || !hb) return "a header can't be read";
  if (ha->item_name != hb->item_name || ha->content_type != hb->content_type || ha->file_type != hb->file_type || ha->length != hb->length) return "the headers differ";
  auto fa = db::unpack(a, {});
  auto fb = db::unpack(b, {});
  if (!fa || !fb) return "one can't be unpacked";
  const db::BufferFile& x = **fa;
  const db::BufferFile& y = **fb;
  if (x.buffer_count() != y.buffer_count()) return "buffer counts " + std::to_string(x.buffer_count()) + " and " + std::to_string(y.buffer_count());
  std::vector<int> free_x = x.free_buffers(), free_y = y.free_buffers();
  std::ranges::sort(free_x);
  std::ranges::sort(free_y);
  if (free_x != free_y) return "the free buffers differ";
  if (x.parameters() != y.parameters()) return "the parameters differ";
  for (int i = 0; i < x.buffer_count(); ++i) {
    if (std::ranges::binary_search(free_x, i)) continue;
    auto ex = x.is_empty(i);
    auto ey = y.is_empty(i);
    if (!ex || !ey || *ex != *ey) return "buffer " + std::to_string(i) + " is empty in one";
    if (*ex) continue;
    auto bx = x.buffer(i);
    auto by = y.buffer(i);
    if (!bx || !by || !std::ranges::equal(*bx, *by)) return "buffer " + std::to_string(i) + " differs";
  }
  return {};
}

/// A named function of the program's own: not an external or a thunk.
const program::Function* some_function(const ui::ProgramDocument& doc) {
  for (const program::Function& f : doc.listing().functions().all()) {
    if (!f.external && !f.thunked && f.symbol != nullptr && doc.listing().containing(f.entry)) return &f;
  }
  return nullptr;
}

/// From one function's entry to the next one's in the same space: a selection holding the
/// entries of two functions.
program::AddressSet two_functions(const ui::ProgramDocument& doc) {
  program::AddressSet out;
  const auto& entries = doc.listing().functions().entries();
  for (auto it = entries.begin(); it != entries.end() && std::next(it) != entries.end(); ++it) {
    const auto next = std::next(it);
    if (it->first.space != next->first.space) continue;
    out.add(it->first, next->first);
    break;
  }
  return out;
}

/// A pre comment, as one step of undo.
void comment(ui::ProgramDocument& doc, program::Address at, const std::string& text) {
  REQUIRE(doc.edit(QStringLiteral("Comment"), [&](edit::Editor& e) { return e.set_comment(at, edit::CommentKind::Pre, text); }));
}

/// The words of the toast up in the window, or empty.
QString toast_text(const Gui& gui) {
  const ui::Toast* t = test::toast_in(gui.window.get());
  return t != nullptr ? t->text() : QString();
}

/// The buffer files this process's GZF exports wrote to pack and left in the cache.
std::vector<std::filesystem::path> packing_left() {
  std::vector<std::filesystem::path> out;
  std::error_code ec;
  const std::string mine = "hello-" + std::to_string(QCoreApplication::applicationPid()) + "-";
  for (const auto& e : std::filesystem::directory_iterator(paths::user_cache_dir() / "export", ec)) {
    if (e.path().filename().string().starts_with(mine)) out.push_back(e.path());
  }
  return out;
}

}  // namespace

TEST_CASE("Export: Export closes the dialog and the export goes on in the background while the window takes its events" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  const std::filesystem::path out = d.path() / "now.gzf";
  ui::CopyTaskId id = 0;
  {
    ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
    dialog.set_format(QStringLiteral("gzf"));
    dialog.set_output(text_of(out));
    id = press_export(dialog);
    CHECK_FALSE(dialog.isVisible());
  }
  REQUIRE(id != 0);
  const ui::Task* row = row_of(gui, id);
  REQUIRE(row != nullptr);
  CHECK(row->kind == ui::TaskKind::Export);
  CHECK(row->title == "Exporting hello as GZF");
  CHECK(row->can_cancel);
  // The window's next event comes while the export is still under way, its file not yet there.
  QObject here;
  bool fired = false, under_way = false, written = true;
  QTimer::singleShot(0, &here, [&] {
    fired = true;
    under_way = ui::copy_task_state(id).has_value();
    written = std::filesystem::exists(out);
  });
  REQUIRE(wait_until([&] { return fired; }, 10000));
  CHECK(under_way);
  CHECK_FALSE(written);
  CHECK(over(gui, id) == ui::TaskState::Succeeded);
  CHECK(std::filesystem::exists(out));
  CHECK_FALSE(std::filesystem::exists(d.path() / "now.gzf.part"));
  CHECK(packing_left().empty());
}

TEST_CASE("Export: the file written over the copy is the one the export wrote from the window" * doctest::timeout(600)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  // An edit not yet saved: both exports have it.
  const program::Function* f = some_function(*doc);
  REQUIRE(f != nullptr);
  comment(*doc, f->entry, "unsaved, and exported");
  const std::filesystem::path window = d.path() / "window", direct = d.path() / "direct";
  std::filesystem::create_directories(window);
  std::filesystem::create_directories(direct);
  // Each format through the dialog, then directly over the document: the same file name in each
  // folder, as C writes its own name and its header's into the files.
  const auto both = [&](const char* format, const std::string& name, const program::AddressSet& within) {
    ui::ExportDialog dialog(*gui.store, doc, within, gui.window.get());
    dialog.set_format(QString::fromLatin1(format));
    if (!within.empty()) dialog.set_selection_only(true);
    dialog.set_output(text_of(window / name));
    const std::map<std::string, std::string> options = options_of(dialog);
    CHECK_MESSAGE(over(gui, press_export(dialog)) == ui::TaskState::Succeeded, format);
    const std::optional<program::AddressSet> in = within.empty() ? std::nullopt : std::optional(within);
    const std::string failed = export_directly(*doc, format, direct / name, options, in);
    CHECK_MESSAGE(failed.empty(), failed);
  };
  both("raw", "hello.bin", {});
  CHECK_FALSE(read(window / "hello.bin").empty());
  CHECK(read(window / "hello.bin") == read(direct / "hello.bin"));
  both("text", "hello.txt", {});
  CHECK(read(window / "hello.txt").find("unsaved, and exported") != std::string::npos);
  CHECK(read(window / "hello.txt") == read(direct / "hello.txt"));
  both("gzf", "hello.gzf", {});
  CHECK(packed_difference(window / "hello.gzf", direct / "hello.gzf").empty());
  // C, by decompilers of the export's own and a header read from the copy.
  if (!test::real_ghidra()) return;
  const program::AddressSet two = two_functions(*doc);
  REQUIRE_FALSE(two.empty());
  both("c", "two.c", two);
  CHECK_FALSE(read(window / "two.c").empty());
  CHECK(read(window / "two.c") == read(direct / "two.c"));
  CHECK(read(window / "two.h") == read(direct / "two.h"));
  CHECK_FALSE(std::filesystem::exists(window / "two.c.bodies.part"));
}

TEST_CASE("Export: an edit made after Export isn't in the file, which has the program as it was then" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  const program::Function* f = some_function(*doc);
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;
  const std::string marker = "written after the export started";
  const std::filesystem::path before = d.path() / "before.txt", after = d.path() / "after.txt";
  ui::CopyTaskId id = 0;
  {
    ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
    dialog.set_format(QStringLiteral("text"));
    dialog.set_output(text_of(before));
    id = press_export(dialog);
  }
  // At once, while it runs: the edit goes on, the export reads the copy.
  comment(*doc, at, marker);
  CHECK(over(gui, id) == ui::TaskState::Succeeded);
  CHECK_FALSE(read(before).empty());
  CHECK(read(before).find(marker) == std::string::npos);
  CHECK(doc->listing().comment_at(at, static_cast<int>(edit::CommentKind::Pre)) == marker);
  // Exported again, it's there: the text has the comments.
  {
    ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
    dialog.set_format(QStringLiteral("text"));
    dialog.set_output(text_of(after));
    id = press_export(dialog);
  }
  CHECK(over(gui, id) == ui::TaskState::Succeeded);
  CHECK(read(after).find(marker) != std::string::npos);
}

TEST_CASE("Export: Stop ends it and leaves no file; the program exports again after" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  ui::TaskRegistry& tasks = gui.window->workspace().tasks();
  for (const char* format : {"text", "gzf"}) {
    CAPTURE(format);
    const std::filesystem::path out = d.path() / (std::string("stopped.") + format);
    ui::CopyTaskId id = 0;
    {
      ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
      dialog.set_format(QString::fromLatin1(format));
      dialog.set_output(text_of(out));
      id = press_export(dialog);
    }
    const ui::Task* row = row_of(gui, id);
    REQUIRE(row != nullptr);
    CHECK(tasks.cancel(row->id));  // the row's Stop
    CHECK(over(gui, id) == ui::TaskState::Canceled);
    CHECK_FALSE(ui::copy_task_state(id).has_value());
    CHECK_FALSE(std::filesystem::exists(out));
    CHECK_FALSE(std::filesystem::exists(out.string() + ".part"));
    CHECK(packing_left().empty());
    CHECK_FALSE(toast_text(gui).startsWith(QStringLiteral("Exported")));
  }
  // The program is as it was, and the next export runs to the end.
  CHECK(doc->loaded());
  CHECK(gui.window->current_document() == doc);
  const std::filesystem::path out = d.path() / "whole.txt";
  ui::CopyTaskId id = 0;
  {
    ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
    dialog.set_format(QStringLiteral("text"));
    dialog.set_output(text_of(out));
    id = press_export(dialog);
  }
  CHECK(over(gui, id) == ui::TaskState::Succeeded);
  CHECK_FALSE(read(out).empty());
}

TEST_CASE("Export: closing the program while it exports ends the export, and nothing is written" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  std::shared_ptr<ui::ProgramDocument> doc = open_hello(gui, d);
  if (doc == nullptr) return;
  // C, its decompilers running, where there's a Ghidra; else the program packed.
  const bool c = test::real_ghidra().has_value();
  const std::filesystem::path out = d.path() / (c ? "closed.c" : "closed.gzf");
  ui::CopyTaskId id = 0;
  {
    ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
    dialog.set_format(c ? QStringLiteral("c") : QStringLiteral("gzf"));
    dialog.set_output(text_of(out));
    id = press_export(dialog);
  }
  const ui::Task* row = row_of(gui, id);
  REQUIRE(row != nullptr);
  const ui::TaskRegistry::Id row_id = row->id;
  const QPointer<ui::ProgramDocument> closing(doc.get());
  doc.reset();
  gui.window->close_all_tabs();
  REQUIRE(wait_until([&] {
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    return closing == nullptr;
  }));
  CHECK_FALSE(ui::copy_task_state(id).has_value());
  const ui::Task* ended = gui.window->workspace().tasks().find(row_id);
  REQUIRE(ended != nullptr);
  CHECK(ended->state == ui::TaskState::Canceled);
  CHECK(ended->result == "hello was closed");
  // Nothing comes back from it, now or later, and it left nothing.
  wait_until([&] { return toast_text(gui).startsWith(QStringLiteral("Exported")); }, 500);
  CHECK_FALSE(toast_text(gui).startsWith(QStringLiteral("Exported")));
  CHECK_FALSE(std::filesystem::exists(out));
  CHECK_FALSE(std::filesystem::exists(out.string() + ".part"));
  CHECK_FALSE(std::filesystem::exists(d.path() / "closed.h"));
  CHECK_FALSE(std::filesystem::exists(out.string() + ".bodies.part"));
  CHECK(packing_left().empty());
}

TEST_CASE("Export: once it's written its row offers Show in Folder, and a toast says where it went" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  const std::filesystem::path out = d.path() / "x.bin";
  ui::CopyTaskId id = 0;
  {
    ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
    dialog.set_format(QStringLiteral("raw"));
    dialog.set_output(text_of(out));
    id = press_export(dialog);
  }
  const ui::Task* row = row_of(gui, id);
  REQUIRE(row != nullptr);
  CHECK(row->title == "Exporting hello as raw bytes");
  CHECK(row->action.empty());  // not before it's written
  CHECK(over(gui, id) == ui::TaskState::Succeeded);
  row = row_of(gui, id);
  REQUIRE(row != nullptr);
  CHECK(row->status == "To x.bin");
  CHECK(row->action == "Show in Folder");
  CHECK(std::filesystem::exists(out));
  REQUIRE(wait_until([&] { return toast_text(gui) == QStringLiteral("Exported hello to x.bin"); }, 10000));
  const ui::Toast* toast = test::toast_in(gui.window.get());
  REQUIRE(toast != nullptr);
  REQUIRE(toast->action_button() != nullptr);
  CHECK(toast->action_button()->text() == QStringLiteral("Show in Folder"));
}

TEST_CASE("Export: a failure says why in its row and in a toast with Details" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  // A folder where the file is written first: the form can't see that coming, the export fails on it.
  const std::filesystem::path out = d.path() / "hello.bin", part = d.path() / "hello.bin.part";
  std::filesystem::create_directories(part);
  std::ofstream(part / "kept") << "kept";
  ui::CopyTaskId id = 0;
  {
    ui::ExportDialog dialog(*gui.store, doc, {}, gui.window.get());
    dialog.set_format(QStringLiteral("raw"));
    dialog.set_output(text_of(out));
    id = press_export(dialog);
  }
  CHECK(over(gui, id) == ui::TaskState::Failed);
  const ui::Task* row = row_of(gui, id);
  REQUIRE(row != nullptr);
  CHECK_FALSE(row->result.empty());
  CHECK(row->action.empty());
  REQUIRE(wait_until([&] { return toast_text(gui) == QStringLiteral("Couldn't export hello"); }, 10000));
  const ui::Toast* toast = test::toast_in(gui.window.get());
  REQUIRE(toast != nullptr);
  REQUIRE(toast->action_button() != nullptr);
  CHECK(toast->action_button()->text() == QStringLiteral("Details"));
  CHECK_FALSE(std::filesystem::exists(out));
  CHECK(read(part / "kept") == "kept");
}

TEST_CASE("Export: the listing as PDF is drawn under a card and written whole" * doctest::timeout(300)) {
  Gui gui;
  TempDir d;
  const auto doc = open_hello(gui, d);
  if (doc == nullptr) return;
  const program::AddressSet two = two_functions(*doc);
  REQUIRE_FALSE(two.empty());
  const std::filesystem::path out = d.path() / "two.pdf";
  ui::ExportDialog dialog(*gui.store, doc, two, gui.window.get());
  dialog.set_format(QStringLiteral("pdf"));
  dialog.set_selection_only(true);
  dialog.set_output(text_of(out));
  CHECK(dialog.start().isEmpty());
  CHECK(dialog.task() == 0);  // written by the time it returns
  CHECK(read(out).starts_with("%PDF"));
  CHECK_FALSE(std::filesystem::exists(out.string() + ".part"));
  REQUIRE(wait_until([&] { return toast_text(gui) == QStringLiteral("Exported hello to two.pdf"); }, 10000));
}
