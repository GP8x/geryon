// The Java fallback's commands and output.

#include <doctest/doctest.h>

#include <algorithm>
#include <fstream>

#include "test_support.hh"

#include "geryon/fallback/fallback.hh"
#include "geryon/fallback/ghidra_scripts.hh"
#include "geryon/settings/store.hh"

using namespace geryon;
using fallback::OutputLine;

TEST_CASE("an upgrade is Ghidra opening and saving the program") {
  ghidra_env::Install install;
  install.root = "/opt/ghidra";
  auto c = fallback::upgrade_command(install, {"/work", "Proj"}, "/firmware/v2/app", 2048, "/logs/job.log");
  REQUIRE(c);
  CHECK(c->program == "/opt/ghidra/support/analyzeHeadless");
  CHECK(c->args == std::vector<std::string>{"/work", "Proj/firmware/v2", "-process", "app", "-noanalysis", "-log", "/logs/job.log"});
  CHECK_FALSE(fallback::upgrade_command(install, {"/work", "Proj"}, "app", 2048, "/l"));
}

TEST_CASE("an import becomes Ghidra's analyzeHeadless command") {
  ghidra_env::Install install;
  install.root = "/opt/ghidra";
  fallback::ImportRequest r;
  r.project = {"/work", "Proj"};
  r.folder = "/firmware/v2";
  r.files = {"/in/a.bin", "/in/b.elf"};
  r.analyze = false;
  r.language = "ARM:LE:32:v8";
  r.compiler_spec = "default";
  r.loader = "BinaryLoader";
  auto c = fallback::import_command(install, r, 2048, "/logs/job.log", std::filesystem::path("/jdk"));
  REQUIRE(c);
  CHECK(c->program == "/opt/ghidra/support/analyzeHeadless");
  CHECK(c->args == std::vector<std::string>{"/work", "Proj/firmware/v2", "-import", "/in/a.bin", "/in/b.elf", "-noanalysis",
                                            "-processor", "ARM:LE:32:v8", "-cspec", "default", "-loader", "BinaryLoader",
                                            "-log", "/logs/job.log"});
  CHECK(c->env == std::vector<std::pair<std::string, std::string>>{{"GHIDRA_HEADLESS_MAXMEM", "2048M"}, {"JAVA_HOME", "/jdk"}});
  // Into the project's root, letting Ghidra choose and analyze.
  fallback::ImportRequest plain;
  plain.project = {"/work", "Proj"};
  plain.files = {"/in/a.bin"};
  auto p = fallback::import_command(install, plain, 1024, "/l");
  REQUIRE(p);
  CHECK(p->args == std::vector<std::string>{"/work", "Proj", "-import", "/in/a.bin", "-log", "/l"});
  CHECK(!fallback::import_command(install, fallback::ImportRequest{}, 1024, "/l"));
  auto upgrade = fallback::upgrade_command(install, project::Locator{"/projects", "demo"}, "/folder/program", 1024, "/l");
  REQUIRE(upgrade);
  CHECK(upgrade->args == std::vector<std::string>{"/projects", "demo/folder", "-process", "program", "-noanalysis", "-log", "/l"});
  auto top = fallback::upgrade_command(install, project::Locator{"/projects", "demo"}, "/program", 1024, "/l");
  REQUIRE(top);
  CHECK(top->args[1] == "demo");
  CHECK(!fallback::upgrade_command(install, project::Locator{"/projects", "demo"}, "program", 1024, "/l"));
}

TEST_CASE("a job's heap follows the setting or a quarter of available memory") {
  settings::Registry registry;
  REQUIRE(fallback::register_settings(registry));
  settings::Store store(registry);
  CHECK(fallback::heap_mib(store, 9 * 1024) == 2304);  // this development host
  CHECK(fallback::heap_mib(store, 2 * 1024) == 1024);  // at least 1 GiB
  CHECK(fallback::heap_mib(store, 256 * 1024) == 8192);  // at most 8 GiB
  REQUIRE(store.set("fallback.heap", std::int64_t{3000}, settings::Scope::User));
  CHECK(fallback::heap_mib(store, 9 * 1024) == 3000);
}

TEST_CASE("headless output becomes progress and outcomes") {
  // Lines as Ghidra 12.2 prints them (two trailing spaces included).
  auto imp = fallback::classify("INFO  IMPORTING: file:///home/me/fw.bin (HeadlessAnalyzer)  ");
  CHECK(imp.kind == OutputLine::Kind::Importing);
  CHECK(imp.subject == "/home/me/fw.bin");
  CHECK(fallback::classify("INFO  IMPORTING: Loaded 0 additional files (HeadlessAnalyzer)  ").kind == OutputLine::Kind::Other);
  auto saved = fallback::classify("INFO  REPORT: Save succeeded for: /fw.bin (Proj:/fw.bin) (HeadlessAnalyzer)  ");
  CHECK(saved.kind == OutputLine::Kind::Saved);
  CHECK(saved.subject == "/fw.bin");
  CHECK(fallback::classify("INFO  REPORT: Save succeeded for processed file: /folder/fw.bin (HeadlessAnalyzer)  ").kind == OutputLine::Kind::Saved);
  auto ana = fallback::classify("INFO  ANALYZING all memory and code: file:///fw.bin (HeadlessAnalyzer)  ");
  CHECK(ana.kind == OutputLine::Kind::Analyzing);
  CHECK(ana.subject == "/fw.bin");
  CHECK(fallback::classify("INFO  REPORT: Found conflicting program file in project: /fw.bin (HeadlessAnalyzer)  ").kind ==
        OutputLine::Kind::Failed);
  CHECK(fallback::classify("ERROR Abort due to Headless analyzer error: Java heap space (HeadlessAnalyzer) java.lang.X").kind ==
        OutputLine::Kind::Error);
  CHECK(fallback::classify("INFO  HEADLESS: execution starts (HeadlessAnalyzer)  ").kind == OutputLine::Kind::Other);
}

TEST_CASE("a Ghidra script's header as ScriptInfo reads it; a .py of Ghidra's told from Geryon's") {
  test::TempDir d;
  const auto write = [&](const char* name, const char* text) {
    std::ofstream(d.path() / name) << text;
    return d.path() / name;
  };
  const auto java = write("CountThings.java",
                          "/* ###\n * IP: GHIDRA\n */\n"
                          "// Counts the program's functions\n"
                          "// and says how many.\n"
                          "//@category Examples.Counting\n"
                          "//@author someone\n"
                          "//@keybinding ctrl shift C\n"
                          "// not the description: after the tags\n"
                          "import ghidra.app.script.GhidraScript;\n");
  const auto s = fallback::read_ghidra_script(java);
  REQUIRE(s);
  CHECK(s->kind == fallback::GhidraScript::Kind::Java);
  CHECK(s->name == "CountThings");
  CHECK(s->category == "Examples.Counting");
  CHECK(s->author == "someone");
  CHECK(s->keybinding == "ctrl shift C");
  CHECK(s->description == "Counts the program's functions and says how many.");

  const auto pyghidra = write("pyghidra_one.py", "# Lists functions\n# @runtime PyGhidra\n# @category Python\nfor f in currentProgram.getFunctionManager().getFunctions(True):\n    print(f)\n");
  const auto jython = write("old_one.py", "print(currentProgram.getName())\n");
  const auto geryon = write("mine.py", "import geryon as gy\n# currentProgram is Ghidra's name for it\nprint(gy.program)\n");
  CHECK(fallback::is_ghidra_python(pyghidra));
  CHECK(fallback::is_ghidra_python(jython));
  CHECK_FALSE(fallback::is_ghidra_python(geryon));
  const auto py = fallback::read_ghidra_script(pyghidra);
  REQUIRE(py);
  CHECK(py->kind == fallback::GhidraScript::Kind::Python);
  CHECK(py->runtime == "PyGhidra");
  CHECK(py->category == "Python");

  // Found in a folder: Ghidra's scripts, not Geryon's.
  const auto found = fallback::find_ghidra_scripts({d.path()}, std::nullopt);
  std::vector<std::string> names;
  for (const auto& f : found) names.push_back(f.name);
  std::ranges::sort(names);
  CHECK(names == std::vector<std::string>{"CountThings", "old_one", "pyghidra_one"});
  CHECK(std::ranges::none_of(found, [](const auto& f) { return f.read_only; }));
}

TEST_CASE("a Ghidra script run is analyzeHeadless on the program, GeryonState first, its answers in a .properties") {
  ghidra_env::Install install;
  install.root = "/opt/ghidra";
  fallback::ScriptRun run;
  run.project = project::Locator{"/projects", "work"};
  run.program = "/fw/app.bin";
  run.script = "/home/me/ghidra_scripts/Tally.java";
  run.args = {"one", "two words"};
  run.read_only = true;
  run.address = "ram:00401000";
  run.selection = {{"ram:00401000", "ram:0040100f"}};
  run.properties_dir = "/tmp/props";
  auto c = fallback::script_command(install, run, "/state", 2048, "/log", "/scriptlog");
  REQUIRE(c);
  const std::vector<std::string>& a = c->args;
  const auto has = [&](const std::string& s) { return std::ranges::find(a, s) != a.end(); };
  CHECK(a.at(0) == "/projects");
  CHECK(a.at(1) == "work/fw");
  CHECK(has("-noanalysis"));
  CHECK(has("-readOnly"));
  CHECK(has("/home/me/ghidra_scripts;/state"));
  CHECK(has("address=ram:00401000"));
  CHECK(has("selection=ram:00401000-ram:0040100f"));
  const auto pre = std::ranges::find(a, std::string("-preScript"));
  const auto post = std::ranges::find(a, std::string("-postScript"));
  REQUIRE(pre != a.end());
  REQUIRE(post != a.end());
  CHECK(pre < post);  // the state first
  CHECK(*(post + 1) == "Tally.java");
  CHECK(*(post + 2) == "one");
  CHECK(*(post + 3) == "two words");

  test::TempDir d;
  REQUIRE(fallback::write_properties(d.path(), run.script, {{"Count", "3"}, {"Name What?", "a\\b"}}));
  std::ifstream in(d.path() / "Tally.properties");
  const std::string text((std::istreambuf_iterator<char>(in)), {});
  CHECK(text == "Count = 3\nName What? = a\\b\n");  // as GhidraScriptProperties reads it: no escapes
  CHECK_FALSE(fallback::write_properties(d.path(), run.script, {{"a=b", "1"}}));
  CHECK_FALSE(fallback::write_properties(d.path(), run.script, {{"Text", "two\nlines"}}));
  REQUIRE(fallback::write_state_script(d.path()));
  CHECK(std::filesystem::exists(d.path() / "GeryonState.java"));
  CHECK(fallback::script_log_line("2026-11-29 10:00:00 INFO  Tally.java> 12 functions (GhidraScript)  ", "Tally") == "12 functions");
  CHECK(fallback::script_log_line("INFO  Tally.java> 12 functions (GhidraScript)", "Tally") == "12 functions");

  // The keys its asks look up, from the literals: title and message, joined as Ghidra joins them.
  {
    std::ofstream j(d.path() / "Asks.java");
    j << "int n = askInt(\"Count\", \"How many?\");\n"
         "String s = askString( \"Name \" , \"What?\", \"x\");\n"
         "Program p = askProgram(\"Other\", true);\n"
         "String t = askString(title, \"Skipped\");\n"
         "String u = askString(\"Also\", message);\n"
         "int again = askInt(\"Count\", \"How many?\");\n";
  }
  CHECK(fallback::ghidra_script_asks(d.path() / "Asks.java") == std::vector<std::string>{"Count How many?", "Name What?", "Other"});
  {
    std::ofstream p(d.path() / "asks.py");
    p << "x = askYesNo('Go', \"Really?\")\n";
  }
  CHECK(fallback::ghidra_script_asks(d.path() / "asks.py") == std::vector<std::string>{"Go Really?"});
}

