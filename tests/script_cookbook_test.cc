// The cookbook's recipes: every script under examples/scripts runs here against the
// sample program, as `geryon-cli run` runs it, and does what its page of the cookbook says.

#include <doctest/doctest.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "script_fixture.hh"

using namespace geryon;
using geryon::script::Outcome;
using geryon::test::captured;
using geryon::test::runtime;
using geryon::test::sample_project;

namespace {

struct Recipe {
  std::string_view file;
  /// What follows the script's path. `{project}` is a copy of the sample project, `{file}` the
  /// file the sample was imported from, `{csv}` a file of labels.
  std::vector<std::string> args;
  /// Each is in what it prints.
  std::vector<std::string_view> prints;
  /// Python that looks at the copy afterwards, as `p`; it is run if there is any, and must not raise.
  std::string_view after = {};
};

const std::vector<Recipe>& recipes() {
  static const std::vector<Recipe> all = {
      {"functions_by_size.py",
       {"{project}", "/sample"},
       {"00401000      11 bytes    0 calls in    1 out  main\n00401010       6 bytes    1 calls in    0 out  helper\n2 functions\n"}},
      {"who_calls.py", {"{project}", "/sample", "helper"}, {"00401004  main                      CALL helper\n1 calls to helper\n"}},
      {"strings_and_users.py", {"{project}", "/sample"}, {"00402000  'hello'  ", ", helper\n"}},
      {"rename_by_pattern.py",
       {"{project}", "/sample", "^help(.*)$", "assist\\1"},
       {"Rename ^help(.*)$\n", "1  rename ram:401010 \"helper\" -> \"assister\"\n", "renamed: 1\n"},
       "assert p.functions['assister'].address == 0x401010 and not p.can_undo"},
      {"comment_calls.py",
       {"{project}", "/sample"},
       {"1 calls commented\n"},
       "assert p.comments.get(0x401004, 'post') == 'undefined helper()' and p.comments.get(0x401004, 'eol') == 'calls the helper'"},
      {"labels_from_csv.py",
       {"{project}", "/sample", "{csv}"},
       {"3 labels made\n"},
       "assert p.address('the_call') == 0x401004 and p.address('util::leave') == 0x401009 and p.address('recipes::word') == 0x402008"},
      {"define_struct.py",
       {"{project}", "/sample", "0x402008"},
       {"00402008: pair, 8 bytes\n  +0  dword    first\n  +4  dword    second\n"},
       "d = p.data.at(0x402008)\nassert d.type == 'pair' and d.length == 8 and p.types['/recipes/pair'].description.startswith('Two numbers')"},
      {"search_decompiled.py", {"{project}", "/sample", "helper"}, {": helper();\n", "helper:2: undefined8 helper(void)\n", "3 lines match\n"}},
      {"export_json.py",
       {"{project}", "/sample"},
       {"\"program\": \"sample\"", "\"language\": \"x86:LE:64:default\"", "\"image_base\": \"00401000\"", "\"name\": \"main\"",
        "\"address\": \"00401010\"", "\"signature\": \"undefined helper()\"", "\"text\": \"hello\""}},
      {"quick_look.py", {"{file}"}, {"sample: x86:LE:64:default, 2 functions, 4 strings\n", "  00401000        64  r-x  .text\n", "  analysis: "}},
      {"tag_roots.py",
       {"{project}", "/sample"},
       {"00401000  main\n1 roots\n"},
       "assert 'ROOT' in p.functions['main'].tags and 'ROOT' not in p.functions['helper'].tags\n"
       "assert [b.comment for b in p.bookmarks if b.category == 'roots'] == ['nothing calls this']"},
      {"nop_out.py",
       {"{project}", "/sample", "0x401004"},
       {"00401004: CALL helper -> 5 NOP\n"},
       "assert p.memory.read(0x401004, 5) == b'\\x90' * 5 and [str(p.instructions.at(0x401004 + i)) for i in range(6)] == ['NOP'] * 5 + ['POP RBP']"},
      {"constant_returns.py", {"{project}", "/sample"}, {"00401010  helper returns 0x2a\n"}},
      {"find_bytes.py", {"{project}", "/sample"}, {"00401000  main+0x0\n1 matches of 55 48 89 e5\n"}},
      {"functions_matching.py",
       {"{project}", "/sample", "--pattern", "h*", "--least", "6"},
       {"Functions matching h*: 1\naddress   name    size\n--------  ------  ----\n00401010  helper     6\n"}},
      {"control_flow_dot.py",
       {"{project}", "/sample", "main"},
       {"digraph \"main\" {\n", "  \"00401000\" [label=\"00401000  PUSH RBP\\l00401001  MOV RBP,RSP\\l00401004  CALL helper\\l00401009  POP RBP\\l0040100a  RET\\l\"];\n", "}\n"}},
  };
  return all;
}

const std::filesystem::path kScripts = GERYON_EXAMPLE_SCRIPTS;

/// What a recipe is given, with the copy's own paths where it names one.
std::vector<std::string> arguments(const Recipe& recipe, const test::SampleProject& sample, const test::SampleCopy& copy) {
  std::vector<std::string> args;
  for (const std::string& arg : recipe.args) {
    if (arg == "{project}") {
      args.push_back(copy.gpr.string());
    } else if (arg == "{file}") {
      args.push_back((sample.dir.path() / "sample").string());
    } else if (arg == "{csv}") {
      args.push_back((copy.dir.path() / "labels.csv").string());
    } else {
      args.push_back(arg);
    }
  }
  return args;
}

}  // namespace

TEST_CASE("every recipe of the cookbook runs on the sample and does what it says") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  for (const Recipe& recipe : recipes()) {
    CAPTURE(recipe.file);
    const test::SampleCopy copy(*sample);
    copy.dir.write("labels.csv", "# address, name, namespace\n0x401004,the_call\nmain+9,leave,util\n\n0x402008, word, recipes\n");
    captured().clear();
    const Outcome o = runtime().run_file(kScripts / recipe.file, arguments(recipe, *sample, copy));
    CHECK(o.error == "");
    CHECK(o.exit_code == 0);
    CHECK(captured().take_err() == "");
    const std::string printed = captured().take_out();
    for (std::string_view expected : recipe.prints) {
      CHECK_MESSAGE(printed.find(expected) != std::string::npos, "missing: ", expected, "\nin:\n", printed);
    }
    if (recipe.after.empty()) continue;
    // What it changed is in the project it was given: it saved.
    const Outcome after = runtime().run_source(copy.with("p = gy.open_project({project}).programs['/sample']\n") + std::string(recipe.after), "after.py");
    CHECK(after.error == "");
    CHECK(captured().take_err() == "");
  }
}

TEST_CASE("every script under examples/scripts is a recipe with its run here") {
  std::set<std::string> there, tested;
  for (const auto& entry : std::filesystem::directory_iterator(kScripts)) {
    if (entry.path().extension() == ".py") there.insert(entry.path().filename().string());
  }
  for (const Recipe& recipe : recipes()) tested.insert(std::string(recipe.file));
  CHECK(there == tested);
  // A script's run leaves nothing beside it.
  CHECK(!std::filesystem::exists(kScripts / "__pycache__"));
}

TEST_CASE("a recipe whose transaction fails part way leaves the program as it was") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  copy.dir.write("labels.csv", "0x401004,the_call\nmain+9,not a name,made_for_it\n");
  captured().clear();
  const Outcome o = runtime().run_file(kScripts / "labels_from_csv.py", {copy.gpr.string(), "/sample", (copy.dir.path() / "labels.csv").string()});
  CHECK(o.exit_code == 1);
  CHECK(o.error.find("geryon.Conflict: create_label: Symbol name contains invalid characters: not a name") != std::string::npos);
  CHECK(captured().take_out() == "");
  // Neither the line before the bad one, nor the namespace made for the bad one.
  CHECK(runtime().run_source(copy.with("p = gy.open_project({project}).programs['/sample']\n"
                                        "assert not p.symbols.at(0x401004) and 'made_for_it' not in p.namespaces and not p.can_undo\n")).ok());
  CHECK(captured().take_err() == "");
}

TEST_CASE("a recipe that needs a place says so when it has none") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  test::ambient().set({});
  for (const char* file : {"who_calls.py", "define_struct.py", "nop_out.py", "control_flow_dot.py"}) {
    CAPTURE(file);
    captured().clear();
    const Outcome o = runtime().run_file(kScripts / file, {sample->gpr.string(), "/sample"});
    CHECK(o.exit_code == 1);
    const std::string said = o.error + captured().take_err();
    CHECK_MESSAGE(said.find("put the cursor") != std::string::npos, said);
    CHECK(said.find("Traceback") == std::string::npos);
  }
}
