// The scripting API's writes, on copies of the sample program: what a script changes, how it
// undoes, saves and loses what it didn't save.

#include <doctest/doctest.h>

#include <fstream>

#include "ai_mock.hh"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>

#include "geryon/decomp/decomp_settings.hh"
#include "geryon/settings/files.hh"
#include "geryon/settings/store.hh"
#include "script_fixture.hh"

using namespace geryon;
using geryon::script::Outcome;
using geryon::test::captured;
using geryon::test::runtime;
using geryon::test::sample_project;

namespace {

/// Runs Python against a copy of the sample; true if it ran through.
bool passes(const test::SampleCopy& copy, const char* source, std::string* err = nullptr) {
  captured().clear();
  const Outcome o = runtime().run_source(copy.with(source), "write_test.py");
  // What the script left for the collector is finished here, so a view it left open says so in
  // its own test rather than in whichever comes next.
  (void)runtime().run_source("import gc\ngc.collect()\n", "collect.py");
  const std::string printed = captured().take_err();
  CHECK(o.error == "");
  if (err != nullptr) {
    *err = printed;
  } else {
    CHECK(printed == "");
  }
  return o.ok();
}

}  // namespace

TEST_CASE("a script renames, comments, labels, bookmarks, tags, types and patches") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  std::string err;
  CHECK(passes(copy, R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    assert not p.read_only and p.read_only_reason is None and not p.modified and not p.can_undo and not p.can_redo
    main, helper = p.functions["main"], p.functions["helper"]

    # Names: a function's, a label's. What reads them sees the new one at once.
    helper.name = "answer"
    assert helper.name == "answer" and p.functions["answer"] == helper and "helper" not in p.functions and p.modified
    assert str(p.instructions.at("main+4")) == "CALL answer" and p.address("answer") == 0x401010
    p.symbols["greeting"].name = "hello_text"
    assert p.address("hello_text") == 0x402000 and "greeting" not in p.symbols and p.data.at("hello_text").string == "hello"

    # Comments, of every kind; None clears.
    insn = p.instructions.at("main")
    insn.comment = "saves the frame"
    assert insn.comment == "saves the frame" and p.comments.get("main") == "saves the frame"
    insn.comment = None
    assert insn.comment is None and "eol" not in p.comments.at("main")
    main.comment = "The start."
    main.repeatable_comment = "starts"
    assert (main.comment, main.repeatable_comment) == ("The start.", "starts")
    main.repeatable_comment = None
    p.comments.set(0x401009, "restores it", kind="pre")
    assert p.comments.at(0x401009) == {"pre": "restores it"}
    p.comments.set(0x401009, None, kind="PRE")
    assert p.comments.at(0x401009) == {}

    # Labels: made, in a namespace too, and removed.
    s = p.symbols.create(0x401009, "after_call")
    assert isinstance(s, gy.Symbol) and (s.name, s.address, s.source, s.type) == ("after_call", 0x401009, "USER_DEFINED", "Label")
    assert p.address("after_call") == 0x401009 and s in p.symbols.at(0x401009)
    t = p.symbols.create("util::magic+4", "tail", namespace="util")
    assert t.full_name == "util::tail" and t.address == 0x40200c
    s.delete()
    assert "after_call" not in p.symbols and p.symbols.at(0x401009) == []

    # Bookmarks, tags, flags.
    p.bookmarks.add(helper, "look again")
    assert [(b.address, b.type, b.category, b.comment) for b in p.bookmarks.at(helper)] == [(0x401010, "Note", "", "look again")]
    p.bookmarks.add(helper, "twice", type="Info", category="review")
    assert sorted(b.type for b in p.bookmarks.at(helper)) == ["Info", "Note"]
    p.bookmarks.remove(helper)
    assert [b.type for b in p.bookmarks.at(helper)] == ["Info"]
    helper.add_tag("LEAF")
    assert helper.tags == ["LEAF"]
    helper.remove_tag("LEAF")
    assert helper.tags == [] and not helper.noreturn
    helper.noreturn = True
    assert helper.noreturn
    helper.noreturn = False

    # A signature, as C.
    helper.signature = "int answer(void)"
    assert helper.signature == "int answer(void)" and helper.returns.type == "int", helper.signature

    # Bytes, data, references.
    p.memory.write(0x402010, b"\x01\x02\x03")
    assert p.memory[0x402010:0x402014] == b"\x01\x02\x03\x00"
    d = p.data.create(0x402010, "word")
    assert isinstance(d, gy.Data) and (d.type, d.length, d.bytes) == ("word", 2, b"\x01\x02")
    p.refs.add("main", "util::magic", kind="DATA", operand=0)
    assert [r.to for r in p.refs.from_("main")] == [0x402008]
    p.refs.remove("main", 0x402008)
    assert p.refs.from_("main") == []

    # Code: cleared and disassembled again; a function removed and made again.
    p.clear(0x401015)
    assert p.instructions.at(0x401015) is None
    p.disassemble(0x401015)
    assert str(p.instructions.at(0x401015)) == "RET"
    helper.delete()
    assert p.functions.at(0x401010) is None and len(p.functions) == 1
    try:
        helper.name
        raise AssertionError("a function that's gone answered")
    except gy.NotFound:
        pass
    again = p.functions.create(0x401010, name="again")
    assert isinstance(again, gy.Function) and (again.name, again.address, again.size) == ("again", 0x401010, 6) and len(p.functions) == 2

    # What the program's own rules refuse is a conflict, and changes nothing.
    try:
        p.functions.create("main")
        raise AssertionError("a second function was made at main")
    except gy.Conflict as e:
        assert "already" in str(e).lower(), str(e)
    try:
        again.name = "has a space"
        raise AssertionError("a name with a space was taken")
    except gy.Conflict:
        pass
    assert again.name == "again"

    # All of this run is one step of undo, named for the run.
    assert p.can_undo and p.undo() and not p.can_undo and p.can_redo
    assert [f.name for f in p.functions] == ["main", "helper"] and p.address("greeting") == 0x402000 and main.comment == "Where it all starts."
    assert p.memory[0x402010:0x402013] == b"\x00\x00\x00" and p.data.at(0x402010) is None and not p.undo()
    assert p.redo() and p.functions.get("again") is not None and p.address("hello_text") == 0x402000 and not p.redo()
    assert p.undo()
)py",
               &err));
  // Undone and not saved is still changed since it was opened: closing it says so.
  CHECK(err == "");
}

TEST_CASE("fn.compare(other): two functions compared, in a program or across projects, and the other's name and comments applied") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample), other(*sample);
  std::string source = copy.with(R"py(
with gy.open_project({project}) as proj, gy.open_project({other}) as theirs:
    p = proj.programs["/sample"]
    main, helper = p.functions["main"], p.functions["helper"]

    # Within one program: what the comparison found.
    c = main.compare(helper)
    assert isinstance(c, gy.FunctionComparison) and c.a == main and c.b == helper
    assert 0 <= c.similarity < 1 and c.same + c.changed + c.only_a == len([r for r in c.rows if r[0] is not None])
    assert all(status in ("same", "changed", "only_a", "only_b") for _, _, status in c.rows)
    assert len(c.blocks) >= 1 and all(b[2] in ("identical", "changed", "only_a", "only_b") for b in c.blocks)
    assert c.blocks[0][0] == main.address
    assert "% similar" in repr(c)
    d = c.c_diff()
    assert "- " in d and "+ " in d
    g = c.graph()
    assert len(g.vertices) == len(c.blocks) and all(v["Status"] for v in g.vertices)
    same = main.compare(main)
    assert same.similarity == 1 and same.changed == 0 and all(b[2] == "identical" for b in same.blocks) and not any(l.startswith(("-", "+")) for l in same.c_diff().splitlines())

    # Across projects: their helper renamed and their main commented, then taken.
    q = theirs.programs["/sample"]
    q.functions["helper"].name = "answer"
    q.comments.set(0x401009, "theirs", kind="eol")
    with p.dry_run() as cs:
        helper.compare(q.functions["answer"]).apply(name=True)
    assert len(cs) == 1 and helper.name == "helper"
    helper.compare(q.functions["answer"]).apply(name=True)
    assert helper.name == "answer" and p.functions["answer"] == helper
    main.compare(q.functions["main"]).apply(comments=["EOL"])
    assert p.comments.at(0x401009).get("eol") == "theirs"
    try:
        main.compare(q.functions["main"]).apply(signature="whole")
        raise AssertionError("a signature that's neither skeleton nor full")
    except ValueError:
        pass
    p.save()
    q.save()
)py");
  const std::string literal = "r\"" + other.gpr.string() + "\"";
  source.replace(source.find("{other}"), std::strlen("{other}"), literal);
  CHECK(passes(copy, source.c_str()));
}

TEST_CASE("each run's writes are a step of their own; saving keeps them, and closing without it loses them with a warning") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  runtime().reset_console();
  captured().clear();
  // The console holds the program across inputs: each input is a run.
  CHECK_FALSE(runtime().console(copy.with("proj = gy.open_project({project}); p = proj.programs['/sample']")).incomplete);
  CHECK_FALSE(runtime().console("p.functions['helper'].name = 'first'; p.functions['main'].comment = 'one'").incomplete);
  CHECK_FALSE(runtime().console("p.functions['first'].name = 'second'").incomplete);
  CHECK_FALSE(runtime().console("p.undo(), [f.name for f in p.functions], p.functions['main'].comment").incomplete);
  CHECK(captured().take_out() == "(True, ['main', 'first'], 'one')\n");  // the last run's alone
  CHECK_FALSE(runtime().console("p.undo(), [f.name for f in p.functions], p.functions['main'].comment, p.can_undo").incomplete);
  CHECK(captured().take_out() == "(True, ['main', 'helper'], 'Where it all starts.', False)\n");
  CHECK_FALSE(runtime().console("p.redo(), p.redo(), [f.name for f in p.functions], p.modified").incomplete);
  CHECK(captured().take_out() == "(True, True, ['main', 'second'], True)\n");

  // Saved, it's in the project: another opening of it reads the same.
  CHECK_FALSE(runtime().console("p.save(); p.modified").incomplete);
  CHECK(captured().take_out() == "False\n");
  CHECK_FALSE(runtime().console("p.functions['second'].comment = 'not kept'; p.modified").incomplete);
  CHECK(captured().take_out() == "True\n");
  CHECK(captured().take_err() == "");
  CHECK_FALSE(runtime().console("proj.close()").incomplete);
  CHECK(captured().take_err() == "geryon: /sample closed with unsaved changes (1 step): they are discarded; p.save() keeps them\n");
  CHECK(passes(copy, R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    assert [f.name for f in p.functions] == ["main", "second"] and p.functions["main"].comment == "one"
    assert p.functions["second"].comment is None and not p.modified and not p.can_undo
)py"));
}

TEST_CASE("what can only be read says so when it's written to") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
with gy.open_project({project}, read_only=True) as proj:
    p = proj.programs["/sample"]
    assert p.read_only and "it was opened to read" in p.read_only_reason and not p.modified
    for write in (lambda: setattr(p.functions["main"], "name", "x"), lambda: p.symbols.create(0x401000, "x"),
                  lambda: p.memory.write(0x402000, b"x"), lambda: p.comments.set("main", "x"), lambda: p.save()):
        try:
            write()
            raise AssertionError("a program opened to read was written")
        except gy.ReadOnly as e:
            assert "/sample can't be" in str(e) and "it was opened to read" in str(e), str(e)
    assert p.functions["main"].name == "main" and not p.undo() and not p.can_undo

# Nothing changed is nothing to save, and nothing to warn of.
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    p.save()
    assert not p.modified
)py"));
}

TEST_CASE("a transaction is one step and all or nothing; a dry run leaves only a ChangeSet") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
import json

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    main, helper = p.functions["main"], p.functions["helper"]

    # What a run wrote before a transaction is a step of its own; the transaction another, by its name.
    main.comment = "before"
    with p.transaction("Name things"):
        helper.name = "answer"
        assert helper.name == "answer"                      # inside, the script sees what it wrote
        p.symbols.create(0x401009, "after_call")
        with p.transaction("inner"):                        # one inside another is part of it
            main.add_tag("SEEN")
        for whole in (p.undo, p.redo, p.save):              # a block is all or nothing
            try:
                whole()
                raise AssertionError(f"{whole.__name__} inside a transaction")
            except ValueError:
                pass
    assert (helper.name, main.tags, p.address("after_call")) == ("answer", ["SEEN", "START"], 0x401009)
    assert p.undo() and (helper.name, main.tags, main.comment) == ("helper", ["START"], "before") and "after_call" not in p.symbols
    assert p.undo() and main.comment == "Where it all starts." and not p.can_undo
    assert p.redo() and p.redo() and helper.name == "answer" and not p.can_redo

    # An exception leaving it takes back all it wrote, and leaves nothing to redo.
    try:
        with p.transaction("Half done"):
            helper.name = "half"
            p.symbols.create(0x401001, "half_label")
            raise RuntimeError("stop")
    except RuntimeError:
        pass
    assert helper.name == "answer" and "half_label" not in p.symbols and not p.can_redo
    # So does a write the program refuses, inside one.
    try:
        with p.transaction():
            p.symbols.create(0x401001, "kept?")
            p.functions.create("main")
    except gy.Conflict:
        pass
    assert "kept?" not in p.symbols and p.can_undo
    # A transaction that writes nothing is no step.
    with p.transaction("Nothing"):
        pass
    assert p.undo() and helper.name == "helper"            # what it undoes is "Name things"
    assert p.redo()

    # A dry run: inside it the writes are there; after it the program is as it was.
    with p.dry_run("Rename the rest") as cs:
        helper.name = "tried"
        main.comment = "tried too"
        p.bookmarks.add(main, "marked")
        assert (helper.name, main.comment) == ("tried", "tried too") and len(p.bookmarks.at(main)) == 2
        with p.transaction("inside a dry run"):             # part of the dry run
            p.symbols.create(0x401001, "dry_label")
    assert (helper.name, main.comment) == ("answer", "before") and len(p.bookmarks.at(main)) == 1 and "dry_label" not in p.symbols
    assert not p.can_redo
    assert isinstance(cs, gy.ChangeSet) and len(cs) == 4 and repr(cs) == "<ChangeSet Rename the rest: 4 changes>" and cs.label == "Rename the rest"
    assert [i["op"] for i in cs.items] == ["rename", "comment", "bookmark", "create_label"]
    assert cs.items[0] == {"op": "rename", "address": "ram:401010", "name": "answer", "new_name": "tried"}, cs.items[0]
    assert cs.items[1]["kind"] == "PLATE" and cs.items[1]["text"] == "tried too"
    document = json.loads(cs.to_json())
    assert document["label"] == "Rename the rest" and len(document["items"]) == 4 and document["items"][3]["name"] == "dry_label"
    text = str(cs)
    assert "rename" in text and "tried" in text and "Rename the rest" in text, text

    # Applied, it is one step, by its label.
    cs.apply()
    assert (helper.name, main.comment, p.address("dry_label")) == ("tried", "tried too", 0x401001) and len(p.bookmarks.at(main)) == 2
    assert p.undo() and (helper.name, main.comment) == ("answer", "before") and "dry_label" not in p.symbols
    # A ChangeSet the program no longer takes changes nothing.
    helper.name = "moved_on"
    try:
        cs.apply()
        raise AssertionError("a ChangeSet was applied over a program that had moved on")
    except gy.Conflict as e:
        assert str(e).startswith("none of the ChangeSet was applied: ") and "answer" in str(e), str(e)
    assert (helper.name, main.comment) == ("moved_on", "before") and "dry_label" not in p.symbols

    # gy.dry_run takes the program; with none in front it wants one.
    with gy.dry_run(p, label="By the package") as other:
        main.comment = None
    assert main.comment == "before" and len(other) == 1 and other.label == "By the package"
    try:
        gy.dry_run()
        raise AssertionError("a dry run of no program")
    except ValueError as e:
        assert "needs a program" in str(e)
    # A dry run inside a transaction would take back what the transaction means to keep.
    try:
        with p.transaction():
            with p.dry_run():
                pass
        raise AssertionError("a dry run opened inside a transaction")
    except ValueError as e:
        assert "inside a transaction" in str(e)
    try:
        with p.dry_run() as open_one:
            open_one.apply()
        raise AssertionError("an open dry run was applied")
    except ValueError:
        pass
    p.save()
)py"));
}

TEST_CASE("gy.load imports a file into a project of its own, which goes with the program; p.analyze() runs the analyzers") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  // The projects go where the setting says: a directory of this test's.
  const test::TempDir loads;
  settings::Store store(test::settings_registry());
  REQUIRE(store.set("scripting.load.directory", loads.path().string(), settings::Scope::User).has_value());
  runtime().set_settings(&store);
  // The sample's file, and its code alone as bytes with no format.
  const std::filesystem::path raw = loads.path() / "code.bin";
  {
    std::ofstream out(raw, std::ios::binary);
    const unsigned char code[] = {0x55, 0x48, 0x89, 0xe5, 0xe8, 0x07, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3};
    out.write(reinterpret_cast<const char*>(code), sizeof code);
  }
  std::string source = R"py(
import os
loads, elf, raw = {loads}, {elf}, {raw}
made = lambda: sorted(n for n in os.listdir(loads) if n.startswith("load-"))

with gy.load(elf) as p:
    assert (p.name, p.path, p.read_only, p.language) == ("sample", "/sample", False, "x86:LE:64:default"), (p.name, p.path, p.language)
    assert len(made()) == 1 and os.path.exists(os.path.join(loads, made()[0], "load.gpr"))
    assert [f.name for f in p.functions] == ["entry"] and not p.modified
    # Analysis follows the call, and says how it went.
    done = p.analyze()
    assert isinstance(done, gy.Analysis) and done and done.completed and done.times and isinstance(done.messages, list), repr(done)
    assert all(isinstance(ms, float) for ms in done.times.values()) and repr(done).startswith("<Analysis completed: ")
    assert sorted(f.address for f in p.functions) == [0x401000, 0x401010], [str(f.address) for f in p.functions]
    assert str(p.instructions.at(0x401004)) == "CALL FUN_00401010" and p.modified and p.can_undo
    # A script writes to it as to any program, and can save it, for what that's worth.
    p.functions.at(0x401010).name = "helper"
    p.save()
    assert not p.modified
    p.functions.at(0x401000).comment = "not saved, and not missed"
    # Analyzers are named; a name that isn't one is the caller's mistake.
    for wrong in ({"only": ["No Such Analyzer"]}, {"disable": ["Nor This"]}):
        try:
            p.analyze(**wrong)
            raise AssertionError("an analyzer that isn't was taken")
        except ValueError as e:
            assert "no analyzer is called" in str(e)
    one = sorted(done.times)[0]
    again = p.analyze(only=[one])
    assert again and set(again.times) <= {one}, (one, again.times)
    try:
        with p.transaction():
            p.analyze()
        raise AssertionError("analysis inside a transaction")
    except ValueError:
        pass
assert p.closed and made() == []                          # the project went with it, and said nothing

# Bytes with no format need telling what they are and where they go.
with gy.load(raw, language="x86:LE:64:default", base=0x401000, name="code") as p:
    assert (p.path, p.language, p.memory.blocks[0].start, len(p.functions)) == ("/code", "x86:LE:64:default", 0x401000, 0), (p.path, p.language)
    p.disassemble(0x401000)
    assert str(p.instructions.at(0x401004)) == "CALL SUB_00401010", str(p.instructions.at(0x401004))
    p.functions.create(0x401000, name="main")
    assert p.analyze() and len(p.functions) == 2
assert made() == []
with gy.load(raw, loader="Raw Binary", language="x86:LE:64:default", compiler="gcc", options={"Block Name": "code", "Base Address": "0x1000"}) as p:
    assert (p.compiler, p.memory.blocks[0].name, p.memory.blocks[0].start) == ("gcc", "code", 0x1000)

# What can't be loaded says why, and leaves nothing behind.
for wrong, error in (({"path": raw}, gy.Error), ({"path": raw, "language": "no:such:language"}, ValueError),
                     ({"path": raw, "compiler": "gcc"}, ValueError), ({"path": elf, "loader": "No Such Loader"}, ValueError),
                     ({"path": os.path.join(loads, "missing")}, gy.NotFound), ({"path": elf, "options": {"No Such Option": 1}}, ValueError)):
    try:
        gy.load(wrong.pop("path"), **wrong)
        raise AssertionError(f"loaded with {wrong}")
    except error as e:
        assert str(e), wrong
assert made() == []

# One left open is closed with its project when Python stops, as any project is; closing it twice is fine.
p = gy.load(elf)
assert len(made()) == 1
p.close()
p.close()
assert made() == []
)py";
  const auto put = [&](const std::string& what, const std::filesystem::path& path) {
    const std::string literal = "r\"" + path.string() + "\"";
    const std::size_t at = source.find(what);
    REQUIRE(at != std::string::npos);
    source.replace(at, what.size(), literal);
  };
  put("{loads}", loads.path());
  put("{elf}", sample->dir.path() / "sample");
  put("{raw}", raw);
  captured().clear();
  const Outcome o = runtime().run_source(source, "load_test.py");
  CHECK(o.error == "");
  CHECK(captured().take_err() == "");
  runtime().set_settings(&test::default_settings());

  // What a process that has gone left behind is cleared by the next load; another's that's still
  // there, and what isn't gy.load's at all, is left alone.
  const auto leave = [&](const char* name, const std::string& marker) {
    std::filesystem::create_directories(loads.path() / name / "inside");
    if (!marker.empty()) std::ofstream(loads.path() / name / ".geryon-load") << marker << '\n';
  };
  leave("load-999999999-1", "999999999");      // no such process
  leave("load-1-1", "1");                      // init is always there
  leave("load-unmarked", "");
  leave("other", "999999999");
  runtime().set_settings(&store);
  captured().clear();
  const Outcome again = runtime().run_source("with gy.load(r\"" + (sample->dir.path() / "sample").string() + "\") as p:\n    pass\n", "load_test.py");
  CHECK(again.error == "");
  runtime().set_settings(&test::default_settings());
  CHECK_FALSE(std::filesystem::exists(loads.path() / "load-999999999-1"));
  CHECK(std::filesystem::exists(loads.path() / "load-1-1"));
  CHECK(std::filesystem::exists(loads.path() / "load-unmarked"));
  CHECK(std::filesystem::exists(loads.path() / "other"));
}

TEST_CASE("namespaces, symbols' places, every kind of reference, externals and entry points") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    main, helper = p.functions["main"], p.functions["helper"]

    # Namespaces are symbols, made by their full names with whatever they are in.
    assert [s.full_name for s in p.namespaces] == ["util"] and len(p.namespaces) == 1
    ns = p.namespaces.create("net::http")
    assert (ns.full_name, ns.type, ns.source, ns.address) == ("net::http", "Namespace", "USER_DEFINED", None)
    assert sorted(s.full_name for s in p.namespaces) == ["net", "net::http", "util"] and p.namespaces.create("net::http") == ns
    assert "net" in p.namespaces and ns in p.namespaces and p.namespaces["net::http"] == ns and p.namespaces.get("nope") is None
    # A symbol moves to a namespace by its Symbol or its full name, and to the global one with None.
    greeting = p.symbols["greeting"]
    greeting.namespace = ns
    assert (greeting.full_name, greeting.namespace, [c.name for c in ns.children]) == ("net::http::greeting", "net::http", ["greeting"])
    greeting.namespace = "util"
    assert greeting.full_name == "util::greeting" and p.address("util::greeting") == 0x402000
    greeting.namespace = None
    assert (greeting.full_name, greeting.namespace) == ("greeting", "")
    # A namespace is renamed, moved and removed as any symbol is.
    ns.name = "https"
    assert ns.full_name == "net::https" and "net::http" not in p.namespaces
    ns.namespace = None
    assert ns.full_name == "https"
    ns.namespace = "net"
    p.namespaces["net"].delete()                            # with what is in it
    assert [s.full_name for s in p.namespaces] == ["util"]
    for gone in (lambda: ns.name, lambda: p.namespaces["net"], lambda: setattr(greeting, "namespace", "nowhere")):
        try:
            gone()
            raise AssertionError("a namespace that isn't there")
        except gy.NotFound:
            pass

    # A label's pin and source; making it primary over a function gives the function its name.
    s = p.symbols.create(0x401010, "alias", namespace="util", pinned=True, source="imported")
    assert (s.full_name, s.is_pinned, s.source, s.is_primary) == ("util::alias", True, "IMPORTED", False)
    s.source = "user"
    assert s.source == "USER_DEFINED"
    s.source = "ANALYSIS"
    assert s.source == "ANALYSIS" and not p.symbols["greeting"].is_pinned
    try:
        s.source = "nobody"
        raise AssertionError("a source that isn't one")
    except ValueError:
        pass
    s.make_primary()
    assert s.is_primary and s.type == "Function" and helper.name == "alias" and s.full_name == "util::alias"
    assert [x.full_name for x in p.symbols.at(0x401010)] == ["util::alias", "dup", "helper"]

    # References: to the stack, to a register, offset ones, primary or not, and all of an address's gone.
    insn = p.instructions.at(0x401010)
    shown = lambda a: [(str(r.to), r.type, r.operand, r.source) for r in p.refs.from_(a)]
    assert shown(insn) == [("00402000", "DATA", 1, "USER_DEFINED")]
    p.refs.add_stack(insn, -0x10, kind="READ", operand=1)   # an operand's memory reference gives way to it
    assert shown(insn) == [("Stack[-0x10]", "READ", 1, "USER_DEFINED")]
    p.refs.add_register(insn, "RBX", kind="READ")
    assert ("register:00000018", "READ", 0, "USER_DEFINED") in shown(insn)
    p.refs.add(insn, 0x402008, operand=1, offset=8, source="analysis")
    assert shown(insn) == [("register:00000018", "READ", 0, "USER_DEFINED"), ("00402008", "DATA", 1, "ANALYSIS")]
    data = [r for r in p.refs.from_(insn) if r.to == 0x402008][0]
    data.set_primary(False)
    assert not data.is_primary and not [r for r in p.refs.from_(insn) if r.to == 0x402008][0].is_primary
    data.set_primary()
    assert [r for r in p.refs.from_(insn) if r.to == 0x402008][0].is_primary
    data.delete()
    assert shown(insn) == [("register:00000018", "READ", 0, "USER_DEFINED")]
    p.refs.clear(insn)
    assert p.refs.from_(insn) == []

    # An external reference makes the library and the location it goes to.
    assert len(p.externals) == 0 and p.externals.libraries == []
    to = p.refs.add_external(0x401004, "libc.so.6", "puts", kind="UNCONDITIONAL_CALL")
    assert str(to) == "EXTERNAL:00000001" and to.space == "EXTERNAL" and str(p.instructions.at(0x401004)) == "CALL 00401010=>libc.so.6::puts"
    puts = p.externals["libc.so.6::puts"]
    assert puts == p.externals["puts"] and puts in p.externals and "puts" in p.externals and "gets" not in p.externals
    assert (puts.label, puts.full_name, puts.address, puts.library.name, puts.is_function, puts.function) == ("puts", "libc.so.6::puts", to, "libc.so.6", False, None)
    assert puts.library_address is None and puts.original_name is None and [r.from_ for r in puts.refs] == [0x401004] and p.refs.to(puts) == puts.refs
    # Libraries, linked to programs of the project or not; locations made on their own; functions of them.
    lib = p.externals.add_library("libm.so.6", path="/libs/libm.so.6")
    assert (lib.name, lib.path, lib.locations) == ("libm.so.6", "/libs/libm.so.6", []) and [l.name for l in p.externals.libraries] == ["libc.so.6", "libm.so.6"]
    assert p.externals.add_library("libm.so.6") == lib and lib.symbol.type == "Library"
    lib.path = None
    assert lib.path is None
    lib.path = "/x/libm"
    assert lib.path == "/x/libm"
    cos = p.externals.add("libm.so.6", "cos", address=0x1000)
    assert (cos.library, cos.is_function, cos.library_address, cos.symbol.type, lib.locations) == (lib, False, "00001000", "Label", [cos])
    assert p.externals.add("libm.so.6", "cos", address=0x1000) == cos
    fn = cos.create_function()
    assert cos.is_function and cos.function == fn and fn.name == "cos" and cos.symbol.type == "Function" and cos.create_function() == fn
    fn.signature = "double cos(double x)"
    assert fn.signature == "double cos(double x)"
    mystery = p.externals.add_function("mystery")           # of a library nobody knows
    assert (mystery.full_name, mystery.library.name, mystery.is_function) == ("<EXTERNAL>::mystery", "<EXTERNAL>", True)
    assert [e.full_name for e in p.externals] == ["libc.so.6::puts", "libm.so.6::cos", "<EXTERNAL>::mystery"] and len(p.externals) == 3
    try:
        p.externals["nope"]
        raise AssertionError("an external that isn't there")
    except gy.NotFound:
        pass

    # Somewhere the program can be entered from outside.
    p.add_entry_point(0x401010)
    assert p.entry_points == [0x401000, 0x401010]

    # All of it was one run: one step of undo.
    assert p.undo() and not p.can_undo
    assert [s.full_name for s in p.namespaces] == ["util"] and len(p.externals) == 0 and p.entry_points == [0x401000]
    assert shown(0x401010) == [("00402000", "DATA", 1, "USER_DEFINED")] and helper.name == "helper" and p.symbols["greeting"].full_name == "greeting"
)py"));
}

TEST_CASE("a call to a thunk is a call to its function, and the thunk's own jump on isn't one") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  // As an import's thunk is: its jump has a call's type, COMPUTED_CALL_TERMINATOR, by Ghidra's
  // own making, and the thunk isn't a caller of what it only passes control to.
  CHECK(passes(copy, R"py(
p = gy.open_project({project}).programs["/sample"]
main, helper = p.functions["main"], p.functions["helper"]
with p.transaction("A thunk of helper, and a function that calls it"):
    p.memory.write(0x401020, bytes.fromhex("e9ebffffff"))          # JMP helper
    p.memory.write(0x401028, bytes.fromhex("e8f3ffffff c3"))       # CALL 0x401020 / RET
    p.disassemble(0x401020)
    p.disassemble(0x401028)
    via = p.functions.create(0x401020, "via")
    user = p.functions.create(0x401028, "user")
    via.thunked = helper
    p.refs.add(0x401020, helper, kind="COMPUTED_CALL_TERMINATOR", operand=0)
assert via.is_thunk and via.thunked == helper and any(r.type == "COMPUTED_CALL_TERMINATOR" for r in helper.xrefs)
assert [site.address for site in helper.call_sites] == [0x401004, 0x401028] and helper.callers == [main, user]
assert [site.address for site in via.call_sites] == [0x401028] and via.callers == [user]
assert user.callees == [via] and via.callees == [helper] and helper.callees == []

# One that calls itself still does.
p.refs.add(0x401010, helper, kind="UNCONDITIONAL_CALL", operand=0)
assert [site.address for site in helper.call_sites] == [0x401004, 0x401010, 0x401028] and helper.callers == [main, helper, user]

# An external function is called through its thunks, and where a call goes by a pointer to it
# (an import's, in a PE) by the call itself, whose reference is to the function's EXTERNAL address.
p.refs.add_external(0x401028, "msvcrt.dll", "puts", kind="COMPUTED_CALL")
puts = p.externals["puts"]
puts.create_function()
assert puts.function.is_external and [(site.address, site.type) for site in puts.function.call_sites] == [(0x401028, "COMPUTED_CALL")]
assert puts.function.callers == [user] and user.callees == [puts.function] and via.call_sites == []     # the operand's reference is the external one now
via.thunked = puts.function
# A thunk of another function now: its jump to helper is a call of helper's like any other.
assert [site.address for site in puts.function.call_sites] == [0x401028] and [site.address for site in helper.call_sites] == [0x401004, 0x401010, 0x401020]
p.save()
)py"));
}

TEST_CASE("a program's function tags: each with its comment and its functions") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
p = gy.open_project({project}).programs["/sample"]
main, helper = p.functions["main"], p.functions["helper"]
assert isinstance(p.tags, gy.FunctionTagSet) and len(p.tags) == 1 and [str(t) for t in p.tags] == ["START"]
start = p.tags["START"]
assert isinstance(start, gy.FunctionTag) and (start.name, start.comment, start.functions) == ("START", None, [main])
assert repr(start) == "<FunctionTag START: 1 function>" and start == p.tags["START"] and start != "START" and len({start, p.tags.get("START")}) == 1
assert "START" in p.tags and start in p.tags and "start" not in p.tags and 3 not in p.tags and p.tags.get("NOPE") is None and p.tags.get("NOPE", 1) == 1
try:
    p.tags["NOPE"]
    raise AssertionError("no such tag")
except gy.NotFound as e:
    assert str(e) == "no function tag is called NOPE"

# A tag is made by the first function given it, and sorts with the rest by name.
helper.add_tag("LEAF")
main.add_tag("LEAF")
assert [(t.name, [f.name for f in t.functions]) for t in p.tags] == [("LEAF", ["main", "helper"]), ("START", ["main"])]
assert repr(p.tags["LEAF"]) == "<FunctionTag LEAF: 2 functions>"
# Taken off its last function it stays, with none: Ghidra keeps a tag until it is deleted.
leaf = p.tags["LEAF"]
helper.remove_tag("LEAF")
main.remove_tag("LEAF")
assert leaf.functions == [] and "LEAF" in p.tags and len(p.tags) == 2
# The run's writes are one step: taken back, the tag was never made.
assert p.undo() and not p.can_undo and [str(t) for t in p.tags] == ["START"]
try:
    leaf.name
    raise AssertionError("the tag is gone")
except gy.NotFound:
    pass
)py"));
}

TEST_CASE("where() gives the functions, or the symbols, that are all of what is asked") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
import re
p = gy.open_project({project}).programs["/sample"]
main, helper = p.functions["main"], p.functions["helper"]
def names(found):
    return [x.name for x in found]

# Nothing asked is everything, in the set's order; what comes back is an iterator.
found = p.functions.where()
assert iter(found) is found and names(found) == ["main", "helper"] and names(found) == []
assert names(p.functions.where(name="ma*")) == ["main"] and names(p.functions.where(name="*e*")) == ["helper"]
assert names(p.functions.where(name="main")) == ["main"] and names(p.functions.where(name="mai")) == [] and names(p.functions.where(name="hel?er")) == ["helper"]
assert names(p.functions.where(name=re.compile("^(m|h)"))) == ["main", "helper"] and names(p.functions.where(name=re.compile("lp"))) == ["helper"]
assert names(p.functions.where(name=re.compile("MAIN", re.I))) == ["main"]
assert names(p.functions.where(tag="START")) == ["main"] and names(p.functions.where(tag=p.tags["START"])) == ["main"] and names(p.functions.where(tag="NOPE")) == []
assert names(p.functions.where(thunk=False)) == ["main", "helper"] and names(p.functions.where(thunk=True)) == []
assert names(p.functions.where(external=False, default_name=False)) == ["main", "helper"] and names(p.functions.where(default_name=True)) == []
assert names(p.functions.where(namespace="")) == ["main", "helper"] and names(p.functions.where(namespace="util")) == []
# Where it starts: a set, a range, a block, another function's body.
text, data = p.memory.block_at(0x401000), p.memory.block_at(0x402000)
assert names(p.functions.where(within=text)) == ["main", "helper"] and names(p.functions.where(within=data)) == []
assert names(p.functions.where(within=helper)) == ["helper"] and names(p.functions.where(within=main.body)) == ["main"]
assert names(p.functions.where(within=main.body.ranges[0], name="h*")) == [] and names(p.functions.where(within=(0x401008, "helper+2"))) == ["helper"]
# All of what is asked.
assert names(p.functions.where(name="*", tag="START", thunk=False, within=text)) == ["main"]

# What changes shows: a thunk, a default name, a namespace, an external function.
with p.transaction("More to filter"):
    p.memory.write(0x401020, bytes.fromhex("e9ebffffff"))
    p.disassemble(0x401020)
    via = p.functions.create(0x401020)
    via.thunked = helper
    plain = p.functions.create(0x401028)
    helper.namespace = p.namespaces.create("util::deep")
    p.refs.add_external(0x401004, "libc.so.6", "puts", kind="UNCONDITIONAL_CALL")
    p.externals["puts"].create_function()
assert names(p.functions.where(thunk=True)) == ["helper"] and [f.address for f in p.functions.where(thunk=True)] == [0x401020]
assert names(p.functions.where(default_name=True)) == ["helper", "FUN_00401028"] and names(p.functions.where(default_name=True, thunk=False)) == ["FUN_00401028"]
assert names(p.functions.where(external=True)) == ["puts"] and names(p.functions.where(within=text, name="p*")) == []
# A thunk with no name of its own goes by its function's, namespace and all.
assert names(p.functions.where(namespace="util::deep")) == ["helper", "helper"] and names(p.functions.where(namespace="util*", thunk=False)) == ["helper"]
assert names(p.functions.where(namespace="util")) == [] and [f.address for f in p.functions.where(namespace=re.compile("deep$"), thunk=True)] == [0x401020]
assert names(p.functions.where(namespace=p.symbols["util::deep"], thunk=False)) == ["helper"] and names(p.functions.where(namespace="libc.so.6")) == ["puts"]

# Symbols the same way.
assert names(p.symbols.where(name="d*")) == ["dup", "dup", "deep"] and names(p.symbols.where(name="dup", within=text)) == ["dup"]
assert names(p.symbols.where(type="namespace")) == ["util", "deep"] == names(p.symbols.where(type="Namespace"))
assert names(p.symbols.where(type="Function", source="default")) == ["helper", "FUN_00401028"]       # the thunk, by its function's name
assert names(p.symbols.where(namespace="util", type="label")) == ["magic"] and names(p.symbols.where(namespace=p.symbols["util"])) == ["magic", "deep"]
assert [s.address for s in p.symbols.where(primary=False, within=text)] == [0x401010] and names(p.symbols.where(primary=False, type="label")) == ["dup", "dup"]
assert names(p.symbols.where(source="USER_DEFINED", type="Label", within=data)) == names(p.symbols.where(source="user", type="label", within=data)) == ["greeting", "magic", "dup"]
assert names(p.symbols.where(within=data)) == ["greeting", "magic", "dup"] and names(p.symbols.where(within=helper)) == ["helper", "dup"]
assert names(p.symbols.where(name=re.compile("^gr"))) == ["greeting"] and names(p.symbols.where(type="library")) == ["libc.so.6"]
assert names(p.symbols.where(source="imported")) == [] and len(list(p.symbols.where())) == len(p.symbols) == 12

# What isn't a filter says so.
for call, error, said in ((lambda: p.functions.where(name=3), TypeError, "name= takes a glob"), (lambda: p.functions.where(tag=3), TypeError, "tag= takes"),
                          (lambda: p.functions.where(within=0x401000), TypeError, "within= takes"), (lambda: p.symbols.where(source="guess"), ValueError, "a source is"),
                          (lambda: p.functions.where("main"), TypeError, "")):
    try:
        call()
        raise AssertionError("taken: " + said)
    except error as e:
        assert said in str(e), str(e)
p.save()
)py"));
}

TEST_CASE("gy.decompiler lists what the decompiler has to set, and a call's overrides are the call's own") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
p = gy.open_project({project}).programs["/sample"]
main, helper = p.functions["main"], p.functions["helper"]
d = gy.decompiler
assert isinstance(d, gy.DecompilerCatalog) and repr(d) == f"<DecompilerCatalog: {len(d.options)} options, {len(d.rules)} rules, {len(d.groups)} groups, {len(d.styles)} styles>"
assert len(d.options) > 30 and len(d.rules) > 150 and len(d.actions) > 70 and len(d.groups) > 20
assert sorted(d.styles) == ["decompile", "firstpass", "jumptable", "normalize", "paramid", "register"]

# An option, by the decompiler's own name: what it takes, the settings that send it, what they send.
o = d.options["inferconstptr"]
assert isinstance(o, gy.DecompilerOption) and repr(o) == "<DecompilerOption inferconstptr>"
assert (o.name, o.params, o.settings) == ("inferconstptr", ("bool",), ["decompiler.analysis.infer_constant_pointers"])
assert o.doc.startswith("Toggle whether the decompiler attempts to infer constant pointers")
assert o.sent() == [] and o.sent(p) == [] and o.sent(main) == []                       # nothing: the decompiler's default stands
assert d.options["readonly"].sent() == [("on",)] and d.options["commentinstruction"].sent(p) == [("user1", "on"), ("user3", "on")]
assert d.options["extrapop"].params == ("int", "string") and d.options["extrapop"].settings == ["decompiler.expert.option.extrapop"]
assert len(d.options["commentinstruction"].settings) == 5 and d.options["setaction"].settings == ["decompiler.expert.root_action"]
assert [name for name, option in d.options.items() if not option.settings] == ["setlanguage", "togglerule"]

# A rule, a group, an action, a style.
r = d.rules["collect_terms"]
assert isinstance(r, gy.DecompilerRule) and repr(r) == "<DecompilerRule collect_terms [analysis]>"
assert (r.name, r.class_name, r.group, r.setting) == ("collect_terms", "RuleCollectTerms", "analysis", "decompiler.expert.rule.collect_terms")
assert r.doc.startswith("Collect terms in a sum") and (r.value(), r.value(p), r.value(main)) == ("default", "default", "default")
assert r.enabled() and r.enabled(main) and r.enabled(style="normalize") and not r.enabled(main, style="firstpass")
g = d.groups["deadcode"]
assert isinstance(g, gy.DecompilerGroup) and repr(g) == "<DecompilerGroup deadcode>"
assert (g.name, g.actions, g.rules, g.setting, g.value(p)) == ("deadcode", ["deadcode"], ["earlyremoval"], "decompiler.expert.group.deadcode", "default")
assert g.enabled() and g.enabled(helper) and not g.enabled(style="firstpass")
a = d.actions[0]
assert isinstance(a, gy.DecompilerAction) and (a.name, a.group) == ("start", "base") and a.class_name.startswith("Action") and repr(a) == "<DecompilerAction start [base]>"
s = d.styles["firstpass"]
assert isinstance(s, gy.DecompilerStyle) and (s.name, s.groups) == ("firstpass", ["base"]) and "deadcode" in d.styles["decompile"].groups
assert all(x.group in d.groups for x in d.rules.values()) and all(x.group in d.groups for x in d.actions)
assert {group for style in d.styles.values() for group in style.groups} - set(d.groups) == {"siganalysis"}     # paramid's, with nothing of its own in it
for call, error in ((lambda: r.value(3), TypeError), (lambda: r.enabled(style="guess"), ValueError), (lambda: d.options["nosuch"], KeyError)):
    try:
        call()
        raise AssertionError("taken")
    except error:
        pass

# A call's own options, by the decompiler's names: a value, a tuple of them, a list to send one after the other.
plain = main.decompile().c
assert "/* calls the helper */" in plain and "/* Where it all starts. */" in plain
assert "// calls the helper" in main.decompile(options={"commentstyle": "cplusplus"}).c
assert "calls the helper" not in main.decompile(options={"commentinstruction": ("user1", False)}).c
assert "/* calls the helper */" in main.decompile(options={"commentinstruction": [("user1", False), ("user1", True)]}).c
# A group off: what dead code elimination took away is there. A rule, by its name or its class.
assert "unaff_retaddr" not in helper.decompile().c and "unaff_retaddr" in helper.decompile(groups={"deadcode": False}).c
assert helper.decompile(rules={"RuleCollectTerms": False, "earlyremoval": True}).c == helper.decompile().c
# None of it is stored: the next decompile is as the first, and the settings say what they said.
assert main.decompile().c == plain and "unaff_retaddr" not in helper.decompile().c
assert g.value(helper) == "default" and d.options["commentstyle"].sent(main) == []

# High p-code takes a style as well, which is the settings' own with none given.
assert helper.high_pcode().style == "decompile" and helper.high_pcode("firstpass").style == helper.high_pcode(style="firstpass").style == "firstpass"
assert len(helper.high_pcode(style="firstpass").ops) > len(helper.high_pcode().ops) < len(helper.high_pcode(groups={"deadcode": False}).ops)
assert helper.high_pcode(style="normalize", rules={"collect_terms": False}).style == "normalize"
# And every function of a batch is decompiled with them.
assert sorted((x.function.name, "// " in x.c) for x in p.decompile_many(options={"commentstyle": "cplusplus"})) == [("helper", False), ("main", True)]

for call, error, said in (
        (lambda: main.decompile(rules={"RuleNoSuch": False}), ValueError, 'the decompiler has no rule "RuleNoSuch"'),
        (lambda: main.high_pcode(style="guess"), ValueError, 'not "guess"'),
        (lambda: main.decompile(options={"nosuch": 1}), ValueError, 'the decompiler has no option "nosuch"'),
        (lambda: main.decompile(groups={"nosuch": True}), ValueError, 'the decompiler has no group of actions "nosuch"'),
        (lambda: list(p.decompile_many(groups={"nosuch": True})), ValueError, "nosuch"),
        (lambda: main.decompile(options=3), TypeError, "options= takes a dict"),
        (lambda: main.decompile(rules={"collect_terms": 1}), TypeError, "rules= says True or False"),
        (lambda: main.decompile(options={"maxlinewidth": (1, 2, 3, 4)}), ValueError, "one to three values"),
        (lambda: main.decompile(options={"maxlinewidth": 1.5}), TypeError, "an option's value is"),
        (lambda: main.decompile(style="normalize"), TypeError, "")):                    # a style is high p-code's
    try:
        call()
        raise AssertionError("taken: " + said)
    except error as e:
        assert said in str(e), str(e)
)py"));
}

TEST_CASE("a script's decompiles are set as the project, the program and the function have the decompiler") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  // What the application keeps in the project's sidecar: the project's own settings, the
  // program's, and those of one function, main.
  const std::filesystem::path sidecar = copy.dir.path() / "fixture.geryon";
  const decomp::ProgramScopes scopes = decomp::program_scopes(sidecar, copy.gpr.string(), "/sample");
  const std::string main_key = "ram-0000000000401000";
  {
    using settings::Scope;
    settings::Store writer(test::settings_registry());
    const settings::Context of_main = scopes.of(main_key);
    REQUIRE(writer.set("decompiler.display.indent", std::int64_t{4}, Scope::Project, scopes.context.project));
    REQUIRE(writer.set("decompiler.display.comment_style", std::string("cplusplus"), Scope::Program, scopes.context.program));
    REQUIRE(writer.set("decompiler.display.comments.eol", false, Scope::Function, of_main.function));
    REQUIRE(writer.set("decompiler.expert.rule.collect_terms", std::string("off"), Scope::Function, of_main.function));
    std::filesystem::create_directories(scopes.function_dir(main_key));
    REQUIRE(settings::save_scope(writer, Scope::Project, sidecar, scopes.context.project));
    REQUIRE(settings::save_scope(writer, Scope::Program, scopes.dir, scopes.context.program));
    REQUIRE(settings::save_scope(writer, Scope::Function, scopes.function_dir(main_key), of_main.function));
  }
  CHECK(passes(copy, R"py(
p = gy.open_project({project}).programs["/sample"]
main, helper = p.functions["main"], p.functions["helper"]
d = gy.decompiler

# What is in effect for the user, for the program, and for each function.
style, comments, indent = d.options["commentstyle"], d.options["commentinstruction"], d.options["indentincrement"]
assert style.sent() == [] and style.sent(p) == style.sent(helper) == style.sent(main) == [("cplusplus",)]
assert ("user1", "on") in comments.sent() and ("user1", "on") in comments.sent(p) and ("user1", "on") in comments.sent(helper)
assert ("user1", "on") not in comments.sent(main)
assert indent.sent() == [] and indent.sent(p) == indent.sent(main) == [("4",)]
rule = d.rules["collect_terms"]
assert (rule.value(), rule.value(p), rule.value(helper), rule.value(main)) == ("default", "default", "default", "off")
assert rule.enabled() and rule.enabled(helper) and not rule.enabled(main)

# Each function is decompiled as its own scope has the decompiler, as the Decompiler panel shows it.
c = main.decompile().c
assert "// Where it all starts." in c and "calls the helper" not in c and "\n    helper();" in c
assert "\n    return 0x2a;" in helper.decompile().c
# A call's own goes on top of that.
assert "// calls the helper" in main.decompile(options={"commentinstruction": ("user1", True)}).c
assert "\n  helper();" in main.decompile(options={"indentincrement": 2}).c
# In a batch each has its own, and high p-code is made the same way.
many = {x.function.name: x.c for x in p.decompile_many()}
assert many == {"main": c, "helper": helper.decompile().c}
assert main.high_pcode().style == "decompile"
)py"));
  // The settings of the scripting tests themselves have none of it: the project's were read into a copy.
  CHECK_FALSE(test::default_settings().has_layers(settings::Scope::Program, scopes.context.program));
  CHECK_FALSE(test::default_settings().has_layers(settings::Scope::Project, scopes.context.project));
}

TEST_CASE("a function's basic blocks and raw p-code, a search of memory, and the archives types came from") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  // A type archive of the Ghidra install's, to take a type from.
  const std::filesystem::path gdt = test::real_ghidra()->root / "Ghidra/Features/Base/data/typeinfo/generic/generic_clib_64.gdt";
  std::string source = R"py(
p = gy.open_project({project}).programs["/sample"]
main, helper = p.functions["main"], p.functions["helper"]
# A function with a branch in it: TEST EDI,EDI / JZ +3 / XOR EAX,EAX / RET / MOV EAX,1 / RET.
p.memory.write(0x401020, bytes.fromhex("85ff 7403 31c0 c3 b801000000 c3"))
p.disassemble(0x401020)
pick = p.functions.create(0x401020, "pick")

# Basic blocks, in address order, with the ways out of each and the blocks they lead to.
test, zero, one = pick.blocks
assert all(isinstance(b, gy.BasicBlock) for b in pick.blocks) and repr(test) == "<BasicBlock 00401020-00401023>"
assert (test.address, test.start, test.end, test.size, test.range.first, test.range.last) == (0x401020, 0x401020, 0x401023, 4, 0x401020, 0x401023)
assert isinstance(test.range, gy.AddressRange) and test.range == pick.blocks[0].range
assert [str(i) for i in test.instructions] == ["TEST EDI,EDI", "JZ LAB_00401027"] and [str(i) for i in one.instructions] == ["MOV EAX,0x1", "RET"]
assert (test.flow_type, zero.flow_type, one.flow_type) == ("CONDITIONAL_JUMP", "TERMINATOR", "TERMINATOR")
assert test.flows == [("CONDITIONAL_JUMP", 0x401027), ("FALL_THROUGH", 0x401024)] and zero.flows == [] == one.flows
assert test.successors == [one, zero] and test.predecessors == [] and zero.successors == [] and zero.predecessors == [test] == one.predecessors
assert test.function == pick and (zero.start, zero.end, one.start, one.end) == (0x401024, 0x401026, 0x401027, 0x40102c)
assert 0x401022 in test and "pick+2" in test and 0x401024 not in test and None not in test
assert test == pick.blocks[0] and test != zero and test != "x" and len({test, zero, pick.blocks[0]}) == 2 and p.address(zero) == 0x401024      # address-like
# A call doesn't end a block, and what is called is no successor: it is among the flows.
whole, = main.blocks
assert (whole.start, whole.end, whole.flow_type, whole.successors, whole.predecessors) == (0x401000, 0x40100a, "TERMINATOR", [], [])
assert whole.flows == [("UNCONDITIONAL_CALL", 0x401010)] and helper.blocks[0].predecessors == [] and len(helper.blocks) == 1
# A block that is no more says so.
gone = pick.blocks[2]
p.clear(0x401027, 0x40102c)
try:
    gone.flow_type
    raise AssertionError("the block is gone")
except gy.NotFound as e:
    assert str(e) == "no basic block starts at 00401027 any more"
assert gone.instructions == [] and len(pick.blocks) == 2
p.disassemble(0x401027)
assert pick.blocks == [test, zero, one] and gone.flow_type == "TERMINATOR"

# A function's raw p-code is its instructions', in order, each op with its instruction's address.
ops = helper.pcode()
assert all(isinstance(op, gy.PcodeOp) for op in ops) and [op.opcode for op in ops] == ["COPY", "LOAD", "INT_ADD", "RETURN"]
assert [op.address for op in ops] == [0x401010, 0x401015, 0x401015, 0x401015]
assert [str(op) for op in ops] == [str(op) for insn in helper.instructions for op in insn.pcode]
assert [str(op) for op in main.pcode("sleigh")] == [str(op) for insn in main.instructions for op in insn.pcode_variant("sleigh")]
helper.call_fixup = "x86_return_thunk"
assert [op.opcode for op in main.pcode("decompiler")].count("CALL") == 0 and [op.opcode for op in main.pcode()].count("CALL") == 1
helper.call_fixup = None

# A search of memory: bytes, or hex with ? for any half of a byte; each match as it is asked for.
found = p.memory.search(b"hello")
assert iter(found) is found and next(found) == 0x402000 and next(found, None) is None
assert list(p.memory.search("44 33 22 11")) == [0x402008] and list(p.memory.search("44332211")) == [0x402008]
assert list(p.memory.search("b8 ?? 00 00 00")) == [0x401010, 0x401027] and list(p.memory.search("b? 2a")) == [0x401010]
assert list(p.memory.search(bytearray(b"\x55\x48\x89\xe5"))) == [0x401000] and next(p.memory.search(b"nothing like it"), None) is None
# Kept to a function, a block, a range or a set; and to aligned addresses.
assert list(p.memory.search("c3", within=pick)) == [0x401026, 0x40102c] and list(p.memory.search("c3", within=helper.body)) == [0x401015]
assert list(p.memory.search(b"hello", within=p.memory.block_at(0x401000))) == [] and list(p.memory.search(b"hello", within=p.memory.block_at(0x402000))) == [0x402000]
assert list(p.memory.search("c3", within=pick, align=4)) == [0x40102c]
# The Search panel's modes: results that combine as its tabs do.
hits = p.search.bytes("b8 ?? 00 00 00")
assert [m.address for m in hits] == [0x401010, 0x401027] and len(hits) == 2 and hits[0].bytes[:1] == b"\xb8" and not hits.more
assert [m.address for m in p.search.bytes("hello", "string")] == [0x402000] and len(p.search.bytes("HELLO", "string", case=True)) == 0
value = p.search.bytes("0x11223344", "value")
assert [m.address for m in value] == [0x402008] and value[0].text == "287454020"
two = p.search.bytes("c3", within=pick)
assert [m.address for m in two] == [0x401026, 0x40102c] and [m.address for m in two - p.search.bytes("c3", within=zero.range)] == [0x40102c]
assert len(p.search.bytes("00", max=3)) == 3 and p.search.bytes("00", max=3).more
assert [(m.address, m.field) for m in p.search.text("pick", fields="labels", match="exact")] == [(pick.address, "Label")]
assert p.search.instructions(["push rbp", "mov rbp*rsp"])[0].address == 0x401000
# Assembly with wildcards (WildcardAssembler): each line's every encoding, one after another.
prologue = p.search.assembly(["PUSH `Q1`", "MOV RBP,`Q2`"])
assert prologue[0].address == 0x401000 and prologue[0].length == 4 and prologue[0].bytes == bytes.fromhex("554889e5"), list(prologue)
assert p.search.assembly("PUSH RBP\nMOV RBP,RSP", code_only=True)[0].text == "PUSH RBP; MOV RBP,RSP"
assert len(p.search.assembly(["PUSH `Q1/R1[0-5]`", "MOV RBP,`Q2`"], within=(0x401000, 0x401003))) == 0
# The sample's MOV EAX,0x2a has a reference on its operand: left out unless asked for, as Ghidra's.
assert [m.address for m in p.search.scalars(0x2a)] == [] and [m.address for m in p.search.scalars(0x2a, include_referenced=True)] == [0x401010]
assert [(m.address, m.value, m.bits) for m in p.search.scalars("0..0x100")] == [(0x401027, 1, 32)]
assert p.search.pattern_of(0x401000, 0x401000)["hex"] == "55 "
# Search and replace: a ChangeSet to look at or apply, one step of undo.
renames = p.search.replace("help", "assist", kinds="functions")
assert len(renames) == 1 and '"new_name": "assister"' in renames.to_json(), renames.to_json()
renames.apply()
assert p.functions.get("assister") is not None and p.functions.get("helper") is None
p.search.replace("assist", "help", kinds=["functions"]).apply()
assert p.functions.get("helper") is not None
# String candidates: "hello" in the sample's data, its status, and Make String's ChangeSet.
hello = [m for m in p.search.strings(min_length=4, defined=True) if m.address == 0x402000]
assert len(hello) == 1 and hello[0].text == "hello" and hello[0].field == "string", [(hex(m.address), m.text, m.value) for m in p.search.strings(min_length=4, defined=True)]
made = p.search.make_strings(hello)
assert len(made) == 1 and '"op": "make_string"' in made.to_json() and '"type": "string"' in made.to_json()
assert '"char_array": true' in p.search.make_strings(hello, char_array=True, offset=1).to_json()
try:
    p.search.bytes("zz")
    raise AssertionError("not hex")
except gy.Error as e:
    assert str(e) == "'z' isn't a hex digit"
# More matches than are found at a time: every one of them, once, in order.
zeros = list(p.memory.search("00"))
assert len(zeros) > 300 and zeros == sorted(set(zeros)) and all(p.memory[a] == 0 for a in zeros[:50])
p.memory.write(0x402010, bytes(16))
many = list(p.memory.search("00 00", within=(0x402010, 0x40201f)))      # between two addresses
assert many == [0x402010 + i for i in range(15)]                    # one match can start inside another
assert list(p.memory.search("c3", within=("pick", pick.blocks[1].end))) == [0x401026] and list(p.memory.search("c3", within=zero.range)) == [0x401026]

# A search goes a piece at a time, 16 MiB each: a match across where one ends is found, once.
big = p.memory.create_block("big", 0x10000000, 0x1000010)
p.memory.write(0x10000000 + 0x1000000 - 2, bytes.fromhex("deadbeef"))
p.memory.write(0x10000000 + 0x1000000 - 8, bytes.fromhex("de"))
assert list(p.memory.search("de ad be ef", within=big)) == [0x10fffffe] and list(p.memory.search("de ??", within=big)) == [0x10fffff8, 0x10fffffe]
assert next(p.memory.search("01 02 03", within=big), None) is None
big.delete()

# The archives its types were taken from.
assert p.types.archives == []
size_t = p.types.from_archive({gdt}, "size_t")
assert size_t.source_archive == "generic_clib_64" and p.types.archives == ["generic_clib_64"]

for call, error, said in ((lambda: p.memory.search("zz"), ValueError, "not a hex digit"), (lambda: p.memory.search(b""), ValueError, "nothing in the pattern"),
                          (lambda: p.memory.search(3), TypeError, "a pattern is bytes"), (lambda: p.memory.search("c3", align=0), ValueError, "align is 1 or more"),
                          (lambda: p.memory.search("c3", within=3), TypeError, "within= takes"), (lambda: helper.pcode("guess"), ValueError, 'not "guess"'),
                          (lambda: p.memory.search("c3", within=(0x402000, 0x401000)), ValueError, "in that order")):
    try:
        call()
        raise AssertionError("taken: " + said)
    except error as e:
        assert said in str(e), str(e)
p.save()
)py";
  const std::string literal = "r\"" + gdt.string() + "\"";
  source.replace(source.find("{gdt}"), 5, literal);
  CHECK(passes(copy, source.c_str()));
}

TEST_CASE("an instruction's raw p-code as a decompile is given it has the fixups in") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
p = gy.open_project({project}).programs["/sample"]
call, helper = p.instructions.at("main+4"), p.functions["helper"]
plain = ["RSP = INT_SUB RSP, 8:8", "STORE ram(RSP), 0x401009:8", "CALL *[ram]0x401010:8"]
assert [[str(op) for op in call.pcode_variant(v)] for v in ("sleigh", "overrides", "decompiler")] == [plain] * 3

# A call fixup of the compiler spec's, on the function called: the decompiler is given its
# p-code in place of the CALL, and so is a script that asks for that. The listing's stays.
helper.call_fixup = "x86_return_thunk"
seen = call.pcode_variant("decompiler")
assert [str(op) for op in seen] == plain[:2] + ["RIP = LOAD ram(RSP)", "RSP = INT_ADD RSP, 8:8", "RETURN RIP"]
assert all(isinstance(op, gy.PcodeOp) and op.address == 0x401004 for op in seen) and seen[-1].inputs[0].register == "RIP"
assert [str(op) for op in call.pcode] == plain == [str(op) for op in call.pcode_variant("sleigh")]
# It is of the program as it is now: another fixup, then none.
helper.call_fixup = "fentry"
assert [op.opcode for op in call.pcode_variant("decompiler")] == ["INT_SUB", "STORE", "COPY"]
helper.call_fixup = None
assert [str(op) for op in call.pcode_variant("decompiler")] == plain
# An instruction that asks for no fixup is the same all three ways.
ret = p.instructions.at("main+10")
assert [str(op) for op in ret.pcode_variant("decompiler")] == [str(op) for op in ret.pcode] != []
try:
    call.pcode_variant("guesswork")
    raise AssertionError("no such variant")
except ValueError as e:
    assert str(e) == 'a p-code variant is "sleigh", "overrides" or "decompiler", not "guesswork"'
p.save()
)py"));
}

TEST_CASE("a function's parameters, locals, stack frame, return, convention and the rest") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  std::string err;
  CHECK(passes(copy, R"py(
def raises(error, f):
    try:
        f()
    except error:
        return True
    raise AssertionError(f"no {error.__name__}")

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    main, helper = p.functions["main"], p.functions["helper"]
    assert main.params == [] and main.locals == [] and len(main.params) == 0 and main.symbol == p.symbols["main"]
    assert (main.return_type, main.calling_convention, main.purge, main.call_fixup, main.custom_storage) == ("undefined", "unknown", 2147483647, None, False)

    # Parameters go where the calling convention puts them, and are handles: they follow a rename.
    a = main.params.add("argc", "int")
    b = main.params.add("argv", "char * *")
    assert main.signature == "undefined main(int argc, char * * argv)"
    assert [(v.ordinal, v.name, v.type, v.storage, v.source, v.size, v.kind) for v in main.params] == [
        (0, "argc", "int", "EDI:4", "USER_DEFINED", 4, "parameter"), (1, "argv", "char * *", "RSI:8", "USER_DEFINED", 8, "parameter")]
    a.name = "count"
    a.type = "long"
    a.comment = "how many"
    assert (a.name, a.type, a.comment, a.storage, a.function) == ("count", "long", "how many", "RDI:8", main)
    assert main.signature == "undefined main(long count, char * * argv)"
    a.comment = None
    assert not a.comment
    assert main.params["count"] == a and main.params[0] == a and main.params[-1] == b and "count" in main.params and a in main.params
    assert main.params == [a, b] and repr(main.params) == "[<Variable parameter long count>, <Variable parameter char * * argv>]"
    main.params.move(1, 0)
    assert [v.name for v in main.params] == ["argv", "count"] and a.ordinal == 1
    b.delete()
    assert [v.name for v in main.params] == ["count"] and main.signature == "undefined main(long count)"
    raises(gy.NotFound, lambda: b.name) and raises(gy.NotFound, lambda: main.params["argv"]) and raises(IndexError, lambda: main.params[5])
    main.params.remove(0)
    assert main.params == []

    # What it returns is a variable too, with a type to set and nothing else.
    main.returns.type = "int"
    assert (main.return_type, main.signature, repr(main.returns), main.returns.kind, main.returns.ordinal) == ("int", "int main(void)", "<Variable return int <RETURN>>", "return", -1)
    main.return_type = "void"
    assert main.signature == "void main(void)"
    raises(ValueError, lambda: setattr(main.returns, "name", "x")) and raises(ValueError, main.returns.delete)

    # Locals, on the stack or in a register; the stack frame by its offsets.
    saved = main.locals.add("saved", "long", stack=-0x10)
    assert (saved.name, saved.type, saved.storage, saved.stack_offset, saved.first_use, saved.kind, saved.size) == ("saved", "long", "Stack[-0x10]:8", -16, 0, "local", 8)
    assert main.locals == [saved] and main.locals["saved"] == saved
    main.stack.set(-0x20, "int", "tmp")
    assert [(v.stack_offset, v.name, v.kind, v.type) for v in main.stack] == [(-32, "tmp", "local", "int"), (-16, "saved", "local", "long")]
    assert main.stack.at(-0x1f) == main.locals["tmp"] and main.stack.at(-0x40) is None
    main.stack.clear(-0x20)                                 # which, as Ghidra's frame does, keeps storage where it is
    assert [v.name for v in main.stack] == ["saved"] and main.custom_storage
    main.custom_storage = False
    saved.retype("char[8]")
    assert (saved.type, saved.storage) == ("char[8]", "Stack[-0x10]:8")
    saved.delete()
    assert main.locals == []
    counter = main.locals.add("counter", "int", register="EBX")
    assert (counter.storage, counter.stack_offset) == ("EBX:4", None)
    main.locals.remove("counter")
    raises(ValueError, lambda: main.locals.add("both", "int", stack=-8, register="EBX")) and raises(ValueError, lambda: main.locals.move(0, 1))
    main.stack.local_size = 0x40
    main.stack.return_offset = 8
    assert (main.stack.local_size, main.stack.return_offset) == (0x40, 8)

    # The convention, the purge, a call fixup, and storage kept where it is.
    main.params.add("count", "long")
    main.calling_convention = "__fastcall"
    assert main.calling_convention == "__fastcall"
    raises(gy.Conflict, lambda: setattr(main, "calling_convention", "nope"))
    main.purge = 8
    main.call_fixup = "a_fixup"
    assert (main.purge, main.call_fixup) == (8, "a_fixup")
    main.call_fixup = None
    assert main.call_fixup is None
    main.custom_storage = True
    assert main.custom_storage and [(v.name, v.storage) for v in main.params] == [("count", "RDI:8")]
    main.custom_storage = False

    # All of a signature at once: pairs, a bare type, or everything said.
    helper.update([("char *", "buf"), {"name": "n", "type": "ulong", "comment": "its length"}, "int"], returns="int", convention="__stdcall")
    assert helper.signature == "int helper(char * buf, ulong n, int param_3)" and helper.calling_convention == "__stdcall"
    assert [(v.name, v.storage, v.comment) for v in helper.params] == [("buf", "RDI:8", None), ("n", "RSI:8", "its length"), ("param_3", "EDX:4", None)]
    helper.update([{"name": "x", "type": "int", "register": "ESI"}], storage="custom")
    assert helper.signature == "int helper(int x)" and [(v.name, v.storage) for v in helper.params] == [("x", "ESI:4")] and helper.custom_storage
    raises(ValueError, lambda: helper.update([{"nam": "x"}])) and raises(ValueError, lambda: helper.update(["int"], storage="nowhere"))
    raises(TypeError, lambda: helper.update([42]))
    helper.update()
    assert helper.signature == "int helper(void)"

    # A thunk of another function, and back; its namespace; a function made with the body given.
    helper.thunked = main
    assert helper.is_thunk and helper.thunked == main
    helper.thunked = None
    assert not helper.is_thunk and helper.thunked is None
    helper.namespace = "util"
    assert (helper.full_name, helper.namespace) == ("util::helper", "util")
    helper.namespace = None
    assert helper.full_name == "helper"
    helper.delete()
    made = p.functions.create(0x401010, "made", end=0x401012)
    assert (made.name, made.size) == ("made", 3) and 0x401012 in made.body and 0x401013 not in made.body
)py", &err));
  // One run, one step of undo, however many writes it made.
  CHECK(err == "geryon: /sample closed with unsaved changes (1 step): they are discarded; p.save() keeps them\n");
}

TEST_CASE("the decompiler's edits: its variables renamed, retyped and split out, committed, and a call's signature overridden") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  std::string err;
  CHECK(passes(copy, R"py(
def raises(error, f):
    try:
        f()
    except error:
        return True
    raise AssertionError(f"no {error.__name__}")

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    main, helper = p.functions["main"], p.functions["helper"]
    helper.signature = "int helper(void)"
    main.return_type = "int"
    d = main.decompile()
    assert "iVar1 = helper();" in d.c and [(v.name, v.type, v.storage, v.is_parameter) for v in d.variables] == [("iVar1", "int", "EAX:4", False)]
    assert main.locals == []

    # Renaming a variable only the decompiler has makes it the program's, where the decompiler has it.
    d.rename("iVar1", "result")
    assert [(v.name, v.storage, v.source) for v in main.locals] == [("result", "EAX:4", "USER_DEFINED")]
    d = main.decompile()                                    # the old one is of the function as it was
    assert "result = helper();" in d.c and [v.name for v in d.variables] == ["result"]
    d.retype(d.variables[0], "long")                        # by the variable itself, too
    assert [(v.name, v.type, v.storage) for v in main.locals] == [("result", "long", "RAX:8")] and "long result;" in main.decompile().c
    main.decompile().isolate("result", "alone")
    assert [v.name for v in main.locals] == ["alone"]
    raises(gy.NotFound, lambda: d.rename("nope", "x")) and raises(TypeError, lambda: d.rename(3, "x"))

    # What the decompiler has found becomes the function's own.
    main.commit_params()
    main.commit_locals()
    assert main.signature == "int main(void)" and [v.name for v in main.locals] == ["alone"]

    # The signature called at one call site, whatever the function called says of itself.
    call = p.instructions.at(0x401004)
    assert call.call_override is None
    call.call_override = "int helper(int first, char * second)"
    assert call.call_override == "int helper(int first, char * second)" and "helper(in_EDI,in_RSI);" in main.decompile().c
    assert [s.namespace for s in p.symbols.at(0x401004)] == ["main::override"]
    call.call_override = None
    assert call.call_override is None and "helper();" in main.decompile().c
    main.locals.remove("alone")

    # A dry run's ChangeSet says which variable by its name, and keeps no decompile: it is applied
    # to the function as it is then, as a transaction is.
    with p.dry_run("Name it") as cs:
        main.decompile().rename("iVar1", "from_dry")
        assert [v.name for v in main.locals] == ["from_dry"]
    assert main.locals == [] and cs.items == [{"op": "high_rename", "entry": "ram:401000", "name": "iVar1", "new_name": "from_dry"}]
    cs.apply()
    assert [v.name for v in main.locals] == ["from_dry"]
    assert p.undo() and main.locals == []
    with p.transaction("In a block"):
        main.decompile().rename("iVar1", "in_block")
        main.comment = "and a comment"
    assert [v.name for v in main.locals] == ["in_block"] and main.comment == "and a comment"
    assert p.undo() and main.locals == [] and main.comment == "Where it all starts."
    # A ChangeSet whose variable the decompiler no longer has changes nothing.
    main.decompile().rename("iVar1", "taken")
    raises(gy.NotFound, cs.apply)
    assert [v.name for v in main.locals] == ["taken"]
)py", &err));
}

TEST_CASE("register values, equates, colors, property maps, an instruction's overrides, and clearing by options") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  std::string err;
  CHECK(passes(copy, R"py(
def raises(error, f):
    try:
        f()
    except error:
        return True
    raise AssertionError(f"no {error.__name__}")

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    main = p.functions["main"]

    # The processor's registers, and what the program says they hold where.
    rax = p.registers["RAX"]
    assert (rax.name, rax.size, p.registers["rax"], p.registers["EAX"].bits) == ("RAX", 8, rax, 32) and len(p.registers) > 100
    assert "RAX" in p.registers and "nope" not in p.registers and "longMode" in [r.name for r in p.registers if r.is_context]
    assert rax.at(0x401000) is None and rax.ranges == [] and repr(rax) == "<Register RAX>"
    rax.set(0x401000, 0x401003, 0x1122334455667788)
    assert rax.at(0x401000) == 0x1122334455667788 and rax.at(0x401004) is None and rax.ranges == [(0x401000, 0x401003)]
    assert p.instructions.at(0x401000).register_value("RAX") == 0x1122334455667788 and p.registers["EAX"].at(0x401000) == 0x55667788
    rax.clear(0x401000, 0x401001)
    assert rax.ranges == [(0x401002, 0x401003)]
    raises(ValueError, lambda: rax.set(0x401000, None, 2**70)) and raises(gy.NotFound, lambda: p.registers["nope"])

    # Equates: a name in place of a number, on an operand.
    mov = p.instructions.at(0x401010)                       # MOV EAX,0x2a
    assert [(o.index, o.value, o.equate) for o in mov.operands] == [(0, None, None), (1, 42, None)] and len(p.equates) == 0
    mov.operands[1].equate = "ANSWER"
    assert mov.operands[1].equate == "ANSWER" and [(e.name, e.value, e.references) for e in p.equates] == [("ANSWER", 42, [(0x401010, 1)])]
    answer = p.equates["ANSWER"]
    assert p.equates.at(mov) == [answer] and p.equates.at(mov, 0) == [] and "ANSWER" in p.equates
    answer.name = "THE_ANSWER"
    assert answer.name == "THE_ANSWER" and "ANSWER" not in p.equates and mov.operands[1].equate == "THE_ANSWER"
    unused = p.equates.define("UNUSED", 7)
    assert (unused.value, unused.references, len(p.equates)) == (7, [], 2)
    mov.operands[1].equate = None                           # the last use of one takes it with it
    assert mov.operands[1].equate is None and [e.name for e in p.equates] == ["UNUSED"]
    p.equates.set(mov, 1, 0x2a, "AGAIN")
    assert mov.operands[1].equate == "AGAIN"
    p.equates.clear(mov, 1)
    unused.delete()
    assert len(p.equates) == 0
    raises(ValueError, lambda: setattr(mov.operands[0], "equate", "X")) and raises(gy.NotFound, lambda: unused.value)

    # Background colors.
    assert p.colors.at(0x401000) is None and p.colors.ranges == []
    p.colors.set(0x401000, 0x40100a, "#ffe0e0")
    p.colors.set(0x401010, None, 0x00ff00)
    p.colors.set(0x401012, 0x401013, "#11223380")
    assert (p.colors.at(0x401000), p.colors.at(0x401010), p.colors.at(0x401012), p.colors.at(0x401020)) == ("#ffe0e0", "#00ff00", "#11223380", None)
    p.colors.clear(0x401000, 0x401004)
    assert p.colors.ranges == [(0x401005, 0x40100a, "#ffe0e0"), (0x401010, 0x401010, "#00ff00"), (0x401012, 0x401013, "#11223380")]
    raises(ValueError, lambda: p.colors.set(0x401000, None, "red"))

    # Property maps: there once an address has the property, of the kind of their first value.
    assert list(p.properties) == [] and len(p.properties) == 0
    seen = p.properties["Reviewed"]
    assert seen.kind is None and len(seen) == 0
    seen[0x401000] = "by me"
    seen[main.address + 0x10] = "and this"
    assert (seen.kind, seen[0x401000], seen.get(0x401004), seen.get(0x401004, "no"), 0x401000 in seen) == ("string", "by me", None, "no", True)
    assert list(seen) == [0x401000, 0x401010] and seen.items() == [(0x401000, "by me"), (0x401010, "and this")] and list(p.properties) == ["Reviewed"]
    raises(TypeError, lambda: seen.__setitem__(0x401004, 5))
    p.properties["Flagged"][0x401010] = True
    p.properties["Score"][0x401010] = 3
    p.properties["Big"][0x401010] = 2**40
    assert [p.properties[n].kind for n in ("Flagged", "Score", "Big")] == ["void", "int", "long"] and sorted(p.properties) == ["Big", "Flagged", "Reviewed", "Score"]
    assert p.properties["Flagged"].items() == [(0x401010, True)] and (p.properties["Score"][0x401010], p.properties["Big"][0x401010]) == (3, 2**40)
    del seen[0x401000]
    assert len(seen) == 1 and "Reviewed" in p.properties and "Nothing" not in p.properties
    raises(gy.NotFound, lambda: seen[0x401000])

    # An instruction's flow, where it falls through to, and how long it is taken to be.
    call = p.instructions.at(0x401004)
    assert (call.flow_override, call.fall_through, call.fall_through_overridden, call.length_override, call.flow_type) == (None, 0x401009, False, None, "UNCONDITIONAL_CALL")
    call.flow_override = "branch"
    assert (call.flow_override, call.flow_type) == ("branch", "UNCONDITIONAL_JUMP")
    call.flow_override = None
    assert (call.flow_override, call.flow_type) == (None, "UNCONDITIONAL_CALL")
    raises(ValueError, lambda: setattr(call, "flow_override", "sideways"))
    call.fall_through = 0x401010
    assert (call.fall_through, call.fall_through_overridden) == (0x401010, True)
    call.fall_through = None                                # it doesn't fall through at all
    assert (call.fall_through, call.fall_through_overridden) == (None, True)
    call.clear_fall_through_override()
    assert (call.fall_through, call.fall_through_overridden) == (0x401009, False)
    mov_rbp = p.instructions.at(0x401001)                   # three bytes
    assert (mov_rbp.length, mov_rbp.length_override) == (3, None)
    mov_rbp.length_override = 1
    assert (mov_rbp.length, mov_rbp.length_override) == (1, 1)
    mov_rbp.length_override = None
    assert (mov_rbp.length, mov_rbp.length_override) == (3, None)

    # Clearing by Ghidra's options: only what is chosen goes.
    p.clear(0x401000, 0x40100a, comments=True, bookmarks=True)
    assert main.comment is None and p.comments.get(0x401004) is None and p.bookmarks.at(0x401000) == [] and str(call) == "CALL helper"
    raises(TypeError, lambda: p.clear(0x401000, nothing=True))
)py", &err));
}

TEST_CASE("data types are read, defined by structured calls and changed; data takes them, a format and settings") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  std::string err;
  CHECK(passes(copy, R"py(
def raises(error, f):
    try:
        f()
    except error:
        return True
    raise AssertionError(f"no {error.__name__}")

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    # What the program stores, as its data type manager lists it: a built-in is there once used.
    assert (p.types["dword"].kind, p.types["string"].kind, p.types["Elf64_Ehdr"].kind) == ("builtin", "builtin", "struct")
    assert "dword" in p.types and "int" not in p.types and p.types.get("nope") is None and len(p.types) == len(list(p.types))
    raises(gy.NotFound, lambda: p.types["nope"])

    # A structure: its members as pairs, triples with a comment, or a type alone.
    packet = p.types.struct("/net/packet", [("int", "len"), ("char[8]", "tag", "what it is"), "short"], description="a packet")
    assert (packet.kind, packet.name, packet.path, packet.category, packet.length, packet.description, str(packet)) == ("struct", "packet", "/net/packet", "/net", 14, "a packet", "packet")
    assert [(m.offset, m.type, m.name, m.length, m.ordinal, m.comment) for m in packet.members] == [
        (0, "int", "len", 4, 0, None), (4, "char[8]", "tag", 8, 1, "what it is"), (12, "short", None, 2, 2, None)]
    assert packet.members[0].data_type == p.types["int"] and repr(packet) == "<DataType struct /net/packet>" and packet.source_archive == "sample"
    # Defined again the same, it is the one there; different, the new one is the .conflict.
    assert p.types.struct("/net/packet", [("int", "len"), ("char[8]", "tag", "what it is"), "short"], description="a packet") == packet
    other = p.types.struct("/net/packet", [("long", "different")])
    assert other.name == "packet.conflict" and p.types.named("packet") == [packet, other]
    raises(gy.NotFound, lambda: p.types.resolve("packet *"))   # two of the name: its path says which

    union = p.types.union("/net/value", [("int", "i"), ("float", "f")])
    assert (union.kind, union.length, [(m.offset, m.name, m.type) for m in union.members]) == ("union", 4, [(0, "i", "int"), (0, "f", "float")])
    color = p.types.enum("color", {"RED": 0, "GREEN": 1}, size=1, description="colors")
    assert (color.kind, color.length, color.values, color.value_comments, color.description, color.path) == ("enum", 1, {"RED": 0, "GREEN": 1}, {}, "colors", "/color")
    mode = p.types.enum("mode", [("OFF", 0, "nothing"), ("ON", 1)])
    assert (mode.values, mode.value_comments, mode.length) == ({"OFF": 0, "ON": 1}, {"OFF": "nothing"}, 4)
    handle = p.types.typedef("handle_t", "void *")
    assert (handle.kind, handle.length, handle.target.kind, handle.target.name, handle.target.target.name) == ("typedef", 8, "pointer", "void *", "void")
    assert p.types.typedef("packet_t", packet).target == packet    # a type given as itself

    # A function type, what it returns and its arguments set after.
    callback = p.types.function("callback_t", "int", [("void *", "ctx"), "int"])
    assert (callback.kind, callback.prototype, callback.return_type) == ("function", "int callback_t(void * ctx, int param_2)", "int")
    assert [(q.ordinal, q.type, q.name) for q in callback.params] == [(0, "void *", "ctx"), (1, "int", None)]
    assert p.types.function("callback_t", "int", [("void *", "ctx"), "int"]) == callback
    callback.return_type = "long"
    callback.set_argument(2, "char *", "name", comment="its name")
    assert callback.prototype == "long callback_t(void * ctx, int param_2, char * name)" and callback.params[2].comment == "its name"

    # A type as written is made of what it needs.
    table = p.types.resolve("/net/packet *[4]")
    assert (table.name, table.kind, table.count, table.length, table.target.name, table.target.target) == ("packet *[4]", "array", 4, 32, "packet *", packet)

    # Members added, and put at offsets.
    packet.add("int", "extra", comment="added")
    packet.replace(4, "char[4]", "tag4")
    assert [(m.offset, m.type, m.name, m.length) for m in packet.members] == [(0, "int", "len", 4), (4, "char[4]", "tag4", 4), (12, "short", None, 2), (14, "int", "extra", 4)]
    assert packet.length == 18
    laid = p.types.struct("laid", [{"type": "int", "name": "a", "offset": 0}, {"type": "int", "name": "b", "offset": 8}])
    assert (laid.length, [(m.offset, m.name) for m in laid.members]) == (12, [(0, "a"), (8, "b")])
    room = p.types.struct("room", length=16)                # undefined bytes, to put members over
    assert (room.length, room.members) == (16, [])
    room.replace(0, "int", "a")
    room.replace(8, p.types["int"], "b")
    assert (room.length, [(m.offset, m.type, m.name) for m in room.members]) == (16, [(0, "int", "a"), (8, "int", "b")])
    packed = p.types.struct("packed", [("char", "c"), ("int", "i")], packing=1)
    aligned = p.types.struct("aligned", [("char", "c"), ("int", "i")], packing=0)
    assert (packed.length, aligned.length, [(m.offset, m.name) for m in aligned.members]) == (5, 8, [(0, "c"), (4, "i")])
    flags = p.types.struct("flags", [{"type": "uint", "name": "x", "bits": 3}, {"type": "uint", "name": "y", "bits": 5}], packing=0)
    assert (flags.length, [(m.type, m.name, m.data_type) for m in flags.members]) == (4, [("uint:3", "x", None), ("uint:5", "y", None)])
    # A bit-field in a structure that isn't packed, as addBitField puts one: its storage at the end.
    unpacked = p.types.struct("unpacked_bits", [{"type": "uint", "name": "x", "bits": 3}])
    assert (unpacked.length, [(m.offset, m.type, m.name) for m in unpacked.members]) == (1, [(0, "uint:3", "x")])
    raises(ValueError, lambda: color.add("int")) and raises(ValueError, lambda: union.replace(0, "int")) and raises(ValueError, lambda: setattr(packet, "return_type", "int"))
    raises(gy.NotFound, lambda: p.types.struct("bad", [("no_such_type", "x")])) and raises(ValueError, lambda: p.types.struct("bad", [{"typ": "int"}]))
    raises(TypeError, lambda: p.types.enum("bad", ["RED"])) and raises(TypeError, lambda: p.types.struct("bad", [42]))

    # Data: a type applied as itself, what gives way, a format, a setting, a component retyped.
    d = p.data.create(0x40200c, packet)
    assert (d.type, d.length, d.data_type) == ("packet", 18, packet)
    magic = p.data.at(0x402008)
    assert (magic.type, magic.format, magic.text, magic.data_type) == ("dword", None, "11223344h", p.types["dword"])
    magic.format = "decimal"
    assert (magic.format, magic.text) == ("decimal", "287454020")
    magic.format = None
    assert (magic.format, magic.text) == (None, "11223344h")
    raises(ValueError, lambda: setattr(magic, "format", "roman"))
    magic.set_setting("mutability", 2)
    assert magic.setting("mutability") == 2 and magic.setting("nothing") is None
    magic.set_setting("mutability", None)
    assert magic.setting("mutability") is None
    p.data.replace_component(0x40200c, "uint", "ulen", comment="unsigned")
    assert [(m.type, m.name, m.comment) for m in packet.members][0] == ("uint", "ulen", "unsigned")
    raises(gy.Conflict, lambda: p.data.create(0x402008, "word"))
    assert p.data.create(0x402008, "word", clear="all").type == "word" and p.data.at(0x40200a) is None
    raises(ValueError, lambda: p.data.create(0x402008, "word", clear="everything")) and raises(TypeError, lambda: p.data.create(0x402008, 4))
)py", &err));
}

TEST_CASE("the memory map: blocks made, named, permitted, split, joined, moved and removed; the image base") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
def raises(error, f):
    try:
        f()
    except error:
        return True
    raise AssertionError(f"no {error.__name__}")

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    blocks = lambda: [(b.name, b.start, b.size) for b in p.memory.blocks if not b.is_overlay]
    perms = lambda b: "".join(c for c, on in zip("rwxv", (b.read, b.write, b.execute, b.volatile)) if on)
    assert blocks() == [(".text", 0x401000, 64), (".data", 0x402000, 32)]

    # Blocks with bytes of one value, and with none until they are given some.
    heap = p.memory.create_block("heap", 0x500000, 0x100, fill=0xcc)
    assert (heap.name, heap.start, heap.size, heap.initialized, heap.comment, heap.source, heap.type) == ("heap", 0x500000, 256, True, None, None, "DEFAULT")
    assert p.memory.read_u8(0x500010) == 0xcc and perms(heap) == "r"
    bss = p.memory.create_block("bss", 0x600000, 0x40, fill=None)
    assert not bss.initialized
    bss.initialize(0x11)
    assert bss.initialized and p.memory.read_u8(0x600000) == 0x11

    # What a block is called and says of itself.
    heap.name = "arena"
    heap.comment = "where things go"
    heap.source = "a script"
    heap.write = heap.execute = heap.volatile = True
    heap.read = False
    assert (heap.name, heap.comment, heap.source, perms(heap)) == ("arena", "where things go", "a script", "wxv") and repr(heap) == "<MemoryBlock arena 00500000-005000ff>"
    heap.execute = False
    heap.comment = None
    assert heap.comment is None and perms(heap) == "wv"

    # Split in two, joined again, moved.
    second = heap.split(0x500080)
    assert (second.name, second.start, second.size, heap.size) == ("arena.split", 0x500080, 128, 128)
    heap.join(second)
    assert heap.size == 256 and raises(gy.NotFound, lambda: second.name)
    heap.move(0x510000)
    assert heap.start == 0x510000 and p.memory.read_u8(0x510010) == 0xcc and p.memory.block_at(0x500000) is None
    raises(ValueError, lambda: heap.split(0x510000))

    # Blocks that are other bytes: mapped byte for byte, or bit for byte; and an overlay.
    mirror = p.memory.create_mapped_block("mirror", 0x700000, 0x10, 0x402000)
    bits = p.memory.create_mapped_block("bits", 0x800000, 0x40, 0x402000, bits=True)
    assert (mirror.is_mapped, mirror.type, bits.type) == (True, "BYTE_MAPPED", "BIT_MAPPED")
    assert p.memory.read(0x700000, 5) == b"hello" and p.memory.read(0x800000, 8) == bytes([0, 0, 0, 1, 0, 1, 1, 0])   # 'h', a bit a byte
    patch = p.memory.create_block("patch", 0x401000, 0x10, overlay=True)
    assert patch.is_overlay and patch.start.space == "patch" and str(patch.start) == "patch::00401000"

    # Removed; one of two of a name has to be told apart first.
    spare = p.memory.create_block("arena", 0x900000, 0x10)
    raises(ValueError, spare.delete)
    spare.name = "spare"
    spare.delete()
    patch.delete()
    bss.delete()
    assert blocks() == [(".text", 0x401000, 64), (".data", 0x402000, 32), ("arena", 0x510000, 256), ("mirror", 0x700000, 16), ("bits", 0x800000, 64)]
    raises(ValueError, lambda: p.memory.create_block("x", 0xa00000, 4, fill=300)) and raises(gy.Conflict, lambda: p.memory.create_block("x", 0x401004, 4))

    # A new image base moves every address by as much; undone, they are back.
    assert p.image_base == 0x401000 and p.functions["main"].address == 0x401000
    p.image_base = 0x10000000
    main = p.functions["main"]
    assert (p.image_base, main.address, [b.start for b in p.memory.blocks][:3]) == (0x10000000, 0x10000000, [0x10000000, 0x10001000, 0x1010f000])
    assert str(p.instructions.at(main.address + 4)) == "CALL helper" and p.memory.read(0x10001000, 5) == b"hello"
    assert p.undo() and not p.can_undo                      # the whole run was one step
    assert p.image_base == 0x401000 and p.functions["main"].address == 0x401000 and blocks() == [(".text", 0x401000, 64), (".data", 0x402000, 32)]
    assert str(p.instructions.at(0x401004)) == "CALL helper" and p.memory.read(0x402000, 5) == b"hello"
    assert p.redo() and p.functions["main"].address == 0x10000000 and p.undo() and p.functions["main"].address == 0x401000
)py"));
}

TEST_CASE("set_language: another compiler spec of the program's language, undone with the run; another language natively once saved") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
def raises(error, f):
    try:
        f()
    except error:
        return True
    raise AssertionError(f"no {error.__name__}")

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    assert (p.language, p.compiler) == ("x86:LE:64:default", "gcc")
    p.set_language(compiler="gcc")                          # what it has: nothing to do
    assert not p.can_undo
    p.set_language(compiler="windows")
    assert p.compiler == "windows" and p.functions["main"].address == 0x401000
    assert raises(gy.Error, lambda: p.set_language("x86:LE:32:default", "gcc"))
    assert raises(gy.Error, lambda: p.set_language())
    assert raises(gy.Error, lambda: p.set_language(compiler="no-such-spec"))
    assert p.undo() and p.compiler == "gcc"
    assert p.redo() and p.compiler == "windows"
    p.save()
    # Another language once it's saved: translated, disassembled again, saved and read again,
    # the compiler spec the program's where the new language has it.
    p.set_language("x86:LE:64:compat32")
    assert (p.language, p.compiler) == ("x86:LE:64:compat32", "windows")
    assert not p.modified and not p.can_undo
    assert p.functions["main"].address == 0x401000 and p.instructions.at(0x401000) is not None
    # One the default translator can't map to is refused, and the program stays as it was.
    assert raises(gy.Error, lambda: p.set_language("ARM:LE:32:v8"))
    assert p.language == "x86:LE:64:compat32" and p.instructions.at(0x401000) is not None
with gy.open_project({project}) as proj:
    assert (proj.programs["/sample"].language, proj.programs["/sample"].compiler) == ("x86:LE:64:compat32", "windows")
)py"));
}

TEST_CASE("p.load_libraries loads a program's libraries into its project and links it to them as one step") {
  const std::filesystem::path host = "/usr/bin/true";
  if (!std::filesystem::exists(host) || !std::filesystem::exists("/lib/aarch64-linux-gnu/libc.so.6")) return;
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::TempDir loads;
  settings::Store store(test::settings_registry());
  REQUIRE(store.set("scripting.load.directory", loads.path().string(), settings::Scope::User).has_value());
  runtime().set_settings(&store);
  captured().clear();
  const Outcome o = runtime().run_source(R"py(
with gy.load("/usr/bin/true") as p:
    libc = next(lib for lib in p.externals.libraries if lib.name == "libc.so.6")
    assert libc.path is None
    made = p.load_libraries()
    assert "/libc.so.6" in made["programs"], made
    assert "Linking the External Programs" in made["log"]
    libc = next(lib for lib in p.externals.libraries if lib.name == "libc.so.6")
    assert libc.path == "/libc.so.6" and p.modified
    # Following one of its externals: its linkage here, and where it is in libc.
    linked = [e for e in p.externals if e.resolve() is not None and e.linkage]
    assert linked, "an external of libc's with a linkage"
    where = linked[0].resolve()
    assert where[0] == "/libc.so.6" and where[2], where
    assert all(kind in ("pointer", "thunk") for _, kind in linked[0].linkage), linked[0].linkage
    from geryon import _tools
    _tools.begin("libs", "libraries", False, program=p)
    assert {"name": "libc.so.6", "linked": "/libc.so.6"} in _tools.call("libs", "list_libraries", {})["result"]["libraries"]
    assert p.undo()
    assert next(lib for lib in p.externals.libraries if lib.name == "libc.so.6").path is None
)py", "load_libraries_test.py");
  (void)runtime().run_source("import gc\ngc.collect()\n", "collect.py");
  CHECK(o.error == "");
  CHECK(captured().take_err() == "");
  runtime().set_settings(&test::default_settings());
}

TEST_CASE("p.load_pdb loads a PDB as Load PDB does; p.pdb and p.find_pdbs say what it names and what's found") {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path dir = corpus / "bin/pe-pdb/i686-pc-windows-msvc";
  if (!std::filesystem::exists(dir / "dll/pe_pdb_dll.pdb") || !std::filesystem::exists(dir / "yaml/pe_pdb.pdb")) return;
  if (sample_project() == nullptr) return;
  const test::TempDir loads;
  settings::Store store(test::settings_registry());
  REQUIRE(store.set("scripting.load.directory", loads.path().string(), settings::Scope::User).has_value());
  runtime().set_settings(&store);
  captured().clear();
  std::string source = R"py(
def raises(error, f):
    try:
        f()
    except error as e:
        return str(e)
    raise AssertionError(f"no {error.__name__}")

with gy.load("DIR/dll/pe_pdb_dll.dll") as p:
    named = p.pdb
    assert named["file"] == "pe_pdb_dll.pdb" and not named["loaded"] and not named["analyzed"], named
    found = p.find_pdbs()
    assert [f["match"] for f in found] == ["exact"] and found[0]["file"] == "DIR/dll/pe_pdb_dll.pdb", found
    assert found[0]["id"] == named["id"] and found[0]["age"] == named["age"]
    assert raises(ValueError, lambda: p.load_pdb(control="everything"))
    done = p.load_pdb()
    assert done.completed and "Disassemble Entry Points" in done.times, done.times
    assert p.pdb["loaded"] and not p.pdb["analyzed"]
    entry = p.functions.at(0x10001100)
    assert entry.name == "dll_entry", entry.name
    assert "entry" in [s.name for s in p.symbols.at(0x10001100)]
    from geryon import _tools
    _tools.begin("pdb", "pdb", False, program=p)
    info = _tools.call("pdb", "pdb_info", {})["result"]
    assert info["pdb"]["loaded"] and info["found"][0]["match"] == "exact", info
    assert p.undo() and not p.pdb["loaded"]
with gy.load("DIR/yaml/pe_pdb.exe") as p:
    why = raises(gy.Error, lambda: p.load_pdb("DIR/yaml/pe_pdb.pdb"))
    assert "Load PDB failed" in why and "out of bounds" in why, why
    assert not p.pdb["loaded"] and len(p.functions) == 0
)py";
  for (std::size_t at = source.find("DIR"); at != std::string::npos; at = source.find("DIR", at)) {
    source.replace(at, 3, dir.string());
    at += dir.string().size();
  }
  const Outcome o = runtime().run_source(source, "load_pdb_test.py");
  (void)runtime().run_source("import gc\ngc.collect()\n", "collect.py");
  CHECK(o.error == "");
  CHECK(captured().take_err() == "");
  runtime().set_settings(&test::default_settings());
}

TEST_CASE("p.demangle demangles the symbol at an address and applies it there, as DemanglerCmd does") {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path exe = corpus / "bin/pseudoreloc/x86_64-w64-mingw32/O2/psr_cpp.exe";
  if (!std::filesystem::exists(exe)) return;
  if (sample_project() == nullptr) return;
  const test::TempDir loads;
  settings::Store store(test::settings_registry());
  REQUIRE(store.set("scripting.load.directory", loads.path().string(), settings::Scope::User).has_value());
  runtime().set_settings(&store);
  captured().clear();
  std::string source = R"py(
with gy.load("EXE") as p:
    # MinGW Relocations labels each auto-imported slot with the import's mangled name.
    p.analyze(only=["MinGW Relocations"])
    at = [s.address for s in p.symbols if s.name == "_ZN3psr7counterE"]
    assert len(at) == 1, at
    shown = p.demangle(at[0])
    assert shown is not None and "psr::counter" in shown, shown
    names = sorted(s.name for s in p.symbols.at(at[0]))
    assert "counter" in names and "_ZN3psr7counterE" in names, names
    # A name no demangler reads changes nothing.
    assert p.demangle(at[0], name="plainly_not_mangled") is None
)py";
  for (std::size_t at = source.find("EXE"); at != std::string::npos; at = source.find("EXE", at)) {
    source.replace(at, 3, exe.string());
    at += exe.string().size();
  }
  const Outcome o = runtime().run_source(source, "demangle_test.py");
  (void)runtime().run_source("import gc\ngc.collect()\n", "collect.py");
  CHECK(o.error == "");
  CHECK(captured().take_err() == "");
  runtime().set_settings(&test::default_settings());
}

TEST_CASE("bytes decoded as code without laying anything down; the language's instruction-set modes") {
  const std::filesystem::path host = "/usr/bin/true";
  if (!std::filesystem::exists(host)) return;
  if (sample_project() == nullptr) return;
  const test::TempDir loads;
  settings::Store store(test::settings_registry());
  REQUIRE(store.set("scripting.load.directory", loads.path().string(), settings::Scope::User).has_value());
  runtime().set_settings(&store);
  captured().clear();
  const Outcome o = runtime().run_source(R"py(
def raises(error, f):
    try:
        f()
    except error as e:
        return str(e)
    raise AssertionError(f"no {error.__name__}")

with gy.load("/usr/bin/true") as p:
    entry = p.entry_points[0]
    before = len(p.instructions)
    lines = p.decode(entry, 3)
    assert len(lines) == 3 and all(not l["stop"] and l["text"] and l["length"] == 4 for l in lines), lines
    assert lines[1]["address"] == entry + 4 and len(lines[0]["bytes"].split()) == 4
    assert len(p.instructions) == before  # nothing laid down
    assert p.instruction_set_modes == []
    assert "no instruction-set mode" in raises(ValueError, lambda: p.decode(entry, 2, mode="Thumb"))
    # Defined data stops it, saying so.
    block = next(b for b in p.memory.blocks if b.name == ".data")
    p.data.create(block.start, "int", clear="undefined")
    stopped = p.decode(block.start, 4)
    assert len(stopped) == 1 and stopped[0]["stop"] and "defined data" in stopped[0]["text"], stopped
    from geryon import _tools
    _tools.begin("code", "code", False, program=p)
    peeked = _tools.call("code", "peek_code", {"address": str(entry), "count": 2})["result"]
    assert [i["text"] for i in peeked["instructions"]] == [l["text"] for l in lines[:2]], peeked
    assert peeked["instructions"][0]["address"] == str(entry)

import os
arm = os.path.expanduser("~/geryon-corpus/bin/programs/arm-linux-gnueabihf/O2g/hello")
if os.path.exists(arm):
    with gy.load(arm) as p:
        assert [m["name"] for m in p.instruction_set_modes] == ["ARM", "Thumb"], p.instruction_set_modes
        at = p.entry_points[0]
        as_arm = p.decode(at, 4, mode="ARM")
        as_thumb = p.decode(at, 4, mode="Thumb")
        assert all(l["length"] == 4 for l in as_arm if not l["stop"]), as_arm
        assert any(l["length"] == 2 for l in as_thumb if not l["stop"]) or [l["text"] for l in as_thumb] != [l["text"] for l in as_arm], (as_arm, as_thumb)
        assert p.decode(at, 2, mode="TMode=1") == p.decode(at, 2, mode="Thumb")
        # What an instruction is made of: its context, mask, constructors and manual.
        p.disassemble(at)
        i = p.instructions.at(at)
        assert i is not None
        assert set(i.context) >= {"TMode"}, i.context
        assert len(i.mask) == i.length
        cons = i.constructors
        assert cons and cons[0][0] == "instruction" and cons[0][3] == 0, cons
        assert all(c[1].endswith((".sinc", ".slaspec")) and c[2] > 0 for c in cons if c[1]), cons
        manual = i.manual()
        assert manual is not None and manual[0].endswith(".pdf"), manual
        from geryon import _tools
        _tools.begin("insn", "insn", False, program=p)
        info = _tools.call("insn", "instruction_info", {"address": str(at)})["result"]
        assert info["text"] == str(i) and info["constructors"][0]["table"] == "instruction" and info["manual"]["pdf"].endswith(".pdf"), info
)py", "decode_test.py");
  (void)runtime().run_source("import gc\ngc.collect()\n", "collect.py");
  CHECK(o.error == "");
  CHECK(captured().take_err() == "");
  runtime().set_settings(&test::default_settings());
}

TEST_CASE("an address described as the Address field's hover describes it; file offsets both ways") {
  const std::filesystem::path host = "/usr/bin/true";
  if (!std::filesystem::exists(host)) return;
  if (sample_project() == nullptr) return;
  const test::TempDir loads;
  settings::Store store(test::settings_registry());
  REQUIRE(store.set("scripting.load.directory", loads.path().string(), settings::Scope::User).has_value());
  runtime().set_settings(&store);
  captured().clear();
  const Outcome o = runtime().run_source(R"py(
with gy.load("/usr/bin/true") as p:
    entry = p.entry_points[0]
    fn = p.functions.containing(entry) or p.functions.create(entry, "f", end=entry + 15)
    at = fn.address + 4 if (fn.address + 4) in fn.body else fn.address
    name, offset = p.memory.file_offset(at)
    assert name == "true", name
    assert at in p.memory.at_file_offset(offset, "true"), (offset, p.memory.at_file_offset(offset, "true"))
    assert at in p.memory.at_file_offset(offset)
    assert p.memory.at_file_offset(offset, "no such file") == []
    d = p.describe_address(at)
    assert d["function"] == (fn.name if at == fn.address else f"{fn.name} + 0x4"), d
    assert d["file"] == ("true", offset) and d["imagebase"] == at.offset - p.image_base.offset, d
    assert d["block"].startswith(p.memory.block_at(at).name + " + 0x"), d
    assert "data" not in d
    # Inside data: the path from its label down its components, and what's left as an offset.
    block = next(b for b in p.memory.blocks if b.name == ".data")
    t = p.types.struct("/pt", [{"name": "x", "type": "int", "offset": 0}, {"name": "y", "type": "int", "offset": 4}])
    p.data.create(block.start, t, clear="undefined")
    p.symbols.create(block.start, "g_pt")
    assert p.describe_address(block.start + 4)["data"] == "g_pt.y"
    assert p.describe_address(block.start + 5)["data"] == "g_pt.y + 0x1"
    assert p.memory.file_offset(p.memory.blocks[0].start) is None or isinstance(p.memory.file_offset(p.memory.blocks[0].start)[1], int)
    from geryon import _tools
    _tools.begin("addr", "addresses", False, program=p)
    told = _tools.call("addr", "describe_address", {"address": str(at)})["result"]
    assert told["function"] == d["function"] and told["file"] == {"name": "true", "offset": hex(offset)}, told
)py", "describe_test.py");
  (void)runtime().run_source("import gc\ngc.collect()\n", "collect.py");
  CHECK(o.error == "");
  CHECK(captured().take_err() == "");
  runtime().set_settings(&test::default_settings());
}

TEST_CASE("a source file is read where the window reads it: its own path, sources.path_map; the AI's list_source_files and read_source") {
  const std::filesystem::path host = "/usr/bin/true";
  if (!std::filesystem::exists(host)) return;
  if (sample_project() == nullptr) return;
  const test::TempDir loads, sources;
  {
    std::ofstream out(sources.path() / "main.c");
    out << "int a;\nint main(void) {\n  return a;\n}\n";
    std::ofstream odd(sources.path() / "odd.c", std::ios::binary);
    odd << "x\xff\n";
  }
  settings::Store store(test::settings_registry());
  REQUIRE(store.set("scripting.load.directory", loads.path().string(), settings::Scope::User).has_value());
  REQUIRE(store.set("sources.path_map", settings::StringList{"/build/=" + sources.path().string()}, settings::Scope::User).has_value());
  runtime().set_settings(&store);
  captured().clear();
  std::string source = R"py(
def raises(error, f):
    try:
        f()
    except error as e:
        return str(e)
    raise AssertionError(f"no {error.__name__}")

with gy.load("/usr/bin/true") as p:
    here = p.source_files.add("DIR/main.c")
    assert here.resolved_path == "DIR/main.c", here.resolved_path
    assert here.read().splitlines()[1] == "int main(void) {"
    mapped = p.source_files.add("/build/odd.c")
    assert mapped.resolved_path == "DIR/odd.c", mapped.resolved_path
    assert mapped.read() == "x\ufffd\n"
    gone = p.source_files.add("/nowhere/gone.c")
    assert gone.resolved_path == "/nowhere/gone.c"
    assert "isn't at" in raises(gy.NotFound, gone.read)
    entry = p.entry_points[0]
    here.map(2, entry, 4)
    from geryon import _tools
    _tools.begin("src", "sources", False, program=p)
    listed = _tools.call("src", "list_source_files", {})["result"]
    by = {f["path"]: f for f in listed["files"]}
    assert by["DIR/main.c"]["present"] and by["DIR/main.c"]["entries"] == 1, listed
    assert not by["/nowhere/gone.c"]["present"]
    read = _tools.call("src", "read_source", {"path": "", "address": str(entry)})["result"]
    assert read["path"] == "DIR/main.c" and read["marked"] == [2], read
    assert "     2> int main(void) {" in read["text"], read["text"]
    part = _tools.call("src", "read_source", {"path": "main.c", "first_line": 3, "last_line": 4})["result"]
    assert part["text"].splitlines() == ["     3    return a;", "     4  }"], part
)py";
  for (std::size_t at = source.find("DIR"); at != std::string::npos; at = source.find("DIR", at)) {
    source.replace(at, 3, sources.path().string());
    at += sources.path().string().size();
  }
  const Outcome o = runtime().run_source(source, "source_files_test.py");
  (void)runtime().run_source("import gc\ngc.collect()\n", "collect.py");
  CHECK(o.error == "");
  CHECK(captured().take_err() == "");
  runtime().set_settings(&test::default_settings());
}

TEST_CASE("program trees, stored options and source files are read and written") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
def raises(error, f):
    try:
        f()
    except error:
        return True
    raise AssertionError(f"no {error.__name__}")

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]

    # A program tree: the addresses in fragments, the fragments in modules.
    assert list(p.trees) == ["Program Tree"] and len(p.trees) == 1 and "Program Tree" in p.trees and "nope" not in p.trees
    tree = p.trees["Program Tree"]
    shown = lambda t: [(f.path, str(f.ranges)) for f in t.fragments if not f.path.startswith(("/_elf", "/.shstrtab"))]
    assert shown(tree) == [("/.data", "AddressSet(00402000-0040201f)"), ("/.text", "AddressSet(00401000-0040103f)")]
    text = tree.fragment_at(0x401000)
    assert (text.name, text.path, text.tree, 0x401004 in text, 0x402000 in text) == (".text", "/.text", tree, True, False)
    assert tree.fragment(".data") == tree.fragment("/.data") and tree.fragment_at(0x999999) is None
    tree.create_module("code")
    startup = tree.create_fragment("startup", module="code")
    assert startup.path == "/code/startup" and str(startup.ranges) == "AddressSet()"
    startup.move(0x401000, 0x40100a)
    assert tree.fragment_at(0x401000) == startup and str(text.ranges) == "AddressSet(0040100b-0040103f)"
    tree.place(0x401010, 0x401015, "helpers")              # a fragment of the root, made for it
    assert ("/helpers", "AddressSet(00401010-00401015)") in shown(tree)
    tree.rename("helpers", "small")
    tree.reparent("small", to="code")
    assert ("/code/small", "AddressSet(00401010-00401015)") in shown(tree) and "/small" not in [f.path for f in tree.fragments]
    tree.link("small")                                      # under the root as well
    assert [f.path for f in tree.fragments if f.name == "small"] == ["/code/small", "/small"]
    tree.remove("small")
    assert [f.path for f in tree.fragments if f.name == "small"] == ["/code/small"]
    p.trees.merge_fragments(0x401000, 0x401010)             # what joining two blocks does to the trees
    assert shown(tree)[-1] == ("/code/startup", "AddressSet(00401000-0040100a, 00401010-00401015)")
    mine = p.trees.create("By hand")                        # a fragment for each block
    assert list(p.trees) == ["By hand", "Program Tree"] and shown(mine) == [("/.text", "AddressSet(00401000-0040103f)"), ("/.data", "AddressSet(00402000-0040201f)")]
    mine.delete()
    assert list(p.trees) == ["Program Tree"]
    raises(gy.NotFound, lambda: p.trees["nope"]) and raises(gy.NotFound, lambda: tree.fragment("nope"))

    # Modules as objects: the root, children in order, comments, parents, reordering, merging.
    root = tree.root
    assert root.path == "/" and root.name == p.name and root.parents == []
    code = next(c for c in root.children if c.name == "code")
    # The join above took small into startup, and dropped it.
    assert isinstance(code, gy.Module) and code.path == "/code" and [c.name for c in code.children] == ["startup"]
    assert str(code.addresses) == "AddressSet(00401000-0040100a, 00401010-00401015)"
    small = tree.create_fragment("small", module="code")
    code.comment = "what runs first"
    startup.comment = ""
    assert (code.comment, startup.comment) == ("what runs first", "")
    startup.comment = None
    assert startup.comment is None and startup.parents == [code]
    code.move_child("small", 0)
    assert [c.name for c in code.children] == ["small", "startup"]
    tree.create_module("inner", parent="code")
    inner = next(c for c in code.children if c.name == "inner")
    tree.reparent("startup", from_="code", to="inner")
    assert [m.path for m in tree.modules] == ["/code", "/code/inner"]
    inner.merge_into_parent()                               # startup back up in code, inner gone
    assert [m.path for m in tree.modules] == ["/code"] and [c.name for c in code.children] == ["small", "startup"]
    tree.create_module("spare")
    next(c for c in root.children if c.name == "spare").delete()
    assert [m.path for m in tree.modules] == ["/code"]
    raises(gy.Error, lambda: root.delete())
    other = p.trees.create("Second")
    other.name = "Renamed"
    assert other.name == "Renamed" and list(p.trees) == ["Program Tree", "Renamed"]
    other.delete()
    empty = p.trees.create("Empty")                         # listed though it has no fragments
    for f in list(empty.fragments):
        empty.remove(f.name) if not f.ranges else None
    assert "Empty" in p.trees
    empty.delete()
    # Comments searched, and their history.
    import time
    p.comments.set(0x401000, "first note", kind="pre")
    time.sleep(0.01)                                        # versions are told apart by their millisecond, as Ghidra's
    p.comments.set(0x401000, "Second NOTE", kind="pre")
    assert [c.text for c in p.comments.search("note", kinds=["pre"])] == ["Second NOTE"]
    assert p.comments.search("^Second", regex=True, case_sensitive=True)[0].kind == "pre"
    assert p.comments.search("note", kinds=["eol"]) == []
    versions = p.comments.history(0x401000, kind="pre")
    assert [v["text"] for v in versions][:2] == ["Second NOTE", "first note"], versions
    assert next(c for c in p.comments if c.kind == "pre").history[0]["text"] == "Second NOTE"
    # The AI's tools: the outline and the fragment at an address.
    from geryon import _tools
    _tools.begin("trees", "trees", False, program=p)
    outline = _tools.call("trees", "list_program_trees", {})["result"]["trees"]["Program Tree"]
    assert "code/  # what runs first" in outline and "  small (0 bytes)" in outline and ".data (32 bytes at 00402000)" in outline, outline
    assert _tools.call("trees", "fragment_at", {"address": "0x401000"})["result"]["fragments"] == {"Program Tree": "/code/startup"}
    # Tags made, commented, renamed, merged and deleted.
    made = p.tags.create("parser", comment="reads input")
    assert made.name == "parser" and made.comment == "reads input" and "parser" in p.tags
    p.tags.create("reviewed")
    fn = next(iter(p.functions))
    fn.add_tag("parser")
    made.comment = None
    assert p.tags["parser"].comment is None
    raises(gy.Conflict, lambda: p.tags["parser"].rename("reviewed"))
    p.tags["parser"].rename("reviewed", merge=True)
    names = lambda: [str(t) for t in fn.tags]
    assert "parser" not in p.tags and "reviewed" in names() and "parser" not in names(), fn.tags
    tag = p.tags["reviewed"]
    tag.name = "checked"
    assert "checked" in names() and "reviewed" not in names()
    assert {"name": "checked", "comment": None, "functions": 1} in _tools.call("trees", "list_tags", {})["result"]["tags"]
    assert _tools.call("trees", "functions_with_tag", {"tag": "checked"})["result"]["count"] == 1
    info = _tools.call("trees", "program_info", {})["result"]
    assert info["name"] == p.name and info["functions"] == len(p.functions) and "Executable Format" in info, info
    p.tags["checked"].delete()
    assert "checked" not in p.tags and "checked" not in names()
    listed = _tools.call("trees", "list_comments", {"contains": "note"})["result"]
    assert listed["count"] == 1 and listed["comments"][0]["kind"] == "pre", listed
    assert _tools.call("trees", "get_comment_history", {"address": "0x401000", "kind": "pre"})["result"]["versions"][0]["text"] == "Second NOTE"
    _tools.end("trees")
    # Organize, Sort and Auto Rename.
    by = tree.organize("dominance")
    assert by.name == "By Dominance" and by.name in p.trees and len(by.fragments) > 0
    covered = sum(len(f.ranges) for f in by.fragments)
    assert covered == sum(b.size for b in p.memory.blocks), (covered,)
    by.root.sort("name")
    names = [c.name for c in by.root.children]
    assert names == sorted(names), names
    plain = p.trees.create("Plain")
    frag = plain.create_fragment("unnamed")
    frag.move(0x401000, 0x401003)
    frag.auto_rename()
    assert frag.name != "unnamed" and plain.fragment_at(0x401000) == frag, frag.name
    plain.delete()
    by.delete()

    # Stored options, in lists; each of the type it is stored as.
    assert list(p.options) == ["Program Information"] and "Program Information" in p.options
    info = p.options["Program Information"]
    assert (info["Executable Format"], info["ELF Prelinked"], info.type_of("ELF Prelinked"), info.type_of("Date Created")) == ("Executable and Linking Format (ELF)", False, "boolean", "date")
    assert len(info) == len(list(info)) == len(info.items()) and info.get("nope") is None and "Executable Format" in info
    info["Reviewed By"] = "me"
    info["Review Count"] = 3
    info["Reviewed"] = True
    info["Score"] = 0.5
    info.set("Big", 5, type="long")
    assert [(info[n], info.type_of(n)) for n in ("Reviewed By", "Review Count", "Reviewed", "Score", "Big")] == [("me", "string"), (3, "int"), (True, "boolean"), (0.5, "double"), (5, "long")]
    info["Review Count"] = 4                                # one that has a type keeps it
    assert (info["Review Count"], info.type_of("Review Count")) == (4, "int")
    p.options["My Script"]["ran"] = True                    # a list is there once it has an option
    assert list(p.options) == ["My Script", "Program Information"] and p.options["My Script"].items() == [("ran", True)]
    raises(gy.NotFound, lambda: info["nope"]) and raises(ValueError, lambda: info.set("x", 1, type="quaternion"))

    # Source files, and the lines addresses came from.
    assert len(p.source_files) == 0
    main_c = p.source_files.add("/src/main.c")
    util_c = p.source_files.add("/src/util.c", id_type="md5", identifier=bytes.fromhex("00112233445566778899aabbccddeeff"))
    assert (main_c.path, main_c.name, main_c.id_type, main_c.identifier) == ("/src/main.c", "main.c", "none", b"")
    assert (util_c.id_type, util_c.identifier.hex()) == ("md5", "00112233445566778899aabbccddeeff") and p.source_files["main.c"] == main_c and len(p.source_files) == 2
    main_c.map(42, 0x401000, 4)
    main_c.map(43, 0x401004, 5)
    assert main_c.entries == [(42, 0x401000, 4), (43, 0x401004, 5)] and util_c.entries == []
    assert p.source_files.lines_at(0x401002) == [(main_c, 42)] and p.source_files.lines_at(0x401009) == []
    main_c.unmap(43, 0x401004, 5)
    main_c.transfer_to(util_c)                              # the file moved: what it made is the other's
    assert main_c.entries == [] and util_c.entries == [(42, 0x401000, 4)]
    main_c.remove()
    assert [f.path for f in p.source_files] == ["/src/util.c"]
    raises(gy.NotFound, lambda: main_c.path) and raises(ValueError, lambda: p.source_files.add("/src/x.c", id_type="crc")) and raises(gy.NotFound, lambda: p.source_files["nope.c"])

    # One run, one step: it all goes back together.
    assert p.undo() and not p.can_undo
    assert len(p.source_files) == 0 and list(p.options) == ["Program Information"] and shown(tree) == [("/.data", "AddressSet(00402000-0040201f)"), ("/.text", "AddressSet(00401000-0040103f)")]
)py"));
}

TEST_CASE("AI tools: their schemas from hints and docstrings; a session's reads, and its writes in one dry run") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
from geryon import _tools
tools = {t["name"]: t for t in _tools.described()}
assert {"decompile", "list_functions", "xrefs_to", "rename", "rename_variable", "set_comment", "create_struct"} <= set(tools)
assert tools["rename"]["writes"] and not tools["decompile"]["writes"]
limit = tools["list_functions"]["parameters"]["properties"]["limit"]
assert limit == {"type": "integer", "description": "the most to list", "default": 100}, limit
assert tools["get_function"]["parameters"]["required"] == ["function"]
assert tools["decompile"]["description"].startswith("A function decompiled to C")
assert tools["create_struct"]["parameters"]["properties"]["fields"]["type"] == "array"

# A tool declared outside an extension leaves its function as it is, and isn't one.
@gy.tool
def doubled(n: int) -> int:
    """Twice n."""
    return 2 * n
assert doubled(4) == 8 and "doubled" not in {t["name"] for t in _tools.described()}

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    # Reads; a write refused where writes aren't let (the chat without Agent); errors go back.
    _tools.begin("read", "AI test", False, program=p)
    names = {f["name"] for f in _tools.call("read", "list_functions", {})["result"]}
    assert {"main", "helper"} <= names, names
    assert _tools.call("read", "get_function", {"function": "helper"})["result"]["entry"] == "00401010"
    refused = _tools.call("read", "rename", {"target": "helper", "new_name": "answer"})
    assert "Agent" in refused["error"], refused
    assert "error" in _tools.call("read", "get_function", {"function": "nowhere"})
    assert "error" in _tools.call("read", "no_such_tool", {})
    assert "error" in _tools.call("read", "list_functions", {"bogus": 1})
    raw = _tools.call("read", "get_pcode", {"function": "helper", "limit": 3})["result"]
    assert raw["pcode"].startswith("00401010") and raw["pcode"].endswith("3 ops listed)"), raw
    high = _tools.call("read", "get_pcode", {"function": "helper", "high": True})["result"]
    assert high["high"] and "RETURN" in high["pcode"], high
    first = _tools.call("read", "read_memory", {"address": "00401010", "length": 4})["result"]["hex"]
    found = _tools.call("read", "search_bytes", {"pattern": first})["result"]
    assert {"address": "00401010", "function": "helper"} in found, found
    for name, args in [("search_bytes", {"pattern": "helper", "format": "string"}), ("search_text", {"pattern": "helper", "fields": "labels,functions"}),
                       ("search_instructions", {"lines": "push rbp\nmov rbp*rsp", "limit": 1}), ("search_scalars", {"values": "1"}), ("find_references_to", {"address": "helper"}),
                       ("find_string_candidates", {"min_length": 4})]:
        assert "result" in _tools.call("read", name, args), (name, _tools.call("read", name, args))      # each answers
    assert _tools.call("read", "search_bytes", {"pattern": "helper", "format": "string"})["result"] == [], "no such string"
    text = _tools.call("read", "search_text", {"pattern": "helper", "fields": "labels,functions"})["result"]
    assert {"address": "00401010", "function": "helper", "field": "Label", "text": "helper"} in text["matches"] and not text["more"], text
    calls = _tools.call("read", "search_instructions", {"lines": "push rbp\nmov rbp*rsp", "limit": 1})["result"]
    assert calls["matches"][0]["address"] == "00401000" and calls["matches"][0]["instructions"].startswith("PUSH RBP; MOV RBP"), calls
    assert set(_tools.call("read", "search_scalars", {"values": "1"})["result"]) == {"matches", "more"}
    # Two functions compared: read-only, the other program by its path, one not open an error.
    assert not tools["compare_functions"]["writes"]
    compared = _tools.call("read", "compare_functions", {"function": "main", "other": "helper"})["result"]
    assert compared["a"]["name"] == "main" and compared["b"]["name"] == "helper" and 0 <= compared["similarity"] < 1, compared
    assert compared["a"]["program"] == p.path and compared["blocks"] and compared["rows"] and "- " in compared["c_diff"], compared
    assert "error" in _tools.call("read", "compare_functions", {"function": "main", "other": "helper", "other_program": "/nowhere"})
    # Two programs diffed: read-only; a program and itself differ nowhere.
    assert not tools["diff_programs"]["writes"]
    same = _tools.call("read", "diff_programs", {"other_program": ""})["result"]
    assert same["kinds"] == {} and same["only_a"] == [] and same["only_b"] == [] and same["in_common"], same
    some = _tools.call("read", "diff_programs", {"other_program": "", "kinds": "bytes, labels"})["result"]
    assert some["kinds"] == {} and some["a"] == p.path, some
    assert "error" in _tools.call("read", "diff_programs", {"other_program": "/nowhere"})
    assert "error" in _tools.call("read", "diff_programs", {"other_program": "", "kinds": "nothing"})
    d = p.diff(p)
    assert not d and len(d.kinds) == 16 and len(d.all) == 0 and len(d.in_common) > 0 and d.warning == "", repr(d)
    assert repr(d).startswith("<ProgramDiff") and d.a == p and d.b == p and d.align == "same" and len(d["bytes"]) == 0
    assert p.diff(p, kinds=["labels"]).kinds == ["labels"]
    # Two programs matched: read-only; a program with itself pairs every function.
    assert not tools["match_programs"]["writes"]
    matched = _tools.call("read", "match_programs", {"other_program": ""})["result"]
    assert matched["only_a"] == [] and matched["only_b"] == [] and matched["pairs"], matched
    assert all(x["a"] == x["b"] and x["confident"] for x in matched["pairs"]), matched
    assert _tools.call("read", "match_programs", {"other_program": "", "changed_only": True})["result"]["pairs"] == []
    assert "error" in _tools.call("read", "match_programs", {"other_program": "", "matchers": "nothing"})
    mm = p.match(p)
    assert len(mm) == len(mm.pairs) and not mm.only_a and repr(mm).startswith("<Matches"), repr(mm)
    first = mm.pairs[0]
    assert first.a.address == first.b.address and first.by in mm.found and 0 <= first.similarity <= 1, repr(first)
    assert p.match(p, matchers=["names"], similarity=False).found["exact_bytes"] == 0
    # Port: from a program like itself, nothing to carry; a bad keyword an error.
    assert len(mm.port()) == 0 and len(mm.port([first], signature="full", comments=["plate"])) == 0
    assert len(mm.port(variables="full")) == 0, "decompiled alike"
    # Decisions: a pair rejected leaves the pairs, kept in the project it's never made again;
    # one made by hand is accepted and taken first.
    n = len(mm)
    gone = mm.pairs[0]
    mm.reject(gone)
    assert len(mm) == n - 1 and [x.a.address for x in mm.rejected] == [gone.a.address] and mm.rejected[0].state == "rejected"
    mm.keep()
    again = p.match(p)
    assert len(again) == n - 1 and again.rejected[0].a.address == gone.a.address, repr(again)
    assert gone.a.address not in [x.a.address for x in again.pairs] or all(x.b.address != gone.b.address for x in again.pairs if x.a.address == gone.a.address)
    assert len(p.match(p, kept=False)) == n and not p.match(p, kept=False).rejected
    again.accept(again.rejected[0])
    assert len(again) == n and all(x.state in ("found", "accepted") for x in again.pairs)
    again.keep()
    assert len(p.match(p)) == n and [x.state for x in p.match(p).pairs].count("accepted") == 1
    for bad in [{"signature": "most"}, {"comments": ["margin"]}, {"variables": "some"}]:
        try:
            mm.port(**bad)
            raise AssertionError(bad)
        except ValueError:
            pass
    try:
        p.diff(p, kinds=["nothing"])
        raise AssertionError("no such kind")
    except ValueError:
        pass
    # In a tool's call gy.program is its session's, with no application around too (an extension's tool).
    seen = []
    _tools.builtin["_probe"] = {"function": lambda: seen.append(gy.program.path) or "ok", "name": "_probe", "writes": False}
    try:
        assert _tools.call("read", "_probe", {}) == {"result": "ok"}
    finally:
        del _tools.builtin["_probe"]
    assert seen == [p.path] and gy.program is None, seen
    assert _tools.end("read") == ""

    # Writes go into one dry run: the session sees them, the program doesn't keep them, and the
    # session's end gives them as a ChangeSet.
    _tools.begin("agent", "AI test", True, program=p)
    assert _tools.call("agent", "rename", {"target": "helper", "new_name": "answer"})["result"].startswith("renamed")
    assert _tools.call("agent", "get_function", {"function": "answer"})["result"]["name"] == "answer"
    assert _tools.call("agent", "set_comment", {"address": "main", "text": "starts here", "kind": "pre"})["result"]
    assert _tools.call("agent", "add_bookmark", {"address": "main", "comment": "look again"})["result"] == "bookmarked main"
    replaced = _tools.call("agent", "replace_names", {"find": "answ", "replace": "repl", "kinds": "functions"})
    assert replaced.get("result", "").startswith("1 change(s)"), replaced
    assert _tools.call("agent", "get_function", {"function": "repler"})["result"]["name"] == "repler"
    changes = _tools.end("agent")
    assert '"look again"' in changes, changes
    assert '"op": "rename"' in changes and '"new_name": "answer"' in changes and '"comment"' in changes, changes
    assert "helper" in p.functions and "answer" not in p.functions and "repler" not in p.functions and p.comments.get("main", "pre") is None
    assert not p.modified
    assert _tools.end("agent") == ""  # gone

    # Sessions take turns on one program: each sees its own dry run and no other's, a
    # session that only reads sees none, and each one's end gives its own changes.
    _tools.begin("a", "AI a", True, program=p)
    _tools.begin("b", "AI b", True, program=p)
    _tools.begin("r", "AI r", False, program=p)
    assert _tools.call("a", "rename", {"target": "helper", "new_name": "from_a"})["result"].startswith("renamed")
    assert "error" in _tools.call("b", "get_function", {"function": "from_a"})
    assert _tools.call("b", "get_function", {"function": "helper"})["result"]["name"] == "helper"
    assert _tools.call("b", "set_comment", {"address": "main", "text": "b's note", "kind": "eol"})["result"]
    assert _tools.call("r", "get_function", {"function": "helper"})["result"]["name"] == "helper"
    assert _tools.call("r", "get_comments", {"address": "main"})["result"]["eol"] is None
    assert _tools.call("a", "get_function", {"function": "from_a"})["result"]["name"] == "from_a"
    assert _tools.call("a", "get_comments", {"address": "main"})["result"]["eol"] is None
    assert _tools.call("b", "get_comments", {"address": "main"})["result"]["eol"] == "b's note"
    assert _tools.call("a", "rename", {"target": "main", "new_name": "start"})["result"].startswith("renamed")
    a, b = _tools.end("a"), _tools.end("b")
    assert '"from_a"' in a and '"start"' in a and "b's note" not in a, a
    assert "b's note" in b and "from_a" not in b, b
    assert _tools.end("r") == ""
    assert "helper" in p.functions and "main" in p.functions and p.comments.get("main", "eol") is None
    assert not p.modified
)py"));
}

TEST_CASE("gy.ai: ask, a schema's answer, batch, chat and the agent; AI values carry their provenance; AIDisabled") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  test::TempDir config, cache;
  const test::ScopedEnv config_home("XDG_CONFIG_HOME", config.path().string());
  const test::ScopedEnv cache_home("XDG_CACHE_HOME", cache.path().string());
  const test::ScopedEnv not_off("GERYON_DISABLE_AI", std::nullopt);
  test::AiMock mock;
  std::filesystem::create_directories(config.path() / "geryon");
  {
    std::ofstream toml(config.path() / "geryon" / "ai.toml");
    toml << "[[profile]]\nname = \"mock\"\nbase_url = \"" << mock.base_url() << "\"\nmodel = \"mock-model\"\nprices = { prompt = 1.0, completion = 2.0 }\n\n"
         << "[[profile]]\nname = \"faraway\"\nbase_url = \"http://ai.example.invalid/v1\"\nmodel = \"m\"\n";
  }
  using nlohmann::json;
  mock.answer(json::array({{{"content", "It adds."}},
                           {{"content", R"({"name": "add_one", "confidence": 0.9, "reason": "it adds one"})"}},
                           {{"content", "First."}},
                           {{"content", "Second."}},
                           {{"content", R"({"tool": "rename", "arguments": {"target": "main", "new_name": "entry_point"}})"}},
                           {{"content", "Renamed main."}}}));
  CHECK(passes(copy, R"py(
import dataclasses
assert gy.ai.enabled and issubclass(gy.AIDisabled, gy.Error)
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    helper = p.functions["helper"]
    said = gy.ai.ask("What is it?", context=helper, profile="mock")
    assert isinstance(said, gy.ai.AIText) and said == "It adds.", said
    assert said.provenance["model"] == "mock-model" and said.provenance["run"].startswith("run-"), said.provenance

    @dataclasses.dataclass
    class Naming:
        name: str
        confidence: float
        reason: str
    n = gy.ai.ask("Name it.", context=helper, schema=Naming, profile="mock")
    assert n.name == "add_one" and n.confidence == 0.9 and isinstance(n.name, gy.ai.AIText), n

    # A name the user wrote, the overwrite policy's AI row protects.
    try:
        with p.transaction("AI name"):
            helper.name = n.name
        raise AssertionError("not protected")
    except gy.Conflict as e:
        assert "protects" in str(e), e
    # One analysis made: assigned, it's the AI's, its source and its record beside it.
    with p.transaction("as analysis made it"):
        helper.symbol.source = "analysis"
    with p.transaction("AI name"):
        helper.name = n.name
    named = p.functions["add_one"]
    assert named.symbol.source == "AI", named.symbol.source
    row = p.properties["Geryon Provenance"][named.address]
    assert '"ai":true' in row.replace(" ", "") and "it adds one" in row, row
    # A plain value stays the user's.
    with p.transaction("mine"):
        named.name = "plain_name"
    assert p.functions["plain_name"].symbol.source == "USER_DEFINED", p.functions["plain_name"].symbol.source

    c = gy.ai.chat(context=named, profile="mock")
    assert c.ask("One?") == "First." and c.ask("Two?") == "Second." and len(c.messages) == 7, c.messages

    # The agent: the registry's tools; its writes a ChangeSet, applied as the AI's.
    result = gy.ai.agent("Rename main to entry_point", program=p, writes=True, profile="mock")
    assert result.answer == "Renamed main." and result.steps == 1, result
    assert result.changes is not None and len(result.changes) == 1 and "main" in p.functions
    with p.transaction("as analysis made it"):
        p.functions["main"].symbol.source = "analysis"
    with gy.provenance.ai(result):
        result.changes.apply()
    assert p.functions["entry_point"].symbol.source == "AI"
    spent = gy.ai.usage()
    assert spent["requests"] == 5 and spent["cost"] > 0, spent  # the agent counted once, its rounds together

    # A host neither trusted nor allowed: refused, before anything connects, saying how to allow it.
    try:
        gy.ai.ask("Hello?", profile="faraway")
        raise AssertionError("not refused")
    except gy.AIDisabled:
        raise
    except gy.Error as e:
        assert "ai.trusted_hosts" in str(e), e
    p.save()
)py"));
  // Off: AIDisabled, never a silent nothing.
  {
    const test::ScopedEnv off("GERYON_DISABLE_AI", std::string("1"));
    CHECK(passes(copy, R"py(
assert not gy.ai.enabled
try:
    gy.ai.ask("Hello?", profile="mock")
    raise AssertionError("not refused")
except gy.AIDisabled:
    pass
)py"));
  }
  // batch: many at once, in their order.
  mock.answer(json::array({{{"content", "a"}}, {{"content", "b"}}}));
  CHECK(passes(copy, R"py(
out = gy.ai.batch(["x", "y"], "Say a letter.", context=lambda item: item, profile="mock", concurrency=1)
assert sorted(out) == ["a", "b"] and all(isinstance(o, gy.ai.AIText) for o in out), out
)py"));
  // Triage the Changes: a pair's kind, interest, line and confidence; none to triage
  // between a program and itself; AIDisabled where the AI is off.
  mock.answer(json::array({{{"content", R"({"kind": "security", "interest": 3, "line": "adds a bound", "confidence": 0.75})"}}}));
  CHECK(passes(copy, R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    m = p.match(p, kept=False)
    pair = m.pairs[0]
    out = m.triage([pair], profile="mock")
    assert len(out) == 1 and "kind" in out[0], out
    assert out[0]["kind"] == "security" and out[0]["interest"] == 3 and out[0]["line"] == "adds a bound", out
    assert out[0]["confidence"] == 0.75 and out[0]["pair"].a.address == pair.a.address, out
    assert m.triage(profile="mock") == [], "a program and itself: nothing changed"
)py"));
  {
    const test::ScopedEnv off("GERYON_DISABLE_AI", std::string("1"));
    CHECK(passes(copy, R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    m = p.match(p, kept=False)
    try:
        m.triage([m.pairs[0]], profile="mock")
        raise AssertionError("not refused")
    except gy.AIDisabled:
        pass
)py"));
  }
}


TEST_CASE("p.types.parse parses headers into the program as Parse C Source does, one step of undo") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  const test::TempDir headers;
  std::filesystem::create_directories(headers.path() / "sdk/sub");
  headers.write("sdk/api.h", "#include \"sub/types.h\"\ntypedef struct session { handle_t h; int state; } session_t;\nint open_session(session_t *s, unsigned flags);\n");
  headers.write("sdk/sub/types.h", "typedef void *handle_t;\nenum mode { READ = 1, WRITE = 2 };\n");
  headers.write("bad.h", "struct { int a; } } broken;\n");
  headers.write("sdk.prf", "api.h\n\n-DSDK=1\n\nC:\\SDK\n\n");
  std::string source = R"py(
def raises(error, f, said):
    try:
        f()
    except error as e:
        assert said in str(e), str(e)
        return
    raise AssertionError(f"no {error.__name__}")

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    steps = p.can_undo
    # A profile, its Windows path mapped to where the headers are here.
    done = p.types.parse(profile={dir} + "/sdk.prf", maps={"C:\\SDK": {dir} + "/sdk"}, cwd={dir}, mode="ghidra")
    assert done["ok"] and done["preprocessed"] and done["mode"] == "ghidra" and "thrown" not in done, done
    assert done["made"]["structure"] == 1 and done["made"]["enum"] == 2 and done["made"]["function definition"] == 1, done["made"]
    assert done["count"] == len(p.types)
    session = p.types["/api.h/session"]
    assert session.kind == "struct" and [m.name for m in session.members] == ["h", "state"]
    assert p.types["/defines/define_SDK"].kind == "enum"
    assert p.types["/api.h/functions/open_session"].kind == "function"
    # One step: undo takes it all back.
    p.undo()
    assert p.types.get("/api.h/session") is None
    # Files and options as lists or lines; where the C parser stops, what it made before stays.
    stopped = p.types.parse([{dir} + "/sdk/sub/types.h", {dir} + "/bad.h"], options="-DX=1\n-DY=2", cwd={dir}, mode="ghidra")
    assert not stopped["ok"] and stopped["preprocessed"] and "Encountered errors" in stopped["thrown"], stopped
    assert p.types["/types.h/mode"].kind == "enum"
    raises(ValueError, lambda: p.types.parse([], mode="c17"), "ghidra")
    raises(TypeError, lambda: p.types.parse([3]), "a str or a list")
    raises(gy.NotFound, lambda: p.types.parse(profile={dir} + "/none.prf"), "Could not find")
    # Headers of the user's own parse in the standards mode by default: it reports the error,
    # a compiler's, skips the declaration and makes what parsed; its settings a dict.
    standard = p.types.parse([{dir} + "/bad.h"], cwd={dir}, standard={"defines": False, "sizes": "compiler"})
    assert standard["mode"] == "standard" and standard["preprocessed"] and not standard["ok"], standard
    assert standard["errors"] == 2 and standard["skipped"] == 1 and standard["applied"] and "error:" in standard["c"], standard
    raises(ValueError, lambda: p.types.parse([{dir} + "/bad.h"], standard={"color": "blue"}), "color")
    p.save()
)py";
  const std::string literal = "r\"" + headers.path().string() + "\"";
  for (std::size_t at = source.find("{dir}"); at != std::string::npos; at = source.find("{dir}", at + literal.size())) source.replace(at, 5, literal);
  std::string err;
  CHECK(passes(copy, source.c_str(), &err));
  CHECK(err == "");
}


TEST_CASE("gy.graph: a script's attributed graph, its analyses, layouts and writers") {
  test::TempDir dir;
  std::string source = R"py(
import json
g = gy.graph.Graph("nest", type="Control Flow Graph")
assert (g.name, g.type, len(g), g.vertices, g.edges, g.roots) == ("nest", "Control Flow Graph", 0, [], [], [])
entry = g.add_vertex("entry", name="Entry block", VertexType="Entry", Size=3)
assert g.add_vertex("entry") == entry and len(g) == 1 and entry.name == "Entry block" and entry["Size"] == "3"   # an id's vertex, again
for a, b in [("entry", "outer"), ("outer", "inner"), ("inner", "inner"), ("inner", "latch"), ("latch", "outer")]:
    g.add_edge(a, b)                                                  # an id that isn't a vertex yet is made one
out = g.add_edge("latch", "exit", id="leave", EdgeType="Fall Through")
assert [v.id for v in g] == ["entry", "outer", "inner", "latch", "exit"] and [e.id for e in g.edges] == ["1", "2", "3", "4", "5", "leave"]
outer, inner, latch, end = (g.vertex(i) for i in ("outer", "inner", "latch", "exit"))
assert g.vertex("nowhere") is None and g.edge("leave") == out and g.edge("6") is None and "inner" in g and inner in g and "x" not in g
assert (out.source, out.target, out.type, out["EdgeType"], out.attributes) == (latch, end, "Fall Through", "Fall Through", {"EdgeType": "Fall Through"})
assert inner.successors == [inner, latch] and inner.predecessors == [outer, inner] and [e.id for e in latch.out_edges] == ["5", "leave"]
assert [e.id for e in outer.in_edges] == ["1", "5"] and outer.name == "outer" and outer.type is None and outer.get("Color", "none") == "none"
outer.name, outer.type, outer["Color"] = "Outer", "Body", "Orange"
assert outer.attributes == {"Name": "Outer", "VertexType": "Body", "Color": "Orange"} and outer["VertexType"] == "Body"
del outer["Color"]
assert "Color" not in outer.attributes and str(outer) == "outer" and repr(out) == "<Edge leave: latch -> exit>" and len({outer, g.vertex("outer")}) == 1
for bad, error in ((lambda: outer["Color"], KeyError), (lambda: g.add_edge("entry", "exit", id="leave"), ValueError), (lambda: g.add_vertex(""), ValueError),
                   (lambda: g.reachable("nowhere"), KeyError), (lambda: g.add_edge(gy.graph.Graph().add_vertex("a"), "exit"), ValueError)):
    try:
        bad()
        raise AssertionError("taken")
    except error:
        pass

# Where flow starts: what nothing leads to, unless set.
assert g.roots == [entry]
g.roots = [outer]
assert g.roots == [outer]
g.roots = []
assert g.roots == [entry]

# The analyses.
ids = lambda vs: [v.id for v in vs]
assert {v.id: d.id if d else None for v, d in g.dominators().items()} == {"entry": None, "outer": "entry", "inner": "outer", "latch": "inner", "exit": "latch"}
assert {v.id: d.id if d else None for v, d in g.post_dominators().items()} == {"entry": "outer", "outer": "inner", "inner": "latch", "latch": "exit", "exit": None}
loops = g.loops()
assert [(l.header.id, ids(l.body), [e.id for e in l.back_edges], l.depth, l.irreducible) for l in loops] == [("outer", ["outer", "inner", "latch"], ["5"], 1, False),
                                                                                                         ("inner", ["inner"], ["3"], 2, False)]
assert loops[1].parent is loops[0] and loops[0].parent is None
regions = g.regions()
assert ids(regions[0].vertices) == ["entry", "outer", "inner", "latch", "exit"] and regions[0].depth == 0 and regions[0].parent is None
assert all(r.parent is not None and r in r.parent.children for r in regions[1:])
assert ["outer", "inner", "latch"] in [ids(r.vertices) for r in regions]
assert ids(g.reachable("inner")) == ["outer", "inner", "latch", "exit"] and ids(g.reaching(entry)) == ["entry"] and ids(g.reachable([end, entry])) == ids(g)
assert [e.id for e in g.path_edges("entry", "exit")] == ["1", "2", "3", "4", "5", "leave"] and g.path_edges(end, entry) == []
assert ids(g.shortest_path("entry", "exit")) == ["entry", "outer", "inner", "latch", "exit"] and g.shortest_path(end, entry) is None
assert [ids(c) for c in g.components()] == [["exit"], ["outer", "inner", "latch"], ["entry"]]

# A part of it, and a copy, each a graph of its own.
part = g.subgraph(loops[0].body)
assert ids(part) == ["outer", "inner", "latch"] and [(e.id, e.source.id, e.target.id) for e in part.edges] == [("2", "outer", "inner"), ("3", "inner", "inner"), ("4", "inner", "latch"), ("5", "latch", "outer")]
assert part.vertex("outer").attributes == outer.attributes and part.vertex("outer") != outer and part.roots == [part.vertex("outer")]
twin = g.copy()
twin.add_vertex("more")
twin.vertex("outer")["Color"] = "Red"
assert len(twin) == 6 and len(g) == 5 and "Color" not in outer.attributes

# Laid out in every arrangement, no two vertices overlapping.
assert "layered" in gy.graph.arrangements() and "dot" in gy.graph.formats() and "svg" in gy.graph.formats()
for arrangement in gy.graph.arrangements():
    laid = g.layout(arrangement)
    assert laid.arrangement == arrangement and set(laid.positions) == set(g) == set(laid.sizes) and set(laid.routes) == set(g.edges), arrangement
    boxes = [(x, y, x + laid.sizes[v][0], y + laid.sizes[v][1]) for v, (x, y) in laid.positions.items()]
    assert not any(a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3] for i, a in enumerate(boxes) for b in boxes[i + 1:]), arrangement
laid = g.layout(sizes={"entry": (200, 50)})
assert laid.sizes[entry] == (200, 50) and laid.sizes[outer] == (len("Outer") * 7.2 + 8, 24) and laid.bounds[2] >= 200
assert [e.id for e in laid.back] and all(e.target in (outer, inner) for e in laid.back)

# Written in every format; placed where one can say so.
for format in gy.graph.formats():
    assert g.write(format), format
dot = g.write("dot")
assert dot.startswith('digraph "nest" {') and '"latch" -> "exit" [id="leave", "EdgeType"="Fall Through"];' in dot, dot
placed = json.loads(g.write("geryon", laid))
assert [v["id"] for v in placed["vertices"]] == ids(g) and placed["vertices"][0]["w"] == 200 and placed["edges"][4]["back"] and len(placed["edges"][0]["points"]) >= 2, placed
assert json.loads(g.write("geryon", "tree")) and "<svg" in g.write("svg") and "<title>nest</title>" in g.write("svg", "circle")
g.save({dir} + "/nest.dot")
g.save({dir} + "/nest.geryon-graph.json", layout=laid)
g.save({dir} + "/nest.svg")
assert open({dir} + "/nest.dot").read() == dot and json.load(open({dir} + "/nest.geryon-graph.json")) == placed and "<svg" in open({dir} + "/nest.svg").read()
g.add_vertex("late")
for bad, error, said in ((lambda: g.write("geryon", laid), ValueError, "lay it out again"), (lambda: g.write("pdf"), ValueError, "no format"),
                         (lambda: g.layout("spiral"), ValueError, "no arrangement"), (lambda: g.save({dir} + "/nest.txt"), ValueError, "format="),
                         (lambda: twin.write("dot", laid), ValueError, "another graph")):
    try:
        bad()
        raise AssertionError("taken: " + said)
    except error as e:
        assert said in str(e), str(e)
assert gy.graph.Graph().write("dot") and gy.graph.Graph().layout().positions == {} and gy.graph.Graph().regions() == []
)py";
  const std::string literal = "r\"" + dir.path().string() + "\"";
  for (std::size_t at = source.find("{dir}"); at != std::string::npos; at = source.find("{dir}", at + literal.size())) source.replace(at, 5, literal);
  captured().clear();
  const Outcome o = runtime().run_source(source, "graph_test.py");
  CHECK(o.error == "");
  CHECK(captured().take_err() == "");
}

TEST_CASE("a program's graphs: a function's flow as the Function Graph has it, the calls around it and in the program, the Graph menu's") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
p = gy.open_project({project}).programs["/sample"]
main, helper = p.functions["main"], p.functions["helper"]
# TEST EDI,EDI / JZ +3 / XOR EAX,EAX / RET / MOV EAX,1 / RET; and a loop in a loop:
# XOR EAX,EAX / INC EAX / INC ECX / CMP ECX,EAX / JNZ (inner) / CMP EAX,10 / JNZ (outer) / RET.
p.memory.write(0x401020, bytes.fromhex("85ff 7403 31c0 c3 b801000000 c3"))
p.disassemble(0x401020)
pick = p.functions.create(0x401020, "pick")
p.memory.write(0x401030, bytes.fromhex("31c0 ffc0 ffc1 39c1 75fa 83f80a 75f3 c3"))
p.disassemble(0x401030)
nest = p.functions.create(0x401030, "nest")

# fn.cfg(): the Function Graph's blocks and edges, with what each is.
g = pick.cfg()
assert isinstance(g, gy.graph.Graph) and (g.name, g.type, [v.id for v in g.roots]) == ("pick", "Control Flow Graph", ["00401020"])
assert [(v.id, v.name) for v in g] == [("00401020", "pick"), ("00401024", "00401024"), ("00401027", "LAB_00401027")]
assert g.vertex("00401020").attributes == {"Name": "pick", "VertexType": "Entry", "Address": "00401020", "End": "00401023", "FlowType": "CONDITIONAL_JUMP", "Entry": "true"}
assert g.vertex("00401027").attributes == {"Name": "LAB_00401027", "VertexType": "Exit", "Address": "00401027", "End": "0040102c", "FlowType": "TERMINATOR", "Exit": "true"}
assert [(e.id, e.source.id, e.target.id, e.attributes) for e in g.edges] == [
    ("1", "00401020", "00401027", {"EdgeType": "Conditional Jump", "FlowType": "CONDITIONAL_JUMP", "Role": "true"}),
    ("2", "00401020", "00401024", {"EdgeType": "Fall Through", "FlowType": "FALL_THROUGH", "Role": "false"})]
assert [b.start for b in pick.blocks] == [p.address(v.id) for v in g]          # the blocks scripts have, as a graph
g = nest.cfg()
assert [(e.source.id, e.target.id, e["Role"]) for e in g.edges] == [("00401030", "00401032", "fall"), ("00401032", "00401034", "fall"), ("00401034", "00401034", "true"),
                                                                    ("00401034", "0040103a", "false"), ("0040103a", "00401032", "true"), ("0040103a", "0040103f", "false")]
assert [(l.header.id, [v.id for v in l.body], l.depth) for l in g.loops()] == [("00401032", ["00401032", "00401034", "0040103a"], 1), ("00401034", ["00401034"], 2)]
assert ["00401032", "00401034", "0040103a"] in [[v.id for v in r.vertices] for r in g.regions()]
whole = main.cfg()
assert len(whole) == 1 and whole.vertices[0].type == "Entry" and whole.vertices[0]["Exit"] == "true" and whole.edges == []

# fn.call_graph(): the call API's calls around it, as the explorer draws them.
c = main.call_graph()
assert (c.type, [(v.id, v.name, v["Level"]) for v in c]) == ("Call Graph", [("00401000", "main", "0"), ("00401010", "helper", "1")])
assert c.vertex("00401010").attributes == {"Name": "helper", "VertexType": "Body", "Address": "00401010", "Level": "1", "Callers": "1", "Callees": "0"}
assert [e.attributes for e in c.edges] == [{"EdgeType": "Unconditional Call", "Count": "1", "Kinds": "direct", "Sites": "00401004"}]
assert [(v.name, v["Level"]) for v in helper.call_graph()] == [("helper", "0"), ("main", "-1")] and len(helper.call_graph(callers=0)) == 1
assert len(main.call_graph(0)) == 1 and [v.name for v in main.call_graph(per_vertex=1)] == ["main", "helper"]
for bad in (lambda: main.call_graph(-1), lambda: main.call_graph(per_vertex=0)):
    try:
        bad()
        raise AssertionError("taken")
    except ValueError:
        pass

# p.call_graph(): every call, a vertex per function.
every = p.call_graph()
assert [(v.name, v.get("Exported")) for v in every] == [("main", "true"), ("helper", None), ("pick", None), ("nest", None)]
assert [(e.source.name, e.target.name, e["Count"]) for e in every.edges] == [("main", "helper", "1")]
assert [v.name for v in p.call_graph(isolated=False)] == ["main", "helper"] and every.shortest_path("00401000", "00401010") == [every.vertex("00401000"), every.vertex("00401010")]

# p.graph(): the Graph menu's, of the function at a location, else of the whole program.
flow = p.graph("block_flow", location=main)
assert (flow.name, flow.type, [(v.id, v.type) for v in flow], [e.type for e in flow.edges]) == ("Block Flow Graph: main", "Block Flow Graph", [("00401000", "Entry"), ("00401009", "Exit")], ["Fall Through"])
code = p.graph("code_flow", location="main")
assert code.vertex("00401009")["Code"] == "POP  RBP\nRET" and code._g.hints()[0] == "Code"
assert [v.name for v in p.graph("calls", location=main)] == ["main", "helper"] and len(p.graph("block_flow")) > len(flow)
assert len(p.graph("block_flow", selection=pick)) == 3 and len(p.graph("block_flow", model="Basic Block", location=main)) == 1
for call, error, said in ((lambda: p.graph("pie"), ValueError, "no graph"), (lambda: p.graph("data_references", model="Simple Block"), ValueError, "no model"),
                          (lambda: p.graph("block_flow", model="Nonesuch"), (ValueError, gy.Error), "Nonesuch")):
    try:
        call()
        raise AssertionError("taken: " + said)
    except error as e:
        assert said in str(e), str(e)
p.save()  # kept, so its view closing whenever the collector gets to it has nothing to say
)py"));
}

TEST_CASE("AI tools on graphs: get_cfg's blocks, edges, loops and regions, bounded; callgraph on the call API; open_view's graphs") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
from geryon import _tools
tools = {t["name"]: t for t in _tools.described()}
assert not tools["get_cfg"]["writes"] and "navigates" not in tools["get_cfg"] and tools["get_cfg"]["parameters"]["required"] == ["function"]
assert tools["get_cfg"]["parameters"]["properties"]["limit"]["default"] == 200 and tools["get_cfg"]["description"].startswith("A function's control flow graph")
assert not tools["callgraph"]["writes"] and tools["callgraph"]["parameters"]["properties"]["depth"]["default"] == 1
views = tools["open_view"]["parameters"]["properties"]["view"]["enum"]
assert tools["open_view"]["navigates"] and {"function_graph", "call_graph", "program_call_graph", "block_flow_graph", "code_flow_graph", "calls_graph", "data_references_graph"} <= set(views)

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    # A loop in a loop, as the scripts' graph test has it.
    p.memory.write(0x401030, bytes.fromhex("31c0 ffc0 ffc1 39c1 75fa 83f80a 75f3 c3"))
    p.disassemble(0x401030)
    p.functions.create(0x401030, "nest")
    _tools.begin("read", "AI test", False, program=p)
    cfg = _tools.call("read", "get_cfg", {"function": "nest"})["result"]
    assert (cfg["function"], cfg["entry"], cfg["block_count"], cfg["edge_count"]) == ("nest", "00401030", 5, 6), cfg
    assert cfg["blocks"][0] == {"start": "00401030", "end": "00401031", "flow": "FALL_THROUGH", "label": "nest", "entry": True}, cfg
    assert cfg["blocks"][4] == {"start": "0040103f", "end": "0040103f", "flow": "TERMINATOR", "exit": True}, cfg
    assert cfg["edges"][2] == {"from": "00401034", "to": "00401034", "kind": "true", "flow": "CONDITIONAL_JUMP"}, cfg
    assert cfg["loops"] == [{"id": 0, "header": "00401032", "depth": 1, "parent": None, "blocks": 3, "body": ["00401032", "00401034", "0040103a"], "back_edges": [["0040103a", "00401032"]]},
                            {"id": 1, "header": "00401034", "depth": 2, "parent": 0, "blocks": 1, "body": ["00401034"], "back_edges": [["00401034", "00401034"]]}], cfg
    outer = [r for r in cfg["regions"] if r["body"] == ["00401032", "00401034", "0040103a"]]
    assert outer and outer[0]["entry"] == "00401032" and outer[0]["exit"] == "0040103a" and outer[0]["parent"] == 0 and "truncated" not in cfg, cfg
    # Bounded: the blocks to the limit, and what is among them; a note says what was left out.
    cut = _tools.call("read", "get_cfg", {"function": "nest", "limit": 2})["result"]
    assert [b["start"] for b in cut["blocks"]] == ["00401030", "00401032"] and cut["edges"] == [{"from": "00401030", "to": "00401032", "kind": "fall", "flow": "FALL_THROUGH"}], cut
    assert cut["loops"][0]["body"] == ["00401032"] and cut["loops"][0]["blocks"] == 3 and len(cut["loops"]) == 1, cut
    assert cut["truncated"][0] == "3 more blocks (limit 2), and what is only among them" and "at most 50" in cut["truncated"][-1], cut
    assert _tools.call("read", "get_cfg", {"function": "main", "limit": 0})["result"]["blocks"][0]["start"] == "00401000"
    assert "error" in _tools.call("read", "get_cfg", {"function": "nowhere"})
    # callgraph: the call API's calls around a function, each once, with its level.
    calls = _tools.call("read", "callgraph", {"function": "helper", "depth": 9})["result"]
    assert calls == {"function": "helper", "entry": "00401010", "functions": [{"name": "helper", "entry": "00401010", "level": 0}, {"name": "main", "entry": "00401000", "level": -1}],
                     "calls": [{"from": "main", "to": "helper", "count": 1}]}, calls
    one = _tools.call("read", "callgraph", {"function": "main", "limit": 1})["result"]
    assert one["functions"] == [{"name": "main", "entry": "00401000", "level": 0}] and one["calls"] == [] and one["truncated"] == ["1 more functions (limit 1), and their calls"], one
    # open_view's graphs move the user's view: outside the window, they can't.
    assert "Geryon's window" in _tools.call("read", "open_view", {"view": "function_graph", "address": "main"})["error"]
    assert _tools.end("read") == ""
    p.save()
)py"));
}

TEST_CASE("p.edit_value writes a value as Ghidra's Patch Data does: encoded as its type reads it, a string remade at its new length") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
def raises(kind, f):
    try:
        f()
    except kind as e:
        return str(e)
    raise AssertionError("no " + kind.__name__)

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    p.data.create(0x402010, "word")
    # An integer in its format: hex by default, with the h.
    assert p.encode_value(0x402010, "2Ah") == b"\x2a\x00"
    assert "end in h" in raises(ValueError, lambda: p.encode_value(0x402010, "42"))
    assert raises(ValueError, lambda: p.encode_value(0x402010, "10000h"))
    assert p.edit_value(0x402010, "1234h") == b"\x34\x12"
    assert p.memory[0x402010:0x402012] == b"\x34\x12"
    d = p.data.at(0x402010)
    assert (d.type, d.length) == ("word", 2), (d.type, d.length)
    rows = [r for r in p.patches if int(r.address) == 0x402010]
    assert len(rows) == 1 and rows[0].note == "Value: 1234h" and rows[0].source == "script", rows

    # A terminated string that gets shorter is made again at its new length, as Ghidra does.
    p.memory.write(0x402012, b"hello\x00")
    s = p.data.create(0x402012, "TerminatedCString")
    assert s.length == 6, s.length
    p.edit_value(0x402012, '"hi"')
    assert p.memory[0x402012:0x402018] == b"hi\x00lo\x00"
    s = p.data.at(0x402012)
    assert (s.type, s.length) == ("TerminatedCString", 3), (s.type, s.length)
    # A fixed-length one keeps its length, padded with nulls; too long is refused.
    p.data.create(0x402018, "string", length=3)
    p.edit_value(0x402018, '"a"')
    assert p.memory[0x402018:0x40201b] == b"a\x00\x00"
    assert "Too long" in raises(ValueError, lambda: p.edit_value(0x402018, '"abcde"'))

    # Inside a structure a value can't change length.
    t = p.types.struct("Pair", [("char", "tag"), {"type": "TerminatedCString", "name": "name", "length": 4}])
    p.memory.write(0x40201b, b"xab\x00\x00")
    p.data.create(0x40201b, t)
    p.edit_value(0x40201b, "'y'")
    assert p.memory.read_u8(0x40201b) == ord("y")
    assert "keeps its length" in raises(gy.Conflict, lambda: p.edit_value(0x40201c, '"a"'))
    assert raises(ValueError, lambda: p.encode_value(0x401000, "1"))  # no data there
    p.save()
)py"));
}

TEST_CASE("p.patch is one step with its code read again and a record; p.patches works them out, notes and reverts them") {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return;
  const test::SampleCopy copy(*sample);
  CHECK(passes(copy, R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    assert len(p.patches) == 0, p.patches
    # MOV RBP,RSP over three NOPs, one step.
    p.patch(0x401001, b"\x90\x90\x90", note="no frame")
    assert [str(p.instructions.at(a)) for a in (0x401001, 0x401002, 0x401003)] == ["NOP", "NOP", "NOP"]
    assert str(p.instructions.at(0x401004)).startswith("CALL")
    rows = p.patches
    assert len(rows) == 1, rows
    r = rows[0]
    assert (int(r.address), r.length, r.original, r.current) == (0x401001, 3, bytes.fromhex("4889e5"), b"\x90" * 3), r
    assert (r.recorded, r.source, r.note, r.changed_since, r.file_offset) == (True, "script", "no frame", False, 0x1001), r
    assert r.time and repr(r) == "<Patch 00401001 4889e5 -> 909090>", repr(r)
    r.note = "no frame pointer"
    assert p.patches[0].note == "no frame pointer"
    # A raw write no record explains.
    p.memory.write(0x402010, b"\x01")
    un = p.find_patches(recorded=False)
    assert len(un) == 1 and int(un[0].address) == 0x402010 and not un[0].recorded and un[0].note is None, un
    assert (un[0].original, un[0].current) == (b"\x00", b"\x01"), un
    assert len(p.patches) == 2 and len(p.find_patches(unrecorded=False)) == 1
    un[0].revert()
    assert len(p.find_patches(recorded=False)) == 0 and p.memory[0x402010] == 0
    # Reverting the recorded one puts the instruction back, and its record goes.
    p.patches[0].revert()
    assert len(p.patches) == 0 and str(p.instructions.at(0x401001)) == "MOV RBP,RSP"
    # Ghidra's assembler's way, and refused over code.
    p.patch(0x401000, b"\xc3", code="assembler", record=False)
    assert str(p.instructions.at(0x401000)) == "RET" and len(p.find_patches(unrecorded=False)) == 0
    try:
        p.patch(0x401004, b"\x90", code="refuse")
        raise AssertionError("patched over code")
    except gy.Error as e:
        assert "conflicts with instruction" in str(e), e
    for bad in (dict(source="me"), dict(code="nop")):
        try:
            p.patch(0x401000, b"\x90", **bad)
            raise AssertionError(bad)
        except ValueError:
            pass
    # The assembler: a line's encodings best first, and one patched in.
    assert p.assemble(0x401010, "MOV EAX,0x2a")[0] == b"\xb8\x2a\x00\x00\x00"
    # Ghidra's choice for a call is the shortest, the 16-bit one; the usual one comes next.
    assert p.assemble(0x401004, "CALL helper")[:2] == [b"\x66\xe8\x08\x00", b"\xe8\x07\x00\x00\x00"], p.assemble(0x401004, "CALL helper")
    try:
        p.assemble(0x401010, "MOVE EAX,0x2a")
        raise AssertionError("assembled a typo")
    except ValueError as e:
        assert "AssemblySyntaxException" in str(e), e
    # With wildcards: each encoding's bytes and mask, and what its wildcards stand for.
    pushes = p.assemble(0x401000, "PUSH `Q1/R.P`", wildcards=True)
    assert {e["pattern"]: e["wildcards"]["Q1"] for e in pushes if len(e["bytes"]) == 1} == {"55": "RBP", "54": "RSP"}, pushes
    assert next(e for e in pushes if e["pattern"] == "55")["yara"] == "55 " and all(len(e["bytes"]) == len(e["mask"]) for e in pushes)
    try:
        p.assemble(0x401000, "FROB `Q1`", wildcards=True)
        raise AssertionError("assembled a typo")
    except ValueError as e:
        assert "doesn't assemble" in str(e), e
    assert p.patch_instruction(0x401010, "MOV EAX,0x2b") == b"\xb8\x2b\x00\x00\x00"
    assert str(p.instructions.at(0x401010)) == "MOV EAX,0x2b" and p.patches[-1].note == "Assembled: MOV EAX,0x2b", p.patches
    p.patches[-1].revert()
    # Copy As: Ghidra's formats as Ghidra writes them; a selection; the formats listed.
    assert p.copy_as("python_bytes", 0x401010) == "b'\\xb8\\x2a\\x00\\x00\\x00'"
    assert p.copy_as("c_array", (0x401010, 0x401015)) == "{ 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3 }"
    assert p.copy_as("address_offset", 0x401012) == "helper + 0x2" and p.copy_as("file_offset", 0x401010) == "1010"
    assert p.copy_as("assembly", (0x401010, 0x401015)) == "MOV EAX,0x2a\nRET\n", p.copy_as("assembly", (0x401010, 0x401015))
    # An offset table, as a ChangeSet: the greeting's bytes read as two words from main.
    table = p.offset_table((0x402000, 0x402003), size=2, base=0x401000)
    assert len(table) == 7, len(table)  # a clear, and two entries' data, reference and primary
    # Export: the original file, as imported here; Intel HEX of a range.
    import os, tempfile
    out = tempfile.mkdtemp()
    notes = p.export(os.path.join(out, "sample.bin"), "original")
    assert notes == [] and os.path.getsize(os.path.join(out, "sample.bin")) > 0x2000
    p.export(os.path.join(out, "helper.hex"), "ihex", (0x401010, 0x401015), record_size=8)
    lines = open(os.path.join(out, "helper.hex")).read().split()
    assert lines[1] == ":06101000B82A000000C3" + "%02X" % ((-(6 + 0x10 + 0x10 + 0xb8 + 0x2a + 0xc3)) & 0xff), lines
    assert {f["id"] for f in gy.export_formats()} >= {"gzf", "original", "raw", "ihex", "srec", "xml", "c"}
    # C: every function decompiled, its prototype in the header beside it.
    notes = p.export(os.path.join(out, "sample.c"), "c", comment_style="cplusplus", types=False)
    c_text = open(os.path.join(out, "sample.c")).read()
    assert notes == [] and c_text.startswith("// sample.c: ") and '#include "sample.h"' in c_text, (notes, c_text[:300])
    assert "// helper at 00401010" in c_text, c_text
    assert "helper(" in open(os.path.join(out, "sample.h")).read()
    # Checksums, as the Checksums panel makes them.
    import zlib, hashlib
    assert p.memory.checksum("crc32", (0x401010, 0x401015)) == "%08x" % zlib.crc32(bytes.fromhex("b82a000000c3"))
    assert p.memory.checksum("sha256", (0x401010, 0x401015)) == hashlib.sha256(bytes.fromhex("b82a000000c3")).hexdigest()
    assert p.memory.checksum("checksum8", (0x401010, 0x401015), ones_complement=True) == "%02x" % (~(0xb8 + 0x2a + 0xc3) & 0xff)
    assert len(p.memory.checksum("md5", source="file")) == 32
    assert {a["id"] for a in gy.checksum_algorithms()} >= {"crc32", "md2", "sha3_256", "blake2b"}
    formats = {f["id"]: f for f in gy.copy_formats()}
    assert formats["bytes"]["ghidra"] and not formats["rust"]["ghidra"] and formats["yara"]["group"] == "Bytes"
    try:
        p.copy_as("nope", 0x401010)
        raise AssertionError("no such format")
    except gy.NotFound:
        pass
    # The AI's tools: a patch in its session's dry run, recorded as the AI's, given back for review.
    from geryon import _tools
    _tools.begin("agent", "AI test", True, program=p)
    done = _tools.call("agent", "patch_bytes", {"address": "00401009", "hex": "90", "note": "keep rbp"})
    assert done.get("result") == "patched 1 byte(s) at 00401009: 5d -> 90", done
    listed = _tools.call("agent", "list_patches", {})["result"]
    mine = [r for r in listed["patches"] if r["recorded"]]
    assert [(r["address"], r["source"], r["note"]) for r in mine] == [("00401009", "ai", "keep rbp")], listed
    assert any(not r["recorded"] and r["address"] == "00401000" for r in listed["patches"]), listed
    assert "already" in _tools.call("agent", "patch_bytes", {"address": "00401009", "hex": "90"})["result"]
    changes = _tools.end("agent")
    assert '"op": "patch"' in changes and '"note": "keep rbp"' in changes, changes
    assert p.memory[0x401009] == 0x5d and len(p.find_patches(unrecorded=False)) == 0
    p.save()
)py"));
}
