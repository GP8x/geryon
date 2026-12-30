// The scripting API's read side, over a small program made for the purpose (script_fixture.hh).
// Each case is Python that asserts what it finds: a failed assertion comes back as the run's
// traceback.

#include <doctest/doctest.h>

#include <cstdlib>
#include <filesystem>
#include <string>

#include "script_fixture.hh"

using namespace geryon;
using geryon::script::Outcome;
using geryon::test::captured;
using geryon::test::runtime;
using geryon::test::sample_project;
using geryon::test::with_project;

namespace {

/// Runs Python against the sample project; true if it ran through. Without a Ghidra install
/// there's no sample, and nothing to check.
bool passes(const char* source) {
  const test::SampleProject* sample = sample_project();
  if (sample == nullptr) return true;
  captured().clear();
  const Outcome o = runtime().run_source(with_project(source, *sample), "api_test.py");
  const std::string err = captured().take_err();
  CHECK(o.error == "");
  CHECK(err == "");
  return o.ok();
}

}  // namespace

TEST_CASE("a project opens in place, and gives its programs by their paths") {
  CHECK(passes(R"py(
import os

proj = gy.open_project({project})
assert (proj.name, proj.closed, proj.read_only, proj.read_only_reason) == ("fixture", False, False, None)
assert os.fspath(proj.path).endswith("fixture.gpr") and os.path.exists(proj.path)
assert repr(proj) == "<Project fixture>"
assert len(proj.programs) == 1 and list(proj.programs) == ["/sample"] and proj.programs.keys() == ["/sample"]
assert "/sample" in proj.programs and "sample" in proj.programs and "/nope" not in proj.programs

p = proj.programs["/sample"]
assert repr(p) == "<Program /sample>" and not p.closed
assert proj.programs["sample"] == p and hash(proj.programs["/sample"]) == hash(p)   # opened once

try:
    proj.programs["/nope"]
    raise AssertionError("no error for a program that isn't there")
except gy.NotFound as e:
    assert isinstance(e, KeyError) and isinstance(e, gy.Error)
    assert str(e) == "no file /nope in the project fixture", str(e)

# Closing the project closes what was opened from it, and gives up its lock.
proj.close()
assert proj.closed and p.closed and repr(proj) == "<Project fixture (closed)>" and repr(p) == "<Program /sample (closed)>"
try:
    list(proj.programs)
    raise AssertionError("no error for a closed project")
except gy.Error as e:
    assert "closed" in str(e)
assert not os.path.exists(os.fspath(proj.path)[:-4] + ".lock")

# The project's directory, with or without its ending, and as a path object.
import pathlib
for spelling in (os.fspath(proj.path)[:-4], os.fspath(proj.path)[:-4] + ".rep", pathlib.Path(proj.path)):
    with gy.open_project(spelling) as again:
        assert again.name == "fixture" and not again.read_only
    assert again.closed

# Asked to read only, it takes no lock.
with gy.open_project({project}, read_only=True) as reading:
    assert reading.read_only and reading.read_only_reason == "it was opened to read"
    assert not os.path.exists(os.fspath(proj.path)[:-4] + ".lock")
    # While one has it for writing, a second gets it to read, and says why.
with gy.open_project({project}) as first:
    with gy.open_project({project}) as second:
        assert not first.read_only and second.read_only and second.read_only_reason, second.read_only_reason
        assert second.programs["/sample"].name == "sample"

try:
    gy.open_project("/nonexistent/place/none.gpr")
    raise AssertionError("no error for a project that isn't there")
except gy.NotFound as e:
    assert "no Ghidra project at /nonexistent/place/none" in str(e), str(e)
)py"));
}

TEST_CASE("a program says what it is, and reads its memory") {
  CHECK(passes(R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    assert (p.name, p.path, p.language, p.compiler) == ("sample", "/sample", "x86:LE:64:default", "gcc")
    assert (p.pointer_size, p.endian) == (8, "little")
    assert p.image_base == 0x401000 and isinstance(p.image_base, gy.Address)

    blocks = p.memory.blocks
    assert [b.name for b in blocks[:2]] == [".text", ".data"]
    text, data = blocks[0], blocks[1]
    assert (text.start, text.end, text.size) == (0x401000, 0x40103f, 64)
    assert (text.read, text.write, text.execute, text.volatile, text.initialized) == (True, False, True, False, True)
    assert (data.read, data.write, data.execute) == (True, True, False)
    assert text.source == "Elf Loader" and "SHT_PROGBITS" in text.comment
    assert repr(text) == "<MemoryBlock .text 00401000-0040103f>"
    assert 0x401000 in text and "helper" in text and 0x402000 not in text
    assert p.memory.block_at(0x402004) == data and p.memory.block_at(0x500000) is None
    assert 0x40103f in p.memory and 0x401040 not in p.memory
    assert len({text, data, p.memory.blocks[0]}) == 2

    # Bytes: a slice up to its end, one byte, a count.
    assert p.memory[0x401000:0x40100b] == bytes.fromhex("554889e5e8070000005dc3")
    assert p.memory["main":"main+4"] == b"\x55\x48\x89\xe5"
    assert p.memory[0x401000] == 0x55 and p.memory["helper"] == 0xb8
    assert p.memory.read(0x401010, 6) == bytes.fromhex("b82a000000c3")
    assert p.memory[0x401000:0x401000] == b""
    assert p.memory.read_u8(0x402008) == 0x44 and p.memory.read_u16(0x402008) == 0x3344
    assert p.memory.read_u32("util::magic") == 0x11223344 and p.memory.read_u64(0x402008) == 0x11223344
    assert p.memory.read_cstring("greeting") == "hello"
    assert p.memory.read_cstring(0x402000, max_length=3) == "hel"

    for bad in (lambda: p.memory[0x40103e:0x401042], lambda: p.memory.read(0x500000, 1), lambda: p.memory[0x500000],
                lambda: p.memory.read_u32(0x40201e), lambda: p.memory.read_cstring(0x500000)):
        try:
            bad()
            raise AssertionError("no error for memory that isn't there")
        except gy.NotFound as e:
            assert "isn't initialized memory" in str(e), str(e)
    try:
        p.memory[0x401000:0x401010:2]
        raise AssertionError("a step was taken")
    except ValueError:
        pass
    try:
        p.memory[0x401010:0x401000]
        raise AssertionError("a slice ran backwards")
    except ValueError:
        pass
)py"));
}

TEST_CASE("an address works as a number, and anything address-like names one") {
  CHECK(passes(R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    a = p.address(0x401000)
    assert isinstance(a, gy.Address) and type(a).__module__ == "geryon"
    assert (str(a), repr(a), a.offset, a.space) == ("00401000", "Address('00401000')", 0x401000, "ram")
    assert (int(a), hex(a), f"{a:#x}", f"{a}", f"{a:08X}") == (0x401000, "0x401000", "0x401000", "00401000", "00401000")
    assert bytes(range(8))[p.address(2):p.address(4)] == b"\x02\x03"   # an index where one is wanted

    # Arithmetic keeps addresses addresses; the difference of two is a number.
    b = a + 0x10
    assert isinstance(b, gy.Address) and b == 0x401010 and 0x10 + a == b and b - 0x10 == a and b - a == 16 and a - b == -16
    assert isinstance(b - a, int) and not isinstance(b - a, gy.Address)
    try:
        a + (1 << 62) + (1 << 62) + (1 << 62) + (1 << 62)
        raise AssertionError("an address left its space")
    except OverflowError:
        pass

    # Equal to its offset in the default space, and it hashes as one, so either finds the other.
    assert a == 0x401000 and 0x401000 == a and a != 0x401001 and a == p.address("main") and a != b
    assert a < b and a <= a and b > a and b >= 0x401010 and a < 0x401001 and not (a > 0x401000)
    assert {a: "x"}[0x401000] == "x" and 0x401000 in {a} and a in {0x401000} and len({a, p.address(0x401000), 0x401000}) == 1
    assert sorted([b, a]) == [a, b] and max(a, b) is b
    assert a != "00401000" and a != None and not (a == None) and a not in [None, "x"]

    # Another space's address isn't its offset.
    other = p.memory.blocks[2].start
    assert other.space == ".shstrtab" and other.offset == 0 and str(other) == ".shstrtab::00000000"
    assert other != 0 and other != p.address(0) and hash(other) != hash(0) and other + 1 == p.memory.blocks[2].start + 1
    try:
        other - a
        raise AssertionError("addresses of different spaces were subtracted")
    except ValueError:
        pass

    # Address-like: a number, text as Ghidra writes addresses, a name, a name and an offset, an object.
    main = p.functions["main"]
    for like in (0x401000, "0x401000", "401000", "00401000", "ram:00401000", "main", " main ", main, main.address,
                 p.symbols["main"], "main+0", "helper-0x10", "0x401010-16", "main + 0x0"):
        assert p.address(like) == 0x401000, like
    assert p.address("main+4") == 0x401004 and p.address("main+0x20") == 0x401020 and p.address("helper - 2") == 0x40100e
    assert p.address("util::magic") == 0x402008 and p.address("magic") == 0x402008 and p.address("greeting+1") == 0x402001
    assert p.address(0x7fff_0000_0000) == 0x7fff_0000_0000      # needn't be in memory

    for nothing in ("no_such_name", "no_such_name+4", "main+nonsense", "util::nope"):
        try:
            p.address(nothing)
            raise AssertionError(f"{nothing} named something")
        except gy.NotFound as e:
            assert "isn't an address" in str(e), str(e)
    try:
        p.address("dup")
        raise AssertionError("an ambiguous name named one place")
    except gy.Conflict as e:
        assert str(e) == "2 symbols are named dup, at 00401010, 00402008: give its full name or its address", str(e)
    for wrong, error in ((-1, ValueError), (1 << 64, ValueError), ("", ValueError), (1.5, TypeError), (None, TypeError), ([], TypeError)):
        try:
            p.address(wrong)
            raise AssertionError(f"{wrong!r} was taken for an address")
        except error:
            pass

    # Ranges and sets.
    body = main.body
    assert isinstance(body, gy.AddressSet) and len(body) == 11 and bool(body) and (body.min, body.max) == (0x401000, 0x40100a)
    assert 0x401004 in body and "main+10" in body and 0x40100b not in body and main in body
    r, = body.ranges
    assert isinstance(r, gy.AddressRange) and (r.first, r.last, r.size) == (0x401000, 0x40100a, 11) and 0x401005 in r and 0x40100b not in r
    assert repr(r) == "AddressRange('00401000', '0040100a')" and repr(body) == "AddressSet(00401000-0040100a)"
    assert [x for x in body] == [r] and body == main.body and body != p.functions["helper"].body and len({r, body.ranges[0]}) == 1
)py"));
}

TEST_CASE("functions: by name, by address, in order") {
  CHECK(passes(R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    fns = p.functions
    assert len(fns) == 2 and [f.name for f in fns] == ["main", "helper"] and [f.address for f in fns] == [0x401000, 0x401010]

    main = fns["main"]
    assert isinstance(main, gy.Function) and repr(main) == "<Function main @ 00401000>"
    assert (main.name, main.full_name, main.namespace, main.address) == ("main", "main", "", 0x401000)
    assert main.signature == "undefined main()" and main.size == 11 and main.calling_convention == "unknown"
    assert (main.is_external, main.is_thunk, main.thunked, main.noreturn, main.varargs, main.inline) == (False, False, None, False, False, False)
    assert main.tags == ["START"] and fns["helper"].tags == []
    # Nothing has said what it takes or gives yet: no parameters, and a return nobody typed.
    r = main.returns
    assert isinstance(r, gy.Variable) and repr(r) == "<Variable return undefined <RETURN>>"
    assert (r.name, r.type, r.kind, r.ordinal, r.storage, r.size, r.source) == ("<RETURN>", "undefined", "return", -1, "<UNASSIGNED>", 0, None), \
        (r.name, r.type, r.kind, r.ordinal, r.storage, r.size, r.source)
    assert main.params == [] and main.locals == []
    assert fns["helper"].body.ranges[0].last == 0x401015

    # The same function is the same object's equal, however it was reached.
    assert fns.at(0x401000) == main and fns.at("main") == main and fns.at(0x401001) is None
    assert fns.containing(0x401004) == main and fns.containing("main+10") == main and fns.containing(0x40100b) is None
    assert fns.containing("helper+1").name == "helper"
    assert fns.get("main") == main and fns.get("nope") is None and fns.get("nope", 7) == 7
    assert fns.named("main") == [main] and fns.named("nope") == []
    assert "main" in fns and main in fns and "nope" not in fns and 3 not in fns
    assert len({main, fns["main"], fns["helper"]}) == 2 and main != fns["helper"] and main != "main"

    try:
        fns["nope"]
        raise AssertionError("no error for a function that isn't there")
    except KeyError as e:
        assert isinstance(e, gy.NotFound) and str(e) == "no function is named nope", str(e)
)py"));
}

TEST_CASE("symbols: stored ones, by name and full name, and at an address") {
  CHECK(passes(R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    syms = p.symbols
    assert len(syms) == 7
    assert [(s.full_name, s.type) for s in syms] == [("main", "Function"), ("helper", "Function"), ("greeting", "Label"),
                                                     ("util", "Namespace"), ("util::magic", "Label"), ("dup", "Label"), ("dup", "Label")]

    magic = syms["util::magic"]
    assert isinstance(magic, gy.Symbol) and repr(magic) == "<Symbol util::magic @ 00402008 (Label)>"
    assert (magic.name, magic.full_name, magic.namespace, magic.address, magic.type, magic.source) == \
        ("magic", "util::magic", "util", 0x402008, "Label", "USER_DEFINED")
    assert magic.is_primary and not magic.is_external
    assert syms["magic"] == magic and syms.get("magic") == magic and syms.get("nope") is None and syms.get("nope", 1) == 1

    util = syms["util"]
    assert (util.type, util.address, util.namespace) == ("Namespace", None, "") and repr(util) == "<Symbol util (Namespace)>"
    assert syms["main"].type == "Function" and syms["main"].address == p.functions["main"].address

    # Two labels share a name: the name alone is ambiguous, and named() gives both, by address.
    try:
        syms["dup"]
        raise AssertionError("an ambiguous name gave one symbol")
    except gy.Conflict as e:
        assert str(e).startswith("2 symbols are named dup"), str(e)
    both = syms.named("dup")
    assert [s.address for s in both] == [0x401010, 0x402008] and not both[0].is_primary and both[0] != both[1]

    # At an address, the primary one first.
    assert [s.name for s in syms.at(0x401010)] == ["helper", "dup"] and [s.full_name for s in syms.at("util::magic")] == ["util::magic", "dup"]
    assert syms.at(0x401001) == []
    assert "greeting" in syms and magic in syms and "nope" not in syms and len({magic, syms["magic"]}) == 1

    try:
        syms["nope"]
        raise AssertionError("no error for a symbol that isn't there")
    except gy.NotFound as e:
        assert str(e) == "no symbol is named nope", str(e)
)py"));
}

TEST_CASE("what's held of a closed program says so, and its addresses still read") {
  CHECK(passes(R"py(
proj = gy.open_project({project})
p = proj.programs["/sample"]
main, sym, block, a, body = p.functions["main"], p.symbols["greeting"], p.memory.blocks[0], p.address("helper"), p.functions["main"].body
p.close()
assert p.closed and not proj.closed

for use in (lambda: main.name, lambda: sym.address, lambda: block.name, lambda: len(p.functions), lambda: list(p.symbols),
            lambda: p.memory[0x401000], lambda: p.address("main"), lambda: 0x401000 in body, lambda: p.functions["main"]):
    try:
        use()
        raise AssertionError("a closed program answered")
    except gy.Error as e:
        assert str(e) == "the program /sample is closed", str(e)

# What was read out stays good: addresses are values.
assert (str(a), int(a), a + 1 == 0x401011, len(body), body.min == 0x401000) == ("00401010", 0x401010, True, 11, True)
assert repr(main) == "<Function (gone)>" and repr(sym) == "<Symbol (gone)>" and p.name == "sample"

# Opened again, it's a program anew; the old handles stay closed.
again = proj.programs["/sample"]
assert not again.closed and again != p and again.functions["main"].name == "main" and p.closed
proj.close()
)py"));
}

TEST_CASE("the package's names are the package's") {
  CHECK(passes(R"py(
import geryon
for name in geryon.__all__:
    thing = getattr(geryon, name)
    if isinstance(thing, type):
        assert thing.__module__ == "geryon", (name, thing.__module__)
    if isinstance(thing, type) or callable(thing):
        assert thing.__doc__ and len(thing.__doc__.strip()) > 10, name
assert issubclass(gy.NotFound, gy.Error) and issubclass(gy.NotFound, KeyError) and issubclass(gy.Conflict, gy.Error)
assert issubclass(gy.ReadOnly, gy.Error) and issubclass(gy.DecompileError, gy.Error)
assert str(gy.NotFound("plain words")) == "plain words"
)py"));
}

TEST_CASE("instructions and their operands") {
  CHECK(passes(R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    insns = p.instructions
    assert len(insns) == 7
    assert [str(i) for i in insns] == ["PUSH RBP", "MOV RBP,RSP", "CALL helper", "POP RBP", "RET", "MOV EAX,offset greeting", "RET"]
    it = iter(insns)
    assert next(it).address == 0x401000 and iter(it) is it and next(it).address == 0x401001

    call = insns.at("main+4")
    assert isinstance(call, gy.Instruction) and repr(call) == "<Instruction 00401004 CALL helper>"
    assert (call.address, call.length, call.bytes, call.mnemonic, call.text) == (0x401004, 5, bytes.fromhex("e807000000"), "CALL", "CALL helper")
    assert (call.flow_type, call.fall_through, call.flows, call.comment) == ("UNCONDITIONAL_CALL", 0x401009, [0x401010], "calls the helper")
    assert call.function == p.functions["main"] and p.address(call) == 0x401004 and call in p.functions["main"].body
    op, = call.operands
    assert isinstance(op, gy.Operand) and repr(op) == "<Operand 0: 0x00401010>"
    assert (op.index, op.text, str(op), op.register, op.value, op.address) == (0, "0x00401010", "0x00401010", None, None, 0x401010)

    mov = insns.at(0x401001)
    assert [(o.index, o.text, o.register, o.value, o.address) for o in mov.operands] == [(0, "RBP", "RBP", None, None), (1, "RSP", "RSP", None, None)]
    load = insns.at("helper")
    assert [(o.text, o.register, o.value) for o in load.operands] == [("EAX", "EAX", None), ("0x2a", None, 42)]   # the register as shown
    ret = insns.at(0x40100a)
    assert (ret.flow_type, ret.fall_through, ret.flows, ret.refs, ret.operands, ret.comment) == ("TERMINATOR", None, [], [], [], None)

    assert call.next == insns.at(0x401009) and call.previous == mov and insns.at("main").previous is None and insns.at(0x401015).next is None
    assert insns.at(0x401006) is None and insns.containing(0x401006) == call and insns.containing(0x40100c) is None
    assert [i.address for i in insns(mnemonic="ret")] == [0x40100a, 0x401015] and list(insns(mnemonic="NOP")) == []
    assert [i.address for i in p.functions["main"].instructions] == [0x401000, 0x401001, 0x401004, 0x401009, 0x40100a]
    assert [str(i) for i in p.functions["helper"].instructions] == ["MOV EAX,offset greeting", "RET"]
    assert len({call, insns.at(0x401004), mov}) == 2 and call != mov and call != 0x401004

    p.close()
    try:
        call.mnemonic
        raise AssertionError("a closed program's instruction answered")
    except gy.Error as e:
        assert "closed" in str(e)
    assert repr(call) == "<Instruction (gone)>"
)py"));
}

TEST_CASE("defined data and strings") {
  CHECK(passes(R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    data = p.data
    assert len(data) == 8 and [d.address for d in data][:2] == [0x402000, 0x402008]

    hello = data.at("greeting")
    assert isinstance(hello, gy.Data) and repr(hello) == "<Data 00402000 string>"
    assert (hello.address, hello.length, hello.type, hello.type_path, hello.text) == (0x402000, 6, "string", "/string", '"hello"')
    assert (hello.is_string, hello.string, hello.pointer, hello.bytes) == (True, "hello", None, b"hello\0")
    magic = data.at("util::magic")
    assert (magic.type, magic.length, magic.text, magic.is_string, magic.string, magic.pointer, magic.bytes) == \
        ("dword", 4, "11223344h", False, None, None, bytes.fromhex("44332211"))
    assert data.containing(0x402002) == hello and data.at(0x402002) is None and data.containing(0x402010) is None and data.at(0x401000) is None
    assert p.address(hello) == 0x402000 and len({hello, data.at(0x402000), magic}) == 2

    # The loader's own markup is data too: the ELF header's structures, the section names.
    header, = [d for d in data if d.type == "Elf64_Ehdr"]
    assert header.address.space == "_elfHeader" and header.length == 64 and header.type_path == "/ELF/Elf64_Ehdr" and not header.is_string
    assert [s.string for s in p.strings] == ["hello", ".text", ".data", ".shstrtab"] and all(s.is_string for s in p.strings)
    assert p.functions["helper"].strings == [hello] and p.functions["main"].strings == []
)py"));
}

TEST_CASE("references, and who calls whom") {
  CHECK(passes(R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    main, helper = p.functions["main"], p.functions["helper"]

    site, = helper.call_sites
    assert isinstance(site, gy.Reference) and repr(site) == "<Reference 00401004 -> 00401010 UNCONDITIONAL_CALL>"
    assert (site.from_, site.address, site.to, site.type, site.operand, site.is_primary, site.source) == \
        (0x401004, 0x401004, 0x401010, "UNCONDITIONAL_CALL", 0, True, "DEFAULT")
    assert (site.is_call, site.is_jump, site.is_flow, site.is_data, site.is_read, site.is_write) == (True, False, True, False, False, False)
    assert site.caller == main and site.function == main and p.address(site) == 0x401004      # a reference is address-like
    assert helper.callers == [main] and main.callees == [helper] and main.callers == [] and helper.callees == [] and main.call_sites == []
    assert helper.xrefs == [site] and p.refs.to("helper") == [site] and p.refs.from_("main+4") == [site] and p.refs.from_("main") == []
    assert p.instructions.at("main+4").refs == [site]

    data_ref, = p.refs.from_("helper")
    assert (data_ref.to, data_ref.type, data_ref.operand, data_ref.source) == (0x402000, "DATA", 1, "USER_DEFINED")
    assert (data_ref.is_data, data_ref.is_call, data_ref.is_flow, data_ref.caller) == (True, False, False, helper)
    to_greeting = p.refs.to("greeting")
    assert data_ref in to_greeting and len(to_greeting) == 3 and [r.caller for r in to_greeting].count(None) == 2
    # What the loader's markup refers to: the entry point, from the ELF header's structures.
    assert [r.from_.space for r in main.xrefs] == ["_elfProgramHeaders", "_elfSectionHeaders", "_elfHeader"] and all(r.is_data for r in main.xrefs)
    assert p.refs.to(0x401001) == [] and p.entry_points == [0x401000]
    assert len({site, helper.call_sites[0], data_ref}) == 2 and site != data_ref and site != "x"
)py"));
}

TEST_CASE("comments and bookmarks") {
  CHECK(passes(R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    main, helper = p.functions["main"], p.functions["helper"]
    assert (main.comment, main.repeatable_comment, helper.comment, helper.repeatable_comment) == ("Where it all starts.", None, None, "gives 42")

    c = p.comments
    assert c.get("main+4") == "calls the helper" and c.get("main+4", kind="EOL") == "calls the helper" and c.get("main+4", kind="pre") is None
    assert c.get(main, kind="plate") == "Where it all starts." and c.get(0x401001) is None
    assert c.at("main+4") == {"eol": "calls the helper"} and c.at("helper") == {"repeatable": "gives 42"} and c.at(0x401001) == {}
    assert [(x.address, x.kind, x.text) for x in c if x.address.space == "ram"] == \
        [(0x401000, "plate", "Where it all starts."), (0x401004, "eol", "calls the helper"), (0x401010, "repeatable", "gives 42")]
    assert len(c) == len(list(c)) and len(c) > 3 and isinstance(list(c)[0], gy.Comment) and repr(list(c)[0]) == "<Comment plate @ 00401000>"
    try:
        c.get("main", kind="margin")
        raise AssertionError("a kind that isn't one was taken")
    except ValueError as e:
        assert "kind" in str(e)

    b, = p.bookmarks
    assert isinstance(b, gy.Bookmark) and repr(b) == "<Bookmark Note @ 00401000>"
    assert (b.address, b.type, b.category, b.comment) == (0x401000, "Note", "test", "where it starts")
    assert len(p.bookmarks) == 1 and [x.comment for x in p.bookmarks.at("main")] == ["where it starts"] and p.bookmarks.at("helper") == []
)py"));
}

TEST_CASE("a function decompiles to C, with its tokens and variables") {
  CHECK(passes(R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    main, helper = p.functions["main"], p.functions["helper"]

    d = helper.decompile()
    assert isinstance(d, gy.Decompiled) and repr(d) == "<Decompiled helper>" and d.ok and d.error is None and d.function == helper
    assert d.c == "\nundefined8 helper(void)\n\n{\n  return 0x2a;\n}\n\n" and str(d) == d.c, repr(d.c)
    assert d.lines == ["", "undefined8 helper(void)", "", "{", "  return 0x2a;", "}", ""] and d.variables == []
    tokens = [t for t in d.tokens if t.text.strip()]
    assert [(t.line, t.kind, t.text) for t in tokens] == \
        [(1, "type", "undefined8"), (1, "function", "helper"), (1, "syntax", "("), (1, "syntax", "void"), (1, "syntax", ")"), (3, "syntax", "{"),
         (4, "op", "return"), (4, "variable", "0x2a"), (4, "syntax", ";"), (5, "syntax", "}")], [(t.line, t.kind, t.text) for t in tokens]
    ret, value = tokens[6], tokens[7]
    assert isinstance(ret, gy.Token) and repr(ret) == "<Token op 'return'>" and str(ret) == "return"
    assert ret.address == 0x401015 and value.address == 0x401010 and value.variable is None      # the C goes back to its instructions

    # The comments on the code are in the C, and the call is where the CALL is.
    m = main.decompile(timeout=30)
    assert "/* Where it all starts. */" in m.c and "/* calls the helper */" in m.c and "  helper();\n" in m.c, m.c
    call, = [t for t in m.tokens if t.kind == "function" and t.text == "helper"]
    assert call.address == 0x401004 and p.instructions.at(call.address).mnemonic == "CALL"

    # Many at once: each as it finishes, in whatever order.
    assert sorted((x.function.name, x.ok, x.error) for x in p.decompile_many()) == [("helper", True, None), ("main", True, None)]
    only, = p.decompile_many([helper])
    assert only.function == helper and only.c == d.c
    assert list(p.decompile_many([])) == []
    walk = p.decompile_many(timeout=30)
    assert iter(walk) is walk and next(walk).ok
    del walk                                                # what's left of it is taken back

    for wrong in (lambda: helper.decompile(timeout=0), lambda: p.decompile_many(timeout=-1)):
        try:
            wrong()
            raise AssertionError("a timeout of nothing was taken")
        except ValueError:
            pass
    try:
        list(p.decompile_many(["helper"]))
        raise AssertionError("a name was taken for a function")
    except TypeError:
        pass

    p.close()
    try:
        helper.decompile()
        raise AssertionError("a closed program decompiled")
    except gy.Error as e:
        assert "closed" in str(e)
    assert d.c.startswith("\nundefined8 helper") and repr(d) == "<Decompiled ?>"     # what was read stays read
)py"));
}

TEST_CASE("an instruction's raw p-code") {
  CHECK(passes(R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    load = p.instructions.at("helper")
    op, = load.pcode
    assert isinstance(op, gy.PcodeOp) and repr(op) == "<PcodeOp 00401010 RAX = COPY 42:8>" and str(op) == op.text == "RAX = COPY 42:8"
    assert (op.address, op.opcode) == (0x401010, "COPY")
    out, (value,) = op.output, op.inputs
    assert isinstance(out, gy.Varnode) and (out.space, out.offset, out.size, out.register, out.address) == ("register", 0, 8, "RAX", None)
    assert (out.is_register, out.is_constant, out.is_unique) == (True, False, False) and str(out) == "(register, 0x0, 8)" and repr(out) == "<Varnode (register, 0x0, 8)>"
    assert (value.space, value.offset, value.size, value.is_constant, value.register) == ("const", 42, 8, True, None)
    assert out == load.pcode[0].output and out != value and len({out, load.pcode[0].output, value}) == 2

    push = p.instructions.at("main")
    assert [str(o) for o in push.pcode] == ["$U4f900:8 = COPY RBP", "RSP = INT_SUB RSP, 8:8", "STORE ram(RSP), $U4f900:8"]
    assert [o.opcode for o in push.pcode] == ["COPY", "INT_SUB", "STORE"] and push.pcode[2].output is None and push.pcode[0].output.is_unique
    call = p.instructions.at("main+4")
    assert [o.opcode for o in call.pcode] == ["INT_SUB", "STORE", "CALL"]
    target = call.pcode[2].inputs[0]
    assert (target.space, target.address, target.register) == ("ram", 0x401010, None)
    assert [str(o) for o in call.pcode_variant("sleigh")] == [str(o) for o in call.pcode] == [str(o) for o in call.pcode_variant("overrides")]
    try:
        call.pcode_variant("guesswork")
        raise AssertionError("a variant that isn't one was taken")
    except ValueError as e:
        assert "sleigh" in str(e)
)py"));
}

TEST_CASE("a function's high p-code: blocks, ops, and varnodes with what writes and reads them") {
  CHECK(passes(R"py(
import json

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    main, helper = p.functions["main"], p.functions["helper"]

    hp = helper.high_pcode()
    assert isinstance(hp, gy.HighPcode) and hp.style == "decompile" and hp.function == helper
    assert repr(hp).startswith("<HighPcode decompile: 1 blocks, ") and str(hp) == hp.text and "RETURN" in hp.text, hp.text
    block, = hp.blocks
    assert isinstance(block, gy.HighBlock) and block.index == 0 and block.predecessors == [] and block.successors == []
    assert block.ops == hp.ops and 0x401010 in block.body and repr(block) == f"<HighBlock 0: {len(hp.ops)} ops>"

    # It returns 0x2a: a RETURN whose value is written by a COPY of the constant.
    ret = hp.ops[-1]
    assert isinstance(ret, gy.HighOp) and (ret.opcode, ret.address, ret.output, ret.block) == ("RETURN", 0x401015, None, block)
    value = ret.inputs[-1]
    assert isinstance(value, gy.HighVarnode) and value.size == 8 and value.uses == [ret] and not value.is_input
    copy = value.defn
    assert copy.opcode == "COPY" and copy.address == 0x401010 and copy.output == value and copy in hp.ops
    constant, = copy.inputs
    assert (constant.is_constant, constant.offset, constant.space, constant.defn, constant.register, constant.address) == (True, 0x2a, "const", None, None, None)
    assert value.register == "RAX" and value.space == "register" and value.text and str(value) == value.text
    assert str(copy) == copy.text and "COPY" in copy.text and repr(copy) == f"<HighOp {copy.text}>" and repr(value) == f"<HighVarnode {value.text}>"
    assert all(v in hp.varnodes for v in (value, constant)) and len({copy, hp.ops[hp.ops.index(copy)], ret}) == 2
    assert isinstance(ret.seq, int) and copy != ret and copy != value and value != constant

    # As data, for a model or a tool.
    data = json.loads(hp.to_json())
    assert isinstance(data, dict) and data

    # main calls helper: a CALL op at the CALL instruction, whose first input is where it goes.
    hm = main.high_pcode(style="normalize", timeout=30)
    assert hm.style == "normalize" and hm.function == main
    call, = [op for op in hm.ops if op.opcode == "CALL"]
    assert call.address == 0x401004 and call.inputs[0].address == 0x401010 and call.block.index == 0
    # The styles are pipelines of their own: SSA alone keeps what the others simplify away.
    first = main.high_pcode(style="firstpass")
    assert first.style == "firstpass" and len(first.ops) >= len(hm.ops) and any(v.register == "RSP" for v in first.varnodes)
    assert any(v.is_input for v in first.varnodes)

    try:
        main.high_pcode(style="guesswork")
        raise AssertionError("a style that isn't one was taken")
    except ValueError as e:
        assert "firstpass" in str(e)
    try:
        main.high_pcode(timeout=0)
        raise AssertionError("a timeout of nothing was taken")
    except ValueError:
        pass

    # What was read stays read once the program closes: the tree is the decompiler's.
    p.close()
    assert ret.opcode == "RETURN" and value.defn == copy and constant.offset == 0x2a and len(hp.blocks) == 1
)py"));
}

TEST_CASE("a function's high p-code as Ghidra's p-code graphs, with Geryon's additions, as gy.graph.Graph objects") {
  CHECK(passes(R"py(
from geryon import graph

with gy.open_project({project}) as proj:
    p = proj.programs["/sample"]
    main = p.functions["main"]
    hp = main.high_pcode()

    # Graph Control Flow: a vertex per block, its Code the ops; focused at a location.
    cfg = hp.control_flow_graph(main)
    assert isinstance(cfg, graph.Graph) and cfg.type == "Pcode" and cfg.name == "AST Control Flow for main"
    assert len(cfg.vertices) == len(hp.blocks) and cfg.vertices[0]["VertexType"] == "Entry" and "CALL" in cfg.vertices[0]["Code"]
    # Graph Data Flow: ops and varnodes, the edges' slots; Ghidra's exactly without the additions.
    dfg = hp.data_flow_graph()
    assert dfg.type == "AST Graph" and dfg.name == "AST Data Flow Graph For main"
    ops = [v for v in dfg.vertices if v["VertexType"] == "Op"]
    assert len(ops) == len(hp.ops) and ops[0].id.startswith("ram:")
    slots = {e["Slot"] for e in dfg.edges if "Slot" in e.attributes}
    assert "0" in slots and all(s == "out" or s.replace(",", "").isdigit() for s in slots), slots
    plain = hp.data_flow_graph(slots=False, variables=False)
    assert all("Slot" not in e.attributes for e in plain.edges) and all("Label" not in v.attributes for v in plain.vertices)
    # The scripts' Combined and Selected graphs.
    combined = hp.combined_graph()
    assert any(e.type == "Within Block" for e in combined.edges)
    call, = [op for op in hp.ops if op.opcode == "CALL"]
    selected = hp.selected_graph(call.address)
    assert [v.name for v in selected.vertices if v["VertexType"] == "Op"] == [op.opcode for op in hp.ops if op.address == call.address]
    # A slice graph from a varnode.
    ret = hp.ops[-1]
    back = hp.slice_graph(ret.inputs[-1], forward=False)
    assert back.name.startswith("Backward Slice of ") and 0 < len(back.vertices) <= len(dfg.vertices)
    try:
        p.functions["helper"].high_pcode().slice_graph(ret.inputs[-1])
        raise AssertionError("another tree's varnode was taken")
    except ValueError:
        pass
)py"));
}

TEST_CASE("p.jni.methods(): a library's native methods, as the JNI Natives analyzer finds them") {
  const auto& ghidra = test::real_ghidra();
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path library = corpus / "bin/jni/x86_64-linux-gnu/O2s/libnatives.so";
  if (!ghidra || ghidra->profile == nullptr || !std::filesystem::exists(library)) return;
  auto languages = lang::LanguageRegistry::scan(ghidra->root / "Ghidra" / "Processors");
  auto opinion_files = lang::read_opinions(ghidra->root / "Ghidra");
  REQUIRE(languages);
  REQUIRE(opinion_files);
  const lang::OpinionService opinions = lang::OpinionService::build(*opinion_files, *languages);
  test::SampleProject made;
  auto project = project::Project::create({made.dir.path(), "jni"});
  REQUIRE(project);
  made.gpr = made.dir.path() / "jni.gpr";
  const importer::Importer importer(*languages, opinions, *ghidra->profile);
  importer::ImportRequest request;
  request.file = library;
  auto imported = importer.import(**project, request);
  REQUIRE(imported);
  project->reset();
  captured().clear();
  const Outcome o = runtime().run_source(with_project(R"py(
with gy.open_project({project}) as proj:
    p = proj.programs["/libnatives.so"]
    p.analyze()
    ms = p.jni.methods()
    assert all(isinstance(m, gy.JniMethod) for m in ms) and len(ms) == 9, ms
    by = {}
    for m in ms:
        by.setdefault(m.method, []).append(m)
    add, = by["add"]
    assert (add.class_name, add.java_name, add.found, add.symbol, add.descriptor, add.is_static, add.table) == \
        ("corpus.Natives", "corpus.Natives.add(…)", "export", "Java_corpus_Natives_add", None, None, None), add
    assert p.functions.at(add.function).name == "Java_corpus_Natives_add"
    assert sorted((m.arguments, m.found, m.java_name) for m in by["scale"]) == \
        [("D[I", "overload", "corpus.Natives.scale(double, int[])"), ("J", "overload", "corpus.Natives.scale(long)")]
    registered, = by["registered"]
    assert (registered.class_name, registered.found, registered.descriptor, registered.symbol) == \
        (None, "RegisterNatives", "(Ljava/lang/Object;Ljava/lang/String;)Z", None), registered
    assert registered.java_name == "registered(java.lang.Object, java.lang.String)"
    assert registered.table == by["reset"][0].table and p.functions.at(registered.function).name == "registered"
    assert repr(add).startswith("<gy.JniMethod corpus.Natives.add(…) at ")
    p.save()
)py", made), "jni_test.py");
  const std::string err = captured().take_err();
  CHECK(o.error == "");
  CHECK(err == "");
}
