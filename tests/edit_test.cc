#include <doctest/doctest.h>

#include "geryon/edit/overwrite.hh"

#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/stack_frame.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"

#include "small_program.hh"
#include "test_support.hh"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <limits>
#include <string>
#include <vector>

#include "comment_history.hh"
#include "cparser/model.hh"

namespace edit = geryon::edit;
using geryon::edit::detail::CommentDiff;
using geryon::edit::detail::line_diffs;

namespace {

/// What a reader of the history does with the entries (StringDiffUtils.applyDiffs).
std::string apply_diffs(const std::string& to, const std::vector<CommentDiff>& diffs) {
  if (diffs.empty()) return to;
  if (diffs.front().start < 0) return diffs.front().text;
  std::string out;
  std::size_t at = 0;
  for (const CommentDiff& d : diffs) {
    const auto start = static_cast<std::size_t>(d.start);
    out += to.substr(at, start - at);
    at = start;
    if (d.has_text) out += d.text;
    if (d.end >= 0) at = static_cast<std::size_t>(d.end);
  }
  return out + to.substr(at);
}

std::string lines(const std::vector<std::string>& each) {
  std::string out;
  for (const std::string& line : each) out += line + "\n";
  return out;
}

}  // namespace

TEST_CASE("short comments are kept whole in their history") {
  const auto diffs = line_diffs("after", "before");
  REQUIRE(diffs.size() == 1);
  CHECK(diffs[0].start == -1);
  CHECK(diffs[0].end == -1);
  CHECK(diffs[0].text == "before");
}

TEST_CASE("long comments keep what changed, a line at a time") {
  const std::string padding(60, 'x');
  const std::vector<std::string> before = {"one " + padding, "two " + padding, "three " + padding, "four " + padding};
  SUBCASE("a line changed") {
    std::vector<std::string> after = before;
    after[1] = "TWO " + padding;
    const auto diffs = line_diffs(lines(after), lines(before));
    CHECK(apply_diffs(lines(after), diffs) == lines(before));
    CHECK(diffs.size() < 4);
    CHECK(diffs.front().start >= 0);
  }
  SUBCASE("a line added") {
    std::vector<std::string> after = before;
    after.insert(after.begin() + 2, "new " + padding);
    CHECK(apply_diffs(lines(after), line_diffs(lines(after), lines(before))) == lines(before));
  }
  SUBCASE("a line removed") {
    std::vector<std::string> after = before;
    after.erase(after.begin());
    CHECK(apply_diffs(lines(after), line_diffs(lines(after), lines(before))) == lines(before));
  }
}

TEST_CASE("the overwrite policy's rows") {
  edit::OverwritePolicy policy;
  CHECK(policy.analysis.allows(edit::ItemState::Analysis));
  CHECK_FALSE(policy.analysis.allows(edit::ItemState::Imported));
  CHECK(policy.debug_info.allows(edit::ItemState::Imported));
  CHECK(policy.debug_info.allows(edit::ItemState::AiUnreviewed));
  CHECK_FALSE(policy.debug_info.allows(edit::ItemState::Human));
  CHECK(&policy.row(edit::OverwriteWriter::Analysis, "Stack") == &policy.analysis);
  CHECK(edit::parse_analyzer_row("Stack: imported, human", policy));
  const edit::OverwriteRow& own = policy.row(edit::OverwriteWriter::Analysis, "Stack");
  CHECK(own.allows(edit::ItemState::Human));
  CHECK_FALSE(own.allows(edit::ItemState::Analysis));
  CHECK_FALSE(edit::parse_analyzer_row("Stack: nobody", policy));
  CHECK_FALSE(edit::parse_analyzer_row("no colon", policy));
}

TEST_CASE("what's been replaced reads back") {
  geryon::test::TempDir d;
  const auto file = d.path() / "sub" / "values.jsonl";
  edit::Overwritten one;
  one.kind = "name";
  one.address_text = "00101000";
  one.before = "_Z1fv";
  one.after = "f";
  one.before_source = 3;
  one.by = "Demangler GNU";
  one.state = "imported";
  REQUIRE(edit::append_overwritten(file, {one}));
  REQUIRE(edit::append_overwritten(file, {one}));
  auto read = edit::read_overwritten(file);
  REQUIRE(read);
  REQUIRE(read->size() == 2);
  CHECK((*read)[1].before == "_Z1fv");
  CHECK((*read)[1].by == "Demangler GNU");
}

TEST_CASE("names compare without .conflict as DataTypeUtilities.equalsIgnoreConflict does") {
  using geryon::edit::cparser::equals_ignore_conflict;
  CHECK(equals_ignore_conflict("/T.conflict", "/T"));
  // The pointer and array decorations come off first, and go back on.
  CHECK(equals_ignore_conflict("/T.conflict *", "/T *"));
  CHECK(equals_ignore_conflict("/T.conflict2 * *", "/T * *"));
  CHECK(equals_ignore_conflict("/T.conflict[2][3]", "/T[2][3]"));
  CHECK(equals_ignore_conflict("/T.conflict *32", "/T *32"));
  CHECK_FALSE(equals_ignore_conflict("/T.conflict *", "/T"));
  CHECK_FALSE(equals_ignore_conflict("/T.conflict *", "/U *"));
}

TEST_CASE("an archive's types are edited as a program's are, and saved as a .gdt") {
  using namespace geryon;
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "mine", edit::ArchiveKind::File, profile);
  REQUIRE_MESSAGE(editor, (editor ? "" : editor.error().message));
  edit::Editor& e = **editor;
  CHECK(e.is_archive());
  CHECK(e.manager_name() == "mine");
  CHECK(e.manager_kind() == edit::ArchiveKind::File);
  std::int64_t made = 0;
  REQUIRE(e.step("Make types", [&]() -> Result<void> {
    auto integer = e.parse_type("int");
    if (!integer) return std::unexpected(integer.error());
    edit::TypeDefinition point;
    point.category = {"geometry"};
    point.name = "point";
    point.members = {{*integer, 0, std::nullopt, "x", "across", std::nullopt}, {*integer, 0, std::nullopt, "y", "", std::nullopt}};
    auto id = e.define_type(point);
    if (!id) return std::unexpected(id.error());
    made = *id;
    edit::TypeDefinition color;
    color.what = edit::DefinedType::What::Enum;
    color.name = "color";
    color.length = 1;
    color.values = {{"RED", 0, ""}, {"GREEN", 1, "the second"}};
    auto colored = e.define_type(color);
    if (!colored) return std::unexpected(colored.error());
    return {};
  }));
  CHECK(e.type_path(made) == "/geometry/point");
  const program::DataTypeManager& types = e.types();
  REQUIRE(types.listed_named("/geometry/point") != nullptr);
  CHECK(types.length(made) == 8);
  // Undo and redo, as a program's.
  REQUIRE(e.undo());
  CHECK(e.types().listed_named("/geometry/point") == nullptr);
  REQUIRE(e.redo());
  CHECK(e.types().listed_named("/geometry/point") != nullptr);

  test::TempDir dir;
  const auto file = dir.path() / "mine.gdt";
  REQUIRE(edit::save_file_archive(e.writer(), file));
  auto db = db::Database::open(file);
  REQUIRE(db);
  auto back = program::DataTypeManager::open_archive(**db, profile, "mine");
  REQUIRE(back);
  const program::DataTypeRecord* point = back->listed_named("/geometry/point");
  REQUIRE(point != nullptr);
  REQUIRE(point->components.size() == 2);
  CHECK(point->components[0].comment == std::optional<std::string>("across"));
  CHECK(back->source_archive_name(*point) == "mine");
  const program::DataTypeRecord* color = back->listed_named("/color");
  REQUIRE(color != nullptr);
  CHECK(color->values.size() == 2);
}

TEST_CASE("a built-in pointer resolves as a pointer to nothing, as resolveBuiltIn resolves PointerDataType.dataType") {
  using namespace geryon;
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "mine", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  edit::Editor& e = **editor;
  const auto builtin = [&](std::string_view name) -> const compat::BuiltinType& {
    const auto it = std::ranges::find_if(profile.builtins, [&](const compat::BuiltinType& b) { return b.name == name; });
    REQUIRE(it != profile.builtins.end());
    return *it;
  };
  std::int64_t plain = 0, sized = 0;
  REQUIRE(e.step("Resolve", [&]() -> Result<void> {
    auto a = e.resolve_type(edit::TypeSpec::of(builtin("pointer")));
    if (!a) return std::unexpected(a.error());
    auto b = e.resolve_type(edit::TypeSpec::of(builtin("pointer32")));
    if (!b) return std::unexpected(b.error());
    plain = *a;
    sized = *b;
    return {};
  }));
  const program::DataTypeManager& types = e.types();
  const program::DataTypeRecord* p = types.find(plain);
  const program::DataTypeRecord* q = types.find(sized);
  REQUIRE(p != nullptr);
  REQUIRE(q != nullptr);
  CHECK(p->kind == program::TypeKind::Pointer);
  CHECK(p->target == -1);  // to nothing
  CHECK(types.path(plain) == "/pointer");
  CHECK(types.source_archive_name(*p) == "mine");
  CHECK(q->kind == program::TypeKind::Pointer);
  CHECK(types.length(sized) == 4);
  CHECK(types.path(sized) == "/pointer32");
}

TEST_CASE("a TypeMaker that drops stale views still frees a self-referencing type's at release") {
  // drop_stale_views lets each lot of views go as the next is made; a type that refers back to
  // itself keeps its view alive by the cycle, which release() must cut (C++ Class Recovery's
  // TypeMaker leaked these on Ghidra's own decompile under LeakSanitizer).
  using namespace geryon;
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "mine", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  edit::Editor& e = **editor;
  std::int64_t id = 0;
  REQUIRE(e.step("Node", [&]() -> Result<void> {
    edit::TypeMaker maker(e);
    edit::DataTypePtr node = maker.structure({}, "Node", 0);
    auto next = maker.pointer(node);
    if (!next) return std::unexpected(next.error());
    if (auto r = maker.add(*node, *next, -1, std::string("next"), std::nullopt); !r) return r;
    auto stored = maker.resolve(node, edit::ConflictHandler::Default);
    if (!stored) return std::unexpected(stored.error());
    if (!(*stored)->program_id) return fail(Errc::InvalidArgument, "not stored");
    id = *(*stored)->program_id;
    return {};
  }));
  edit::TypeMaker maker(e);
  maker.drop_stale_views(true);
  std::weak_ptr<edit::DataType> watched;
  {
    auto view = maker.stored(id);
    REQUIRE(view);
    REQUIRE(*view != nullptr);
    watched = *view;
  }
  maker.forget_views();       // the lot goes; the view's own cycle keeps it
  CHECK_FALSE(watched.expired());
  maker.release();
  CHECK(watched.expired());
}

TEST_CASE("an array's length is Java's int product, which wraps: Go's [268435456]uintptr is -2^31 long and aligned to 1, as ArrayDB has it") {
  using namespace geryon;
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "mine", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  edit::Editor& e = **editor;
  const auto it = std::ranges::find_if(profile.builtins, [](const compat::BuiltinType& b) { return b.name == "qword"; });
  REQUIRE(it != profile.builtins.end());
  const edit::TypeSpec huge = edit::TypeSpec::array(edit::TypeSpec::of(*it), 268435456);
  CHECK(e.type_length(huge) == std::numeric_limits<std::int32_t>::min());
  std::int64_t id = 0;
  REQUIRE(e.step("Resolve", [&]() -> Result<void> {
    auto a = e.resolve_type(huge);
    if (!a) return std::unexpected(a.error());
    id = *a;
    // As DWARF makes it, before it's stored: DataTypeImpl.getAlignment's 1 for a negative length.
    edit::TypeMaker maker(e);
    auto made = maker.array(maker.builtin("QWordDataType"), 268435456, -1);
    if (!made) return std::unexpected(made.error());
    CHECK(maker.length(**made) == std::numeric_limits<std::int32_t>::min());
    CHECK(maker.alignment(**made) == 1);
    return {};
  }));
  CHECK(e.types().length(id) == std::numeric_limits<std::int32_t>::min());
  CHECK(e.types().alignment(id) == 1);
  CHECK(e.type_length(edit::TypeSpec::stored(id)) == std::numeric_limits<std::int32_t>::min());
  CHECK(e.type_length(edit::TypeSpec::array(edit::TypeSpec::of(*it), 3)) == 24);
}

TEST_CASE("a member added while its union is empty grows as the union is filled in, and is stored so: Java's parents are told (DWARF's "
          "_EXCEPTION_REGISTRATION_RECORD)") {
  // mingw's winnt.h: DWARF gives the anonymous union before its structure, and the union's members
  // point back at the structure, so the structure is filled in first and takes the union while it's
  // empty, a byte long. Java's UnionDataType then tells its parents that it grew
  // (notifySizeChanged): the structure's member takes the undefined bytes after it and a packed
  // holder repacks (dataTypeSizeChanged), and StructureDB.doCopy stores the structure as laid out.
  using namespace geryon;
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "dwarf", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  edit::Editor& e = **editor;
  std::int64_t record = 0, holder = 0;
  REQUIRE(e.step("DWARF types", [&]() -> Result<void> {
    edit::TypeMaker maker(e);
    const auto must = [](auto r) {
      if (!r) throw std::runtime_error(r.error().message);
      return std::move(*r);
    };
    const auto ok = [](Result<void> r) {
      if (!r) throw std::runtime_error(r.error().message);
    };
    try {
      const edit::DataTypePtr u = maker.union_type({"DWARF", "winnt.h", "_EXCEPTION_REGISTRATION_RECORD"}, "anon_union_4_0");
      const edit::DataTypePtr s = maker.structure({"DWARF", "winnt.h"}, "_EXCEPTION_REGISTRATION_RECORD", 8);
      // DWARF's member: the undefined byte at its offset replaced, the empty union 1 byte long (not
      // yet defined, so not a zero-length member: usesZeroLengthComponent).
      must(maker.replace(*s, 0, u, 0, "field_0", std::nullopt));
      must(maker.replace_at_offset(*s, 4, maker.builtin("DWordDataType"), 4, "field_1", std::nullopt));
      const edit::DataTypePtr packed = maker.structure({"DWARF"}, "holder", 0);
      maker.set_default_packing(*packed);
      ok(maker.add(*packed, maker.builtin("CharDataType"), 1, "c", std::nullopt));
      ok(maker.add(*packed, u, -1, "u", std::nullopt));
      CHECK(s->components.at(0).length == 1);
      // The union filled in: a pointer back to the structure.
      ok(maker.add(*u, must(maker.pointer(s)), -1, "Next", std::nullopt));
      CHECK(maker.length(*u) == 4);
      CHECK(s->components.at(0).length == 4);
      CHECK(s->components.at(1).offset == 4);
      CHECK(maker.length(*s) == 8);
      CHECK(packed->components.at(1).length == 4);
      CHECK(maker.length(*packed) == 5);  // the union's alignment is 1, not packed
      record = must(maker.resolve(s, edit::ConflictHandler::Dwarf))->program_id.value_or(0);
      holder = must(maker.resolve(packed, edit::ConflictHandler::Dwarf))->program_id.value_or(0);
    } catch (const std::runtime_error& x) {
      return fail(Errc::InvalidArgument, x.what());
    }
    maker.release();
    return {};
  }));
  const program::DataTypeRecord* r = e.types().find(record);
  REQUIRE(r != nullptr);
  REQUIRE(r->components.size() == 2);
  CHECK(r->components[0].length == 4);
  CHECK(r->components[1].offset == 4);
  CHECK(e.types().length(record) == 8);
  CHECK(e.types().length(holder) == 5);
}

// --- The stack editor's frame (StackFrameDataType) -----------------------------------------------

namespace {

edit::StackVariable stack_var(int offset, int length, const std::string& type, bool parameter = false, std::optional<std::string> name = std::nullopt) {
  edit::StackVariable v;
  v.offset = offset;
  v.length = length;
  v.type = edit::TypeSpec::stored(1);
  v.type_name = type;
  v.type_length = length;
  v.name = std::move(name);
  v.parameter = parameter;
  return v;
}

std::string frame_rows(const edit::StackFrame& f) {
  std::string out;
  for (const edit::StackRow& r : f.rows()) {
    out += edit::StackFrame::hex(r.offset) + ":" + std::to_string(r.length);
    if (r.variable >= 0) out += ":" + f.shown_name(r.variable);
    out += " ";
  }
  return out;
}

}  // namespace

TEST_CASE("a stack frame is laid out as Ghidra's stack editor lays it out: sizes from the variables, default names, room") {
  // x86-32 style: grows down, parameters from 4, a local at -0x8 and two parameters.
  const edit::StackFrame f = edit::StackFrame::of_function(true, 0, 4, {stack_var(-8, 4, "int"), stack_var(4, 4, "int", true), stack_var(8, 2, "short", true, "count")});
  CHECK(f.local_size() == 12);  // 4 - (-8)
  CHECK(f.parameter_size() == 6);
  CHECK(f.min_offset() == -8);
  CHECK(f.max_offset() == 9);
  CHECK(frame_rows(f) == "-0x8:4:local_8 -0x4:1 -0x3:1 -0x2:1 -0x1:1 0x0:1 0x1:1 0x2:1 0x3:1 0x4:4:stack_param_1 0x8:2:count ");
  CHECK(f.max_length(-8) == 8);   // it and the undefined bytes after it, to 0 and not past it
  CHECK(f.max_length(-4) == 4);
  CHECK(f.max_length(0) == 4);    // up to the parameter offset
  CHECK(f.max_length(4) == 4);
  CHECK(f.max_length(100) == -1);
  // A local at a non-negative offset is in the reserved area.
  const edit::StackFrame g = edit::StackFrame::of_function(true, 0, 4, {stack_var(0, 4, "int")});
  CHECK(g.shown_name(0) == "local_res0");
  CHECK(edit::StackFrame::is_default_name("stack_param_2"));
  CHECK(edit::StackFrame::is_default_name("local_res10_3"));
  CHECK_FALSE(edit::StackFrame::is_default_name("local_xyz"));
}

TEST_CASE("a stack frame's variables are typed, named, moved, cleared and trimmed under Ghidra's rules and in its words") {
  edit::StackFrame f = edit::StackFrame::of_function(true, 0, 4, {stack_var(-8, 4, "int"), stack_var(4, 4, "int", true)});
  // A type too long for its room.
  auto big = f.set_type(-8, stack_var(0, 12, "char[12]"));
  REQUIRE_FALSE(big);
  CHECK(big.error().message == "char[12] doesn't fit within 8 bytes, need 12 bytes");
  // On an undefined byte: a new variable, no name.
  REQUIRE(f.set_type(-2, stack_var(0, 2, "short")));
  CHECK(f.at(-2) >= 0);
  // Names: default ones refused unless already shown; a clash refused.
  auto def = f.set_name(-8, "local_20", {});
  REQUIRE_FALSE(def);
  CHECK(def.error().message == "Cannot set a stack variable name to a default value");
  REQUIRE(f.set_name(-8, "local_8", {}));
  REQUIRE(f.set_name(-8, "a", {}));
  auto clash = f.set_name(-2, "a", {});
  REQUIRE_FALSE(clash);
  CHECK(clash.error().message == "Name conflicts with another variable: a");
  auto label = f.set_name(-2, "b", [](std::string_view n) { return n == "b"; });
  REQUIRE_FALSE(label);
  // A name on an undefined byte makes a one-byte undefined variable; taken away, it goes.
  CHECK_FALSE(f.set_name(-5, "inside", {}));  // not a row: the int's second byte
  REQUIRE(f.set_name(-3, "spare", {}));
  REQUIRE(f.at(-3) >= 0);
  CHECK_FALSE(f.variables()[static_cast<std::size_t>(f.at(-3))].type);
  REQUIRE(f.set_name(-3, std::nullopt, {}));
  CHECK(f.at(-3) < 0);
  // Moves: onto another variable, across 0 or the parameter offset, out of the frame.
  auto onto = f.move(-8, -2);
  REQUIRE_FALSE(onto);
  CHECK(onto.error().message == "There is already a stack variable at offset -0x2.");
  auto inside = f.move(-8, -1);
  REQUIRE_FALSE(inside);
  CHECK(inside.error().message == "int doesn't fit at offset -0x1.");
  auto short_room = f.move(4, -4);
  REQUIRE_FALSE(short_room);
  CHECK(short_room.error().message == "int doesn't fit at offset -0x4. It needs 4 bytes, but 2 bytes are available.");
  auto out = f.move(-8, 40);
  REQUIRE_FALSE(out);
  CHECK(out.error().message == "0x28 is not an offset in this stack frame.");
  auto param = f.move(4, 0);
  REQUIRE_FALSE(param);
  CHECK(param.error().message == "Cannot move a stack variable/parameter across the parameter offset.");
  REQUIRE(f.move(-2, -4));
  CHECK(f.at(-4) >= 0);
  // Clear makes undefined bytes; Delete only at the ends, shrinking the frame.
  f.clear(-4, -4);
  CHECK(f.at(-4) < 0);
  auto middle = f.remove(-6, -5);
  REQUIRE_FALSE(middle);
  CHECK(middle.error().message == "Deleting is not allowed.");
  REQUIRE(f.remove(-8, -5));
  CHECK(f.min_offset() == -4);
  CHECK(f.local_size() == 8);
  CHECK(f.at(-8) < 0);
}

TEST_CASE("a stack frame's local and parameter sizes grow it with undefined bytes and trim it, taking what's there whole") {
  edit::StackFrame f = edit::StackFrame::of_function(true, 0, 4, {stack_var(-12, 8, "double"), stack_var(4, 4, "int", true)});
  CHECK(f.local_size() == 16);
  // Grown: undefined bytes below.
  REQUIRE(f.set_local_size(20));
  CHECK(f.min_offset() == -16);
  // Trimmed by 6: the double, partly in the bytes trimmed, goes whole; that's said first.
  CHECK(f.removed_by_local_size(14) == std::vector<int>{0});
  CHECK(f.removed_by_local_size(16).empty());
  REQUIRE(f.set_local_size(14));
  CHECK(f.min_offset() == -10);
  CHECK(f.variables().size() == 1);
  // The parameters' side trims at the top.
  CHECK(f.removed_by_parameter_size(2) == std::vector<int>{0});
  REQUIRE(f.set_parameter_size(2));
  CHECK(f.max_offset() == 5);
  CHECK(f.variables().empty());
  auto negative = f.set_local_size(-1);
  REQUIRE_FALSE(negative);
  CHECK(negative.error().message == "Local size cannot be negative.");
}

TEST_CASE("a DWARF typedef over another structure's typedef of the same name is added as a .conflict, as Ghidra adds it") {
  // Regression: TypedefDB.isEquivalent asks the DWARF handler about the bases (two typedefs named
  // "type" in different categories). It was given views with shallow members, in which a structure
  // with a member read as empty, so the bases passed for the same and the second __type_identity_t
  // of the ARM corpus's cpp_templates_stl was dropped where Ghidra adds __type_identity_t.conflict.
  using namespace geryon;
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "dwarf", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  edit::Editor& e = **editor;
  std::string added_as;
  REQUIRE(e.step("DWARF types", [&]() -> Result<void> {
    edit::TypeMaker maker(e);
    const auto must = [](auto r) {
      if (!r) throw std::runtime_error(r.error().message);
      return std::move(*r);
    };
    try {
      const edit::DataTypePtr byte = maker.builtin("CharDataType");
      // Two one-byte structures, each holding a member of its own, and a typedef "type" of each.
      const auto holder = [&](const std::string& name, const std::string& member) {
        edit::DataTypePtr s = maker.structure({"DWARF", "std"}, name, 0);
        if (auto r = maker.add(*s, byte, 1, member, std::nullopt); !r) throw std::runtime_error(r.error().message);
        return must(maker.resolve(s, edit::ConflictHandler::Dwarf));
      };
      const edit::DataTypePtr ints = holder("allocator<int>", "super_new_allocator<int>");
      const edit::DataTypePtr pairs = holder("allocator<pair>", "super_new_allocator<pair>");
      must(maker.resolve(must(maker.typedef_type({"DWARF", "std", "__type_identity<int>"}, "type", ints)), edit::ConflictHandler::Dwarf));
      const edit::DataTypePtr pair_type =
          must(maker.resolve(must(maker.typedef_type({"DWARF", "std", "__type_identity<pair>"}, "type", pairs)), edit::ConflictHandler::Dwarf));
      must(maker.resolve(must(maker.typedef_type({"DWARF", "std"}, "__type_identity_t", pair_type)), edit::ConflictHandler::Dwarf));
      // The importer's second alias: the same name, over the stored typedef of the other structure.
      const edit::DataTypePtr int_type = must(maker.find({"DWARF", "std", "__type_identity<int>"}, "type"));
      const edit::DataTypePtr second =
          must(maker.resolve(must(maker.typedef_type({"DWARF", "std"}, "__type_identity_t", int_type)), edit::ConflictHandler::Dwarf));
      added_as = edit::TypeMaker::name_of(*second);
    } catch (const std::runtime_error& x) {
      return fail(Errc::InvalidArgument, x.what());
    }
    maker.release();
    return {};
  }));
  CHECK(added_as == "__type_identity_t.conflict");
}

namespace {

using geryon::test::SmallProgram;

/// The functions as a model has them, a line each: name, entry, body and parameters.
std::string functions_of(const geryon::listing::ListingModel& model) {
  std::string out;
  for (const geryon::program::Function& f : model.functions().all()) {
    REQUIRE(f.symbol == model.symbols().find(f.id));
    out += model.symbols().path(*f.symbol) + " " + f.entry.str();
    for (const auto& [first, last] : f.body) out += " " + first.str() + "-" + last.str();
    for (const geryon::program::Variable& p : model.functions().parameters(f)) out += " " + p.name;
    out += f.thunked ? " a thunk\n" : "\n";
  }
  return out;
}

/// The labels, functions and namespaces by path, with the references to each that has an address.
std::string symbols_of(const geryon::listing::ListingModel& model) {
  std::string out;
  for (const geryon::program::Symbol& s : model.symbols().all()) {
    out += model.symbols().type_name(s) + " " + model.symbols().path(s) + (model.symbols().primary(s) ? " primary" : "");
    if (s.address.valid()) out += " " + s.address.str();
    out += "\n";
  }
  return out;
}

/// Whether what's kept in memory is what reading the program again gives.
void check_as_read_again(const SmallProgram& p) {
  auto fresh = geryon::listing::ListingModel::open(*p.program, geryon::listing::ListingModel::default_config(*p.program));
  REQUIRE(fresh);
  CHECK(functions_of(*p.model) == functions_of(**fresh));
  CHECK(symbols_of(*p.model) == symbols_of(**fresh));
}

/// Deletes the namespace `made` gives, which has functions in it, undoes that and does it again,
/// and saves. `left` is the functions that are there after it, by path.
void check_deleted_with_its_functions(SmallProgram& p, const std::function<std::int64_t()>& made, const std::vector<std::string>& left) {
  const std::int64_t space = made();
  const std::string functions = functions_of(*p.model), symbols = symbols_of(*p.model);
  const auto paths = [&] {
    std::vector<std::string> out;
    for (const geryon::program::Function& f : p.model->functions().all()) out.push_back(p.model->symbols().path(*f.symbol));
    return out;
  };
  p.step([&]() -> geryon::Result<void> {
    auto gone = p.editor->remove_symbol(space);
    if (!gone) return std::unexpected(gone.error());
    CHECK(*gone);
    return {};
  });
  CHECK(paths() == left);
  check_as_read_again(p);
  const std::string functions_after = functions_of(*p.model), symbols_after = symbols_of(*p.model);
  p.undo();
  CHECK(functions_of(*p.model) == functions);
  CHECK(symbols_of(*p.model) == symbols);
  check_as_read_again(p);
  p.redo();
  CHECK(functions_of(*p.model) == functions_after);
  CHECK(symbols_of(*p.model) == symbols_after);
  check_as_read_again(p);
  // Saved and opened again it's the same program, with every function it had.
  REQUIRE(p.editor->save({}));
  p.open_saved();
  CHECK(functions_of(*p.model) == functions_after);
  CHECK(symbols_of(*p.model) == symbols_after);
}

}  // namespace

TEST_CASE("a namespace is deleted with the functions in it, undone, done again and saved") {
  SmallProgram p;
  if (!p.make()) return;
  const int user = p.editor->user_source();
  std::int64_t draw = 0, main = 0;
  const auto function = [&](std::uint64_t offset, const std::string& name, std::int64_t parent, std::optional<std::int64_t> thunked = std::nullopt) {
    std::int64_t id = 0;
    p.step([&]() -> geryon::Result<void> {
      auto made = p.editor->create_function(p.at(offset), {{p.at(offset), p.at(offset + 0x1f)}}, name, parent, name.empty() ? p.editor->default_source() : user, thunked);
      if (!made) return std::unexpected(made.error());
      id = *made;
      return {};
    });
    return id;
  };
  const auto parameter = [&](std::int64_t id, const std::string& name) {
    p.step([&]() -> geryon::Result<void> {
      auto type = p.editor->parse_type("int");
      if (!type) return std::unexpected(type.error());
      auto made = p.editor->add_parameter(id, {name, *type}, user);
      if (!made) return std::unexpected(made.error());
      return {};
    });
  };
  const auto label = [&](std::uint64_t offset, const std::string& name, std::int64_t parent) {
    p.step([&]() -> geryon::Result<void> {
      auto made = p.editor->create_label(p.at(offset), name, parent, user);
      if (!made) return std::unexpected(made.error());
      return {};
    });
  };
  const auto space = [&](std::int64_t parent, const std::string& name, bool as_class) {
    std::int64_t id = 0;
    p.step([&]() -> geryon::Result<void> {
      auto made = as_class ? p.editor->create_class(parent, name, user) : p.editor->create_namespace(parent, name, user);
      if (!made) return std::unexpected(made.error());
      id = *made;
      return {};
    });
    return id;
  };
  main = function(0x100, "main", 0);
  parameter(main, "argc");
  // What's in one to be deleted: functions with variables and labels of their own, one of them in
  // a namespace inside it, another label at a function's address, and labels that aren't functions'.
  const auto fill = [&](std::int64_t in) {
    draw = function(0x200, "draw", in);
    parameter(draw, "canvas");
    label(0x208, "again", draw);
    label(0x200, "draw_alias", 0);
    label(0x800, "table", in);
    function(0x300, "area", space(in, "shapes", false));
  };
  SUBCASE("a namespace") {
    check_deleted_with_its_functions(p, [&] {
      const std::int64_t zoo = space(0, "zoo", false);
      fill(zoo);
      return zoo;
    }, {"main"});
    // The other label at a function that went is the address's own now.
    CHECK(symbols_of(*p.model).find("Label draw_alias primary") != std::string::npos);
  }
  SUBCASE("a class") {
    check_deleted_with_its_functions(p, [&] {
      const std::int64_t animal = space(0, "Animal", true);
      fill(animal);
      return animal;
    }, {"main"});
  }
  SUBCASE("one whose function a thunk outside goes on to") {
    // The thunk goes with it, its own name staying as a label.
    check_deleted_with_its_functions(p, [&] {
      const std::int64_t zoo = space(0, "zoo", false);
      fill(zoo);
      function(0x400, "jump_to_draw", 0, draw);
      return zoo;
    }, {"main"});
    CHECK(symbols_of(*p.model).find("Label jump_to_draw primary") != std::string::npos);
  }
  SUBCASE("one that holds a function and a thunk of it") {
    check_deleted_with_its_functions(p, [&] {
      const std::int64_t zoo = space(0, "zoo", false);
      fill(zoo);
      function(0x400, "jump_to_draw", zoo, draw);
      return zoo;
    }, {"main"});
    CHECK(symbols_of(*p.model).find("jump_to_draw") == std::string::npos);
  }
  SUBCASE("a library") {
    check_deleted_with_its_functions(p, [&] {
      std::int64_t library = 0;
      p.step([&]() -> geryon::Result<void> {
        auto puts = p.editor->add_library_function("libc.so", "puts", user);
        if (!puts) return std::unexpected(puts.error());
        auto other = p.editor->add_library_function("libm.so", "sin", user);
        if (!other) return std::unexpected(other.error());
        // A location that isn't a function, and the code that refers to it.
        auto location = p.editor->add_external_reference(p.at(0x100), "libc.so", "environ", std::nullopt, user, 0, geryon::compat::Profile::lookup(p.program->profile().ref_types, "DATA").value_or(0));
        if (!location) return std::unexpected(location.error());
        return {};
      });
      for (const geryon::program::Symbol& s : p.model->symbols().all()) {
        if (s.type == p.model->symbols().library_type && s.stored_name == "libc.so") library = s.id;
      }
      REQUIRE(library != 0);
      REQUIRE_FALSE(p.model->references().from().empty());
      return library;
    }, {"main", "libm.so::sin"});
    // The references to its locations are gone with them.
    CHECK(p.model->references().from().empty());
  }
}
