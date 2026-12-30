#include <doctest/doctest.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>

#include "dwarf/register_mappings.hh"
#include "geryon/analysis/dwarf_dump.hh"
#include "geryon/db/database.hh"
#include "geryon/lang/language.hh"
#include "geryon/program/program.hh"
#include "geryon/project/naming.hh"
#include "geryon/project/project.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"

using namespace geryon;

namespace {

/// A corpus program built with -g, opened from a copy. Skipped without the corpus.
struct DebugProgram {
  test::TempDir dir;
  std::optional<lang::LanguageRegistry> languages;
  std::unique_ptr<program::Program> program;

  [[nodiscard]] bool open(const std::string& project_name, const std::string& path) {
    const auto& install = test::real_ghidra();
    const char* env = std::getenv("GERYON_CORPUS_DIR");
    const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
    const std::filesystem::path gpr = corpus / "projects/ghidra-12.2-8ca90770" / (project_name + ".gpr");
    if (!install || !std::filesystem::exists(gpr)) return false;
    auto locator = project::Locator::from_path(gpr);
    REQUIRE(locator);
    auto project = project::Project::open(*locator);
    REQUIRE(project);
    const auto [folder, name] = project::split_path(path);
    auto found = (*project)->file_system("idata")->item(folder, name);
    REQUIRE(found);
    const std::filesystem::path item_dir = dir.path() / found->data_dir.filename();
    std::filesystem::copy(found->data_dir, item_dir, std::filesystem::copy_options::recursive);
    auto opened = db::Database::open(item_dir, {});
    REQUIRE(opened);
    auto registry = lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
    REQUIRE(registry);
    languages = std::move(*registry);
    auto read = program::Program::open(std::move(*opened), name, *languages, *install->profile);
    REQUIRE(read);
    program = std::move(*read);
    return true;
  }
};

}  // namespace

TEST_CASE("DWARF register mappings from the language's .dwarf file") {
  DebugProgram p;
  if (!p.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/bitops")) return;
  REQUIRE(analysis::dwarf::has_register_mappings(*p.program));
  auto m = analysis::dwarf::read_register_mappings(*p.program);
  REQUIRE_MESSAGE(m, (m ? "" : m.error().message));
  CHECK(m->stack_pointer == 7);
  REQUIRE(m->stack_register() != nullptr);
  CHECK(m->stack_register()->name == "RSP");
  REQUIRE(m->ghidra(15) != nullptr);
  CHECK(m->ghidra(15)->name == "R15");  // R8's auto_count of 8
  REQUIRE(m->ghidra(32) != nullptr);
  CHECK(m->ghidra(32)->name == "XMM15");
  CHECK(m->ghidra(58) == nullptr);
  CHECK(m->call_frame_cfa == 8);
  REQUIRE(m->stack_frame_register != nullptr);
  CHECK(m->stack_frame_register->name == "RBP");
  CHECK(m->stack_frame_offset == -8);
  CHECK_FALSE(m->use_formal_parameter_storage);
}

#include "dwarf/evaluator.hh"

TEST_CASE("DWARF expressions evaluate as DWARFExpressionEvaluator runs them") {
  using namespace analysis::dwarf;
  DebugProgram p;
  if (!p.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/bitops")) return;
  auto mappings = read_register_mappings(*p.program);
  REQUIRE(mappings);
  const program::AddressFactory& spaces = p.program->addresses();
  const program::AddressSpace* constants = spaces.find("const");
  EvaluatorContext context{8, 4, true, &*mappings, &p.program->registers(), spaces.stack_space(), constants,
                           [&](std::int64_t offset) { return program::Address{p.program->default_data_space(), static_cast<std::uint64_t>(offset)}; },
                           [](std::int64_t index) -> std::uint64_t { return 0x5000 + static_cast<std::uint64_t>(index) * 8; }};
  const auto run = [&](std::vector<std::uint8_t> bytes, auto&& setup) {
    ExpressionEvaluator e(context);
    setup(e);
    e.evaluate(bytes);
    return e;
  };
  const auto none = [](ExpressionEvaluator&) {};

  {  // fbreg -20 from a frame base on the stack
    auto e = run({0x91, 0x6c}, [](ExpressionEvaluator& ev) { ev.set_frame_base_stack_location(0); });
    const Varnode v = e.pop_varnode();
    CHECK(v.is_stack());
    CHECK(static_cast<std::int64_t>(v.offset) == -20);
  }
  {  // addr 0x4010: a data address
    auto e = run({0x03, 0x10, 0x40, 0, 0, 0, 0, 0, 0}, none);
    const Varnode v = e.pop_varnode();
    CHECK(v.is_address());
    CHECK(v.offset == 0x4010);
  }
  {  // breg6 +16, RBP's value being the static stack frame offset (-8)
    auto e = run({0x76, 0x10}, [&](ExpressionEvaluator& ev) { ev.set_value_reader(ev.static_stack_register_values(std::nullopt, mappings->stack_frame_offset)); });
    const Varnode v = e.pop_varnode();
    CHECK(v.is_stack());
    CHECK(static_cast<std::int64_t>(v.offset) == 8);
  }
  {  // reg5 (RDI): its value is unknown, so a ValueError carrying it
    try {
      (void)run({0x55}, none);
      FAIL("no error");
    } catch (const ValueError& err) {
      CHECK(err.varnode.is_register());
      CHECK(err.expression.has_value());
      CHECK(err.instruction == 0);
    }
  }
  {  // lit3 lit4 plus; a data member's plus_uconst over 0
    CHECK(run({0x33, 0x34, 0x22}, none).pop_long() == 7);
    ExpressionEvaluator e(context);
    const std::int64_t zero[] = {0};
    const std::vector<std::uint8_t> member = {0x23, 0x18};
    e.evaluate(member, zero);
    CHECK(e.pop_long() == 24);
  }
  {  // a deref that ends it: what it would read
    try {
      (void)run({0x91, 0x70, 0x06}, [](ExpressionEvaluator& ev) { ev.set_frame_base_stack_location(0); });
      FAIL("no error");
    } catch (const TerminalDerefError& err) {
      CHECK(err.varnode.is_stack());
      CHECK(static_cast<std::int64_t>(err.varnode.offset) == -16);
    }
  }
  {  // call_frame_cfa: the static CFA on the stack; addrx through the address table
    CHECK(static_cast<std::int64_t>(run({0x9c}, none).pop_varnode().offset) == 8);
    CHECK(run({0xa1, 2}, none).pop_long() == 0x5010);
  }
  {  // a branch over lit7 to lit2. Ghidra measures it from the bra's own offset (1), not the end
     // of the instruction as DWARF says, so +4 lands on offset 5, and +1 on nothing.
    CHECK(run({0x31, 0x28, 4, 0, 0x37, 0x32}, none).pop_long() == 2);
    CHECK_THROWS_WITH_AS((void)run({0x31, 0x28, 1, 0, 0x37, 0x32}, none), "Invalid bra offset 2", formats::dwarf::ExpressionError);
  }
}

#include "dwarf/dies.hh"
#include "dwarf/sections.hh"
#include "geryon/formats/bytes.hh"

namespace {

/// The program's .debug_* blocks, as BaseSectionProvider finds them by name.
struct DebugSections {
  std::map<std::string, formats::ByteProvider> providers;
  analysis::dwarf::Sections sections;

  explicit DebugSections(const program::Program& program) {
    for (const program::MemoryBlock& b : program.blocks()) {
      if (!b.name.starts_with(".debug_")) continue;
      std::vector<std::byte> bytes(b.length);
      REQUIRE(program.read_block(b, 0, bytes));
      providers.emplace(b.name, formats::ByteProvider::from_bytes(std::move(bytes), b.name));
    }
    const auto at = [&](const char* name) -> const formats::ByteProvider* {
      const auto it = providers.find(name);
      return it != providers.end() ? &it->second : nullptr;
    };
    sections = {at(".debug_info"), at(".debug_abbrev"), at(".debug_str"),      at(".debug_line_str"), at(".debug_line"),        at(".debug_loc"),
                at(".debug_loclists"), at(".debug_ranges"), at(".debug_rnglists"), at(".debug_addr"),     at(".debug_str_offsets"), at(".debug_macro")};
  }
};

}  // namespace

TEST_CASE("a program's DIEs indexed as DIEContainer indexes them") {
  using namespace analysis::dwarf;
  DebugProgram p;
  if (!p.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/bitops")) return;
  DebugSections s(*p.program);
  REQUIRE(s.sections.info != nullptr);
  // The section provider finds the same sections.
  REQUIRE(has_dwarf_sections(*p.program));
  auto found = program_sections(*p.program);
  REQUIRE(found);
  REQUIRE(found->has_value());
  CHECK((*found)->find("debug_info")->length() == s.sections.info->length());
  CHECK(((*found)->find("debug_line_str") != nullptr) == (s.sections.line_str != nullptr));
  Dies dies(s.sections, DieOptions{true, 8, "UTF-8", false});
  dies.init();
  REQUIRE_FALSE(dies.units().empty());
  const CompUnit& cu = dies.units().front();
  CHECK(cu.version >= 4);
  CHECK(cu.pointer_size == 8);
  REQUIRE(cu.root == 0);
  const Aggregate* root = dies.aggregate(dies.die_by_index(cu.root));
  REQUIRE(root != nullptr);
  CHECK(root->tag() == Tag::DW_TAG_compile_unit);
  const auto name = root->name();
  REQUIRE(name);
  CHECK(name->ends_with(".c"));
  CHECK(root->get_string(Attribute::DW_AT_producer).value_or("").starts_with("GNU C"));
  CHECK(dies.aggregate_count() <= dies.die_count());
  CHECK(dies.summary().warnings.empty());
  // main: a subprogram with a range, under the unit.
  const Aggregate* main = nullptr;
  for (const Aggregate* a : dies.all_aggregates()) {
    if (a->tag() == Tag::DW_TAG_subprogram && a->name() == "main") main = a;
  }
  REQUIRE(main != nullptr);
  CHECK(main->depth() == 1);
  CHECK(main->parent() == dies.aggregate(dies.die_by_index(dies.unit(main->unit()).root)));  // its own unit's root
  const fd::Range range = main->pc_range();
  CHECK(range.to > range.from);
  CHECK(main->source_file().value_or("").ends_with(".c"));
  // The unit's line table: files, and rows that end a sequence.
  CHECK_FALSE(cu.line.files.empty());
  REQUIRE(dies.debug_line() != nullptr);
  const auto rows = fd::line_rows(*dies.debug_line(), true, cu.line, cu.pointer_size, false);
  CHECK_FALSE(rows.empty());
  CHECK(std::ranges::any_of(rows, [](const fd::LineRow& r) { return r.end_sequence; }));
}

TEST_CASE("a unit's string offsets base in a strx form is Java's StackOverflowError (dwarf_fuzz)") {
  using namespace analysis::dwarf;
  const auto provider = [](std::vector<std::uint8_t> b) {
    std::vector<std::byte> out(b.size());
    std::ranges::transform(b, out.begin(), [](std::uint8_t c) { return static_cast<std::byte>(c); });
    return formats::ByteProvider::from_bytes(std::move(out), "section");
  };
  // A DWARF 5 unit whose DW_AT_str_offsets_base and DW_AT_name are DW_FORM_strx1: reading a
  // string needs the base, whose own read needs the base.
  const formats::ByteProvider abbrev = provider({1, 0x11, 0, 0x72, 0x25, 0x03, 0x25, 0, 0, 0});
  const formats::ByteProvider info = provider({11, 0, 0, 0, 5, 0, 1, 8, 0, 0, 0, 0, 1, 0, 0});
  const formats::ByteProvider str = provider({'a', 0});
  const formats::ByteProvider offsets = provider({8, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0});
  Sections sections;
  sections.info = &info;
  sections.abbrev = &abbrev;
  sections.str = &str;
  sections.str_offsets = &offsets;
  Dies dies(sections, DieOptions{true, 8, "UTF-8", false});
  try {
    dies.init();
    REQUIRE_FALSE(dies.units().empty());
    (void)dies.root_of(dies.units().front()).name();
    FAIL("no StackOverflowError");
  } catch (const JavaRuntimeError& e) {
    CHECK(e.type == "java.lang.StackOverflowError");
  }
}

#include "dwarf/program.hh"

TEST_CASE("mangled nestings as DWARFUtil.parseMangledNestings reads them") {
  using analysis::dwarf::parse_mangled_nestings;
  CHECK(parse_mangled_nestings("_ZN19class1_inline_funcs3fooEv") == std::vector<std::string>{"class1_inline_funcs", "foo"});
  CHECK(parse_mangled_nestings("N3abc3defE") == std::vector<std::string>{"abc", "def"});
  CHECK(parse_mangled_nestings("_Z3foov").empty());
  CHECK(parse_mangled_nestings("plain").empty());
  // A length past the end is left out; digits to the end are Java's exception.
  CHECK(parse_mangled_nestings("_ZN3ab").empty());
  CHECK_THROWS_AS((void)parse_mangled_nestings("_ZN3foo12"), analysis::dwarf::JavaRuntimeError);
}

TEST_CASE("DWARF names as DWARFProgram.getName gives them") {
  // Lines of what Ghidra 12.2's DWARFProgram.getName gives this program's aggregates (the
  // DwarfNames probe), as `geryon-cli dwarf --what names` writes them.
  DebugProgram p;
  if (!p.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/cpp_namespaces_ops")) return;
  char* text = nullptr;
  std::size_t size = 0;
  std::FILE* out = open_memstream(&text, &size);
  REQUIRE(out != nullptr);
  CHECK(analysis::dump_dwarf(*p.program, "names", out) == 0);
  std::fclose(out);
  const std::string dump(text, size);
  std::free(text);
  CHECK(std::ranges::count(dump, '\n') == 529);
  for (const char* line : {
           "c DW_TAG_compile_unit /DWARF/_UNCATEGORIZED_/corpus\\/cpp\\/namespaces_ops.cpp corpus/cpp/namespaces_ops.cpp\n",
           "44 DW_TAG_volatile_type /DWARF/_UNCATEGORIZED_/anon_unknown.dwarf_44 null\n",
           "9e DW_TAG_structure_type /DWARF/_UNCATEGORIZED_/5div_t 5div_t\n",
           "147 DW_TAG_subroutine_type /DWARF/_UNCATEGORIZED_/anon_subr null\n",
           "155 DW_TAG_formal_parameter /DWARF/_UNCATEGORIZED_/anon_subr/param_1 null\n",
           "16e DW_TAG_imported_declaration /DWARF/_UNCATEGORIZED_/std/anon_unknown_0 anon_unknown_0\n",
           "7d7 DW_TAG_structure_type /DWARF/_UNCATEGORIZED_/geom/Vec2 Vec2\n",
           "7ef DW_TAG_member /DWARF/_UNCATEGORIZED_/geom/Vec2/y y\n",
           "867 DW_TAG_formal_parameter /DWARF/_UNCATEGORIZED_/geom/Vec2/operator*=/param_0 null\n",
           "8a8 DW_TAG_formal_parameter /DWARF/_UNCATEGORIZED_/geom/Vec2/operator[]/param_0 null\n",
       }) {
    INFO(line);
    CHECK(dump.find(line) != std::string::npos);
  }
}

#include "dwarf/external.hh"
#include "dwarf/importer.hh"
#include "dwarf/macros.hh"

TEST_CASE("DWARF paths as SourceFileUtils.normalizeDwarfPath makes them") {
  using analysis::dwarf::normalize_dwarf_path;
  const std::string base = "DWARF_DEFAULT_COMP_DIR";
  CHECK(normalize_dwarf_path("./corpus/c/bitops.c", base) == "/DWARF_DEFAULT_COMP_DIR/corpus/c/bitops.c");
  CHECK(normalize_dwarf_path("/usr/include/stdio.h", base) == "/usr/include/stdio.h");
  CHECK(normalize_dwarf_path("corpus/c/x.c", base) == "/corpus/c/x.c");
  CHECK(normalize_dwarf_path("../x.c", base) == "/DWARF_DEFAULT_COMP_DIR_1/x.c");
  CHECK(normalize_dwarf_path("./../x.c", base) == "/DWARF_DEFAULT_COMP_DIR_1/x.c");
  CHECK(normalize_dwarf_path("../../a/./b/../x.c", base) == "/DWARF_DEFAULT_COMP_DIR_2/a/x.c");
  CHECK(normalize_dwarf_path("a\\b.c", base) == "/a/b.c");
}

TEST_CASE("external debug files found as ExternalDebugFilesService finds them") {
  using geryon::analysis::dwarf::BuildId;
  using geryon::analysis::dwarf::DebugFileSearch;
  using geryon::analysis::dwarf::DebugLink;
  using geryon::analysis::dwarf::ExternalDebugInfo;
  using geryon::analysis::dwarf::file_crc;
  using geryon::analysis::dwarf::find_debug_file;
  const geryon::test::TempDir dir;
  const auto& root = dir.path();
  BuildId id;
  for (int i = 0; i < 20; ++i) id.id.push_back(static_cast<std::uint8_t>(0xa0 + i));
  REQUIRE(id.hex() == "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3");
  dir.write("prog/app", "program");
  dir.write("prog/app.debug", "the debug file");
  const auto crc = file_crc(root / "prog/app.debug");
  REQUIRE(crc);
  CHECK(*crc == 0xdb681924U);  // java.util.zip.CRC32 of "the debug file"

  DebugFileSearch search;
  search.program_dir = root / "prog";
  search.cache_home = root / "cache";
  search.geryon_cache = root / "geryon";
  search.storage = "debuginfod-dir://$DEFAULT";
  search.providers = {".", "debuginfod-dir://$DEBUGINFOD_CLIENT_CACHE"};

  // Beside the program: the debug link's file with the right CRC, not with another.
  auto found = find_debug_file({ExternalDebugInfo(DebugLink{"app.debug", *crc})}, search);
  REQUIRE(found);
  REQUIRE(found->has_value());
  CHECK(**found == root / "prog/app.debug");
  found = find_debug_file({ExternalDebugInfo(DebugLink{"app.debug", *crc + 1})}, search);
  REQUIRE(found);
  CHECK(!found->has_value());
  // A name that leaves the directory, or a symlink beside the program, ends the search.
  CHECK(!find_debug_file({ExternalDebugInfo(DebugLink{"../x.debug", 0})}, search));
  CHECK(!find_debug_file({ExternalDebugInfo(DebugLink{"sub/x.debug", 0})}, search));
  std::filesystem::create_symlink(root / "prog/app.debug", root / "prog/link.debug");
  CHECK(!find_debug_file({ExternalDebugInfo(DebugLink{"link.debug", *crc})}, search));

  // The debuginfod client's cache by build-id, and the storage before it.
  dir.write("cache/debuginfod_client/" + id.hex() + "/debuginfo", "cached");
  found = find_debug_file({ExternalDebugInfo(id)}, search);
  REQUIRE(found);
  REQUIRE(found->has_value());
  CHECK(**found == root / "cache/debuginfod_client" / id.hex() / "debuginfo");
  dir.write("geryon/debuginfo-cache/" + id.hex() + "/debuginfo", "stored");
  found = find_debug_file({ExternalDebugInfo(id)}, search);
  REQUIRE(found);
  CHECK(**found == root / "geryon/debuginfo-cache" / id.hex() / "debuginfo");

  // A build-id tree, and a debug-link tree searched below its top.
  search.providers = {"disabled://.", "build-id://" + (root / "ids").string(), "debuglink://" + (root / "links").string()};
  dir.write("ids/a0/a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3.debug", "by id");
  dir.write("links/deeper/app.debug", "the debug file");
  std::filesystem::remove_all(root / "geryon");
  found = find_debug_file({ExternalDebugInfo(id), ExternalDebugInfo(DebugLink{"app.debug", *crc})}, search);
  REQUIRE(found);
  CHECK(**found == root / "ids/a0/a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3.debug");
  found = find_debug_file({ExternalDebugInfo(DebugLink{"app.debug", *crc})}, search);
  REQUIRE(found);
  REQUIRE(found->has_value());
  CHECK(**found == root / "links/deeper/app.debug");
}

TEST_CASE("macro definitions evaluated as ExpressionEvaluator.parseAsLong evaluates them") {
  using geryon::analysis::dwarf::evaluate_expression;
  const std::map<std::string, std::int64_t> known = {{"FOO", 7}, {"BAR", -2}};
  const auto symbol = [&](const std::string& s) -> std::optional<std::int64_t> {
    const auto it = known.find(s);
    return it != known.end() ? std::optional(it->second) : std::nullopt;
  };
  const auto eval = [&](const std::string& text) { return evaluate_expression(text, symbol); };
  CHECK(eval("42") == 42);
  CHECK(eval("0x10UL") == 16);
  CHECK(eval("010") == 10);  // no octal: decimal unless 0x
  CHECK(eval("1 + 2 * 3") == 7);
  CHECK(eval("(1 + 2) * 3") == 9);
  CHECK(eval("1 << 4 | 1") == 17);
  CHECK(eval("-FOO") == -7);
  CHECK(eval("FOO - BAR") == 9);
  CHECK(eval("~0") == -1);
  CHECK(eval("!0 && 3") == 1);
  CHECK(eval("3 != 3") == 1);  // NOT_EQUALS gives equality, as Java has it
  CHECK(eval("3 != 4") == 0);
  CHECK(eval("10 / 3 - 1") == 2);
  CHECK(eval("1ULL << 63") == INT64_MIN);
  CHECK(!eval(""));
  CHECK(!eval("UNKNOWN + 1"));
  CHECK(!eval("(1 + 2"));
  CHECK(!eval("1 = 2"));
  CHECK(!eval("\"text\""));
}
