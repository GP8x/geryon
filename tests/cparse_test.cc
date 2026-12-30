// libs/cparse: the Java semantics the Ghidra-compatible preprocessor and C parser rest on, and
// cases checked against Ghidra 12.2. The full comparisons are
// tools/oracle/types/parse-check.py's.

#include <doctest/doctest.h>

#include <atomic>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

#include "c17/types.hh"
#include "expression_evaluator.hh"
#include "geryon/compat/compat.hh"
#include "geryon/cparse/parse_front.hh"
#include "geryon/cparse/parse_job.hh"
#include "geryon/cparse/parser_profiles.hh"
#include "geryon/cparse/predefines.hh"
#include "geryon/cparse/standard.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/type_layout.hh"
#include "geryon/program/type_text.hh"
#include "javacc.hh"
#include "jlang.hh"
#include "test_support.hh"

using namespace geryon;
using namespace geryon::cparse;

namespace {
std::string u8(const jlang::jstring& s) { return jlang::to_utf8(s); }
jlang::BigInteger big(const char16_t* s, int radix = 10) { return *jlang::BigInteger::parse(s, radix); }

/// A header parsed into a new archive (no architecture) as parseHeaderFiles parses it.
struct Parsed {
  std::unique_ptr<edit::Editor> editor;
  HeaderParse result;
  [[nodiscard]] const program::DataTypeRecord* type(std::string_view path) { return editor->types().listed_named(path); }
  [[nodiscard]] std::string path(std::int64_t id) { return editor->types().path(id); }
};

Parsed parse_text(const test::TempDir& dir, const std::string& name, const std::string& text) {
  dir.write(name, text);
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "parsed", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  Parsed out{std::move(*editor), {}};
  REQUIRE(out.editor->step("Parse C", [&]() -> Result<void> {
    edit::TypeMaker maker(*out.editor);
    auto r = parse_header_files(maker, {(dir.path() / name).string()}, {}, {}, dir.path(), "parsed");
    maker.release();
    if (!r) return std::unexpected(r.error());
    out.result = std::move(*r);
    return {};
  }));
  return out;
}
}  // namespace

TEST_CASE("cparse: Hashtable keys iterate in Java's order") {
  // java.util.Hashtable after these puts, a remove and a put again (from a JVM).
  jlang::Hashtable<int> h;
  for (const char16_t* k : {u"ONE", u"TWO", u"THREE", u"FOUR", u"FIVE", u"SIX", u"SEVEN", u"EIGHT", u"NINE", u"TEN",
                            u"ELEVEN", u"_X", u"__linux__", u"BUFSIZ", u"EOF", u"NULL"}) {
    h.put(k, 1);
  }
  h.remove(u"SIX");
  h.put(u"SIX", 6);
  std::string order;
  for (const auto& k : h.keys()) order += u8(k) + " ";
  CHECK(order == "ONE SEVEN _X BUFSIZ NULL NINE EOF TWO ELEVEN FIVE EIGHT __linux__ THREE FOUR SIX TEN ");
}

TEST_CASE("cparse: BigInteger as Java computes it") {
  CHECK(u8(big(u"-7").shift_right(1).to_string()) == "-4");
  CHECK(u8(big(u"-8").and_(big(u"12")).to_string()) == "8");
  CHECK(u8(big(u"-8").or_(big(u"3")).to_string()) == "-5");
  CHECK(u8(big(u"-5").xor_(big(u"3")).to_string()) == "-8");
  CHECK(u8(big(u"-7").divide(big(u"2")).to_string()) == "-3");
  CHECK(big(u"9007199254740993").double_value() == 9007199254740992.0);  // half to even
  CHECK(big(u"18446744073709551615").long_value() == -1);
  CHECK(big(u"ffffffffffffffffff", 16).int_value() == -1);
  CHECK_FALSE(jlang::BigInteger::parse(u"1-2").has_value());
  CHECK_FALSE(jlang::BigInteger::parse(u"").has_value());
  CHECK_THROWS_AS((void)big(u"1").divide(big(u"0")), jlang::ArithmeticException);
}

TEST_CASE("cparse: Double.parseDouble's grammar") {
  CHECK(jlang::parse_double(u"1.5f") == 1.5);
  CHECK_FALSE(jlang::parse_double(u"0x10").has_value());  // hexadecimal needs its p exponent
  CHECK(jlang::parse_double(u"0x1p4") == 16.0);
  CHECK(jlang::parse_double(u".5") == 0.5);
  CHECK(jlang::parse_double(u"5.") == 5.0);
  CHECK(jlang::parse_double(u" 1 ") == 1.0);
  CHECK_FALSE(jlang::parse_double(u"1e").has_value());
  CHECK_FALSE(jlang::parse_double(u"1L").has_value());
  CHECK(jlang::parse_double(u"-Infinity") == -INFINITY);
  CHECK(jlang::parse_double(u"1e400") == INFINITY);
  CHECK(jlang::parse_double(u"0x.8p1") == 1.0);
}

TEST_CASE("cparse: UTF-8 decoded with Java's replacements") {
  CHECK(java_decode_utf8("a\xb4z") == u"a�z");             // a stray continuation byte
  CHECK(java_decode_utf8("\xe2\x82") == u"�");             // a sequence cut off at the end: one
  CHECK(java_decode_utf8("\xe2\x28\xa1") == u"�(�");  // a bad second byte: the lead alone
  CHECK(java_decode_utf8("\xed\xa0\x80") == u"�");         // an encoded surrogate: all three
  CHECK(java_decode_utf8("\xf0\x9f\x98\x80") == u"\xd83d\xde00");
  CHECK(java_encode_utf8(u"a\xd800z") == "a?z");
}

TEST_CASE("cparse: ExpressionEvaluator.evaluateToLong") {
  CHECK(evaluate_to_long(u"1+2*3") == 7);
  CHECK(evaluate_to_long(u"(1+2)*3") == 9);
  CHECK(evaluate_to_long(u"0x10ul") == 16);
  CHECK(evaluate_to_long(u"-3") == -3);
  CHECK(evaluate_to_long(u"1 != 1") == 1);  // NOT_EQUALS answers 1 for equal values, as Java's does
  CHECK(evaluate_to_long(u"2 << 3 == 16") == 1);
  CHECK_FALSE(evaluate_to_long(u"abc").has_value());
  CHECK_FALSE(evaluate_to_long(u"(1").has_value());
  CHECK_THROWS_AS((void)evaluate_to_long(u"4/0"), jlang::ArithmeticException);
}

TEST_CASE("cparse: parser options split as CParserPlugin splits them") {
  CHECK(parse_options("-DA=1\n-DB\n") == std::vector<std::string>{"-DA=1", "-DB"});
  // A second '-' on a line starts another argument and keeps the first's text too.
  CHECK(parse_options("-DA -DB\n") == std::vector<std::string>{"-DA", "-DA -DB"});
  CHECK(parse_options("-DQ=\"a-b\"\n") == std::vector<std::string>{"-DQ=a-b"});
}

TEST_CASE("cparse: a #pragma's token leaves nothing on the next line's") {
  // Regression: Pragma's token, whose image append() leaves null, was marked by its address; the
  // next text's token, made at that address, then printed "null" first. Ghidra 12.2's output.
  const test::TempDir dir;
  dir.write("pragma.h",
            "#pragma once\n#pragma pack(push, 1)\nstruct packed { char a; int b; };\n#pragma pack(pop)\n"
            "#pragma warning(disable: 4996)\n#define PACKVAL 4\n#pragma pack(PACKVAL)\nstruct p4 { char a; int b; };\n");
  const auto header = dir.path() / "pragma.h";
  auto r = preprocess_files({header.string()}, {}, {}, dir.path());
  REQUIRE(r);
  CHECK(r->succeeded);
  CHECK(r->output == "\n#line 1: \"" + header.string() +
                         "\"\n #pragma once\n #pragma pack(push, 1)\nstruct packed { char a; int b; };\n #pragma pack(pop)\n"
                         " #pragma warning(disable: 4996)\n///+ #define PACKVAL  4 ===DEFINED\n #pragma pack(4)\n"
                         "struct p4 { char a; int b; };\n\n");
}

TEST_CASE("cparse: Long == Long compares the objects, so only cached values are the same") {
  // computeBinaryValue: two Longs from Long.valueOf are one object only within its cache.
  const test::TempDir dir;
  Parsed p = parse_text(dir, "eq.h", "typedef int small[10 == 10];\ntypedef int large[1000 == 1000];\ntypedef int differ[1000 != 1000];\n");
  REQUIRE_FALSE(p.result.thrown);
  const program::DataTypeRecord* small = p.type("/eq.h/small");
  const program::DataTypeRecord* large = p.type("/eq.h/large");
  const program::DataTypeRecord* differ = p.type("/eq.h/differ");
  REQUIRE(small != nullptr);
  REQUIRE(large != nullptr);
  REQUIRE(differ != nullptr);
  CHECK(p.path(small->target) == "/int[1]");
  CHECK(p.path(large->target) == "/int[0]");
  CHECK(p.path(differ->target) == "/int[1]");
}

TEST_CASE("cparse: a type the parser still holds after it was replaced is made again") {
  // Regression: X, a renamed anonymous structure, is replaced by the typedef X of the same
  // path; CParser's composites table still holds the deleted StructureDB, and Java resolves that as
  // a type from outside, under X.conflict. Ghidra 12.2's archive.
  const test::TempDir dir;
  Parsed p = parse_text(dir, "deleted.h",
                        "typedef struct { int a; char b; } X;\ntypedef unsigned long X;\nstruct uses { X m; int n; };\n");
  REQUIRE_FALSE(p.result.thrown);
  const program::DataTypeRecord* uses = p.type("/deleted.h/uses");
  REQUIRE(uses != nullptr);
  REQUIRE(uses->components.size() == 2);
  CHECK(p.path(uses->components[0].type) == "/deleted.h/X.conflict");
  const program::DataTypeRecord* again = p.type("/deleted.h/X.conflict");
  REQUIRE(again != nullptr);
  CHECK(again->components.size() == 2);
  const program::DataTypeRecord* x = p.type("/deleted.h/X");
  REQUIRE(x != nullptr);
  CHECK(x->kind == program::TypeKind::Typedef);
}

TEST_CASE("cparse: a structure defined after its declaration keeps its pointers' targets") {
  // A placeholder's insides replaced (TypeMaker::replace_stored_with, which now resolves the
  // pointers its components put off, as replaceWith's flushResolveQueue does): its pointers still
  // point where they did.
  const test::TempDir dir;
  Parsed p = parse_text(dir, "later.h", "struct A;\nstruct B { struct A *a; };\nstruct A { char *p; struct B *b; int n; };\n");
  REQUIRE_FALSE(p.result.thrown);
  const program::DataTypeRecord* a = p.type("/later.h/A");
  REQUIRE(a != nullptr);
  REQUIRE(a->components.size() == 3);
  CHECK(p.path(a->components[0].type) == "/char *");
  CHECK(p.path(a->components[1].type) == "/later.h/B *");
}

TEST_CASE("cparse: the C parser reads what was printed, not println's newline") {
  // Regression: no header found leaves nothing printed, and the end of nothing is at line 0.
  const test::TempDir dir;
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "parsed", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  HeaderParse result;
  REQUIRE((*editor)->step("Parse C", [&]() -> Result<void> {
    edit::TypeMaker maker(**editor);
    auto r = parse_header_files(maker, {(dir.path() / "missing.h").string()}, {}, {}, dir.path(), "parsed");
    maker.release();
    if (!r) return std::unexpected(r.error());
    result = std::move(*r);
    return {};
  }));
  CHECK(result.cpp.output == "\n");
  REQUIRE(result.thrown);
  CHECK(result.thrown->starts_with("ghidra.app.util.cparser.C.ParseException: Encountered \"<EOF>\" at line 0, column 0."));
}

TEST_CASE("cparse: an ignored zero-length bit-field's alignment cancels out of the multiple") {
  // Regression: DataOrganizationImpl's GCD keeps the sign, so getLeastCommonMultiple(1, -1) is 1
  // (std::gcd's would make it -1, and an MSVC structure with "int : 0" after a char aligned -1).
  CHECK(program::layout::least_common_multiple(1, -1) == 1);
  CHECK(program::layout::least_common_multiple(4, 6) == 12);
}

namespace {
std::unique_ptr<edit::Editor> empty_archive(const char* name) {
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, name, edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  return std::move(*editor);
}

/// A header of `n` structures, each after a define of its own, as headers are.
std::string many_structures(int n) {
  std::string text;
  for (int i = 0; i < n; ++i) {
    text += "#define LEN" + std::to_string(i) + " " + std::to_string(i % 7 + 1) + "\n";
    text += "struct s" + std::to_string(i) + " { int a; char b[LEN" + std::to_string(i) + "]; };\n";
  }
  return text;
}
}  // namespace

TEST_CASE("cparse: a parse job maps its profile's paths, and says which aren't there") {
  const test::TempDir dir;
  std::filesystem::create_directories(dir.path() / "inc");
  dir.write("inc/a.h", "typedef int a_t;\n");
  ParseJob job;
  job.profile = read_profile("a.h\nmissing.h\n# a comment\n\n-DX=1\n-IC:\\SDK\\more\n\nC:\\SDK\\inc\nC:\\SDK\\gone\n\n");
  job.maps = {{"C:\\SDK\\more", (dir.path() / "inc").string()}, {"C:\\SDK\\", (dir.path() / "").string()}};
  job.working_dir = dir.path();
  const ResolvedJob r = resolve(job);
  CHECK(r.include_paths == std::vector<std::string>{(dir.path() / "inc").string(), (dir.path() / "").string() + "gone"});
  CHECK(r.options == "-DX=1\n-I" + (dir.path() / "inc").string() + "\n");
  const auto missing = missing_paths(job);
  REQUIRE(missing.size() == 2);
  CHECK_FALSE(missing[0].include_path);
  CHECK(missing[0].given == "missing.h");
  CHECK(missing[1].include_path);
  CHECK(missing[1].given == "C:\\SDK\\gone");
  CHECK(path_map("A=B=C").value() == PathMap{"A", "B=C"});
  CHECK_FALSE(path_map("=B"));
  CHECK(mode_named("standard") == ParseMode::Standard);
  CHECK_FALSE(mode_named("c17"));
}

TEST_CASE("cparse: a parse says how far it is, counts what it made, and Cancel undoes it") {
  const test::TempDir dir;
  dir.write("many.h", many_structures(1500));
  ParseJob job;
  job.more_files = {(dir.path() / "many.h").string()};
  job.working_dir = dir.path();
  int preprocessing = 0, parsing = 0, last_line = 0, total = 0;
  ParseMonitor watch;
  watch.progress = [&](const ParseProgress& at) {
    if (at.stage == ParseProgress::Stage::Preprocessing) {
      ++preprocessing;
      CHECK(at.file.ends_with("many.h"));
    } else {
      ++parsing;
      CHECK(at.line >= last_line);
      last_line = at.line;
      total = at.total;
    }
  };
  auto editor = empty_archive("many");
  auto done = parse_into(*editor, job, "many", &watch);
  REQUIRE(done);
  CHECK(done->ok);
  CHECK(preprocessing > 0);
  CHECK(parsing > 0);
  CHECK(total > 1500);
  CHECK(done->made.at("structure") == 1500);
  CHECK(done->count == editor->types().listed().size());
  CHECK(editor->undo_names().front() == "Parse C Source");

  std::atomic<bool> stop{true};
  ParseMonitor canceled;
  canceled.cancel = &stop;
  auto again = empty_archive("again");
  const auto steps = again->undo_names();
  auto stopped = parse_into(*again, job, "again", &canceled);
  REQUIRE_FALSE(stopped);
  CHECK(stopped.error().code == Errc::Canceled);
  CHECK(again->types().listed().empty());
  CHECK(again->undo_names() == steps);
  // Canceled in the C parser, after the preprocessor got through.
  std::atomic<bool> later{false};
  ParseMonitor midway;
  midway.cancel = &later;
  midway.progress = [&](const ParseProgress& at) {
    if (at.stage == ParseProgress::Stage::Parsing) later = true;
  };
  auto third = empty_archive("third");
  auto halted = parse_into(*third, job, "third", &midway);
  REQUIRE_FALSE(halted);
  CHECK(halted.error().code == Errc::Canceled);
  CHECK(third->types().listed().empty());
  // The standards mode: the same structures, and canceled the same way.
  ParseJob standard = job;
  standard.mode = ParseMode::Standard;
  auto fourth = empty_archive("fourth");
  auto made = parse_into(*fourth, standard, "fourth");
  REQUIRE(made);
  CHECK(made->ok);
  CHECK(made->made.at("structure") == 1500);
  auto fifth = empty_archive("fifth");
  auto stopped_standard = parse_into(*fifth, standard, "fifth", &canceled);
  REQUIRE_FALSE(stopped_standard);
  CHECK(stopped_standard.error().code == Errc::Canceled);
  CHECK(fifth->types().listed().empty());
}

TEST_CASE("cparse: profiles are written as Ghidra writes them, and copied to the user's on the first edit") {
  const test::TempDir dir;
  // A shipped profile's shape: files, options, include paths, language, a blank line, compiler.
  const std::string text = "a.h\nsub\\b.h\n\n-DX=1\n-D_Y=\"two words\"\n\nC:\\inc\n\nx86:LE:32:default\n\ngcc\n";
  CHECK(write_profile(read_profile(text)) == text);
  ParserProfile bare;
  bare.files = {"only.h"};
  CHECK(write_profile(bare) == "only.h\n\n\n\n");
  CHECK(read_profile(write_profile(bare)).files == bare.files);

  const auto shipped_dir = dir.path() / "shipped", user_dir = dir.path() / "mine";
  std::filesystem::create_directories(shipped_dir);
  dir.write("shipped/clib.prf", text);
  dir.write("shipped/notes.txt", "not a profile");
  auto listed = list_profiles(shipped_dir, user_dir);
  REQUIRE(listed.size() == 1);
  CHECK(listed[0].name == "clib");
  CHECK(listed[0].origin == ProfileOrigin::Shipped);
  CHECK(profile_mode(listed[0], ProfileExtras{{}, ParseMode::Standard}, ParseMode::Standard) == ParseMode::Ghidra);

  // A shipped profile's maps are kept without copying it.
  ProfileExtras maps{{{"C:\\inc", "/usr/include"}}, std::nullopt};
  REQUIRE(save_extras(extras_file(user_dir, listed[0]), maps));
  CHECK(load_extras(extras_file(user_dir, listed[0])).value().maps == maps.maps);
  CHECK(load_extras(user_dir / "none.toml").value().maps.empty());

  auto copy = copy_to_user(listed[0], user_dir);
  REQUIRE(copy);
  CHECK(copy->name == "clib");
  CHECK(copy->origin == ProfileOrigin::User);
  auto again = copy_to_user(listed[0], user_dir);
  REQUIRE(again);
  CHECK(again->name == "clib (2)");
  const auto extras = load_extras(extras_file(user_dir, *copy));
  REQUIRE(extras);
  CHECK(extras->mode == ParseMode::Ghidra);
  CHECK(extras->maps == maps.maps);
  CHECK(profile_mode(*copy, *extras, ParseMode::Standard) == ParseMode::Ghidra);
  CHECK(profile_mode(*copy, ProfileExtras{}, ParseMode::Standard) == ParseMode::Standard);
  CHECK(load_profile(copy->file).value().include_paths == std::vector<std::string>{"C:\\inc"});
  listed = list_profiles(shipped_dir, user_dir);
  REQUIRE(listed.size() == 3);
  CHECK(listed[1].name == "clib");
  CHECK(listed[2].name == "clib (2)");

  auto renamed = rename_user_profile(user_dir, *again, "mine");
  REQUIRE(renamed);
  CHECK(std::filesystem::exists(extras_file(user_dir, *renamed)));
  CHECK_FALSE(rename_user_profile(user_dir, *renamed, "clib"));
  CHECK_FALSE(rename_user_profile(user_dir, listed[0], "x"));
  REQUIRE(delete_user_profile(user_dir, *renamed));
  CHECK_FALSE(std::filesystem::exists(renamed->file));
  CHECK_FALSE(std::filesystem::exists(extras_file(user_dir, *renamed)));
  CHECK_FALSE(delete_user_profile(user_dir, listed[0]));
}

TEST_CASE("cparse: a parse's predefined macros are the target compiler's") {
  CHECK(predefined_sets().size() >= 20);
  const auto id = [](const PredefinedSet* s) { return s != nullptr ? std::string(s->id) : std::string("none"); };
  CHECK(id(choose_predefined("x86:LE:64:default", "gcc")) == "gcc-x86_64-linux");
  CHECK(id(choose_predefined("x86:LE:64:default", "windows")) == "msvc-x86_64");
  CHECK(id(choose_predefined("x86:LE:32:default", "windows")) == "msvc-i686");
  CHECK(id(choose_predefined("x86:LE:32:default", "windows", "gcc")) == "gcc-i686-mingw");
  CHECK(id(choose_predefined("x86:LE:64:default", "gcc", "clang")) == "clang-x86_64-macos");
  CHECK(id(choose_predefined("AARCH64:LE:64:v8A", "default")) == "gcc-aarch64-linux");
  CHECK(id(choose_predefined("MIPS:BE:32:default", "default")) == "clang-mips-linux");
  CHECK(id(choose_predefined("PowerPC:BE:64:default", "default")) == "clang-ppc64-linux");
  CHECK(id(choose_predefined("x86:LE:64:default", "gcc", "none")) == "none");
  CHECK(id(choose_predefined("6502:LE:16:default", "default")) == "none");
  // MSVC's own: no clang or GNU macros, and its version.
  const PredefinedSet* msvc = predefined_set("msvc-x86_64");
  REQUIRE(msvc != nullptr);
  CHECK(msvc->text.find("#define _MSC_VER 1929\n") != std::string_view::npos);
  CHECK(msvc->text.find("#define _WIN64 1\n") != std::string_view::npos);
  CHECK(msvc->text.find("__clang__") == std::string_view::npos);
  CHECK(msvc->text.find("__GNUC__") == std::string_view::npos);
  const PredefinedSet* gcc = predefined_set("gcc-x86_64-linux");
  REQUIRE(gcc != nullptr);
  CHECK(gcc->text.find("#define __x86_64__ 1\n") != std::string_view::npos);
  CHECK(gcc->text.find("#define __SIZEOF_LONG__ 8\n") != std::string_view::npos);
  CHECK(standard_predefines().find("#define __STDC_VERSION__ 201710L\n") != std::string_view::npos);
}

namespace {
/// The standards mode's preprocessor over files in `dir`: its output's tokens (markers left out) and messages.
std::pair<std::string, std::string> standard_pp(const test::TempDir& dir, std::vector<std::string> files, std::vector<std::string> options = {},
                                                std::string predefined = "gcc-x86_64-linux") {
  ParseJob job;
  job.more_files = std::move(files);
  job.more_options = std::move(options);
  job.more_include_paths = {(dir.path() / "inc").string(), (dir.path() / "sys").string()};
  job.working_dir = dir.path();
  job.mode = ParseMode::Standard;
  StandardOptions o;
  o.predefined = std::move(predefined);
  auto r = standard_preprocess(job, o);
  REQUIRE(r);
  std::string text;
  std::size_t at = 0;
  while (at < r->output.size()) {
    const auto nl = r->output.find('\n', at);
    const std::string line = r->output.substr(at, nl - at);
    at = nl == std::string::npos ? r->output.size() : nl + 1;
    if (line.starts_with("# ") || line.empty()) continue;
    text += (text.empty() ? "" : " ") + line;
  }
  return {text, r->messages};
}
}  // namespace

TEST_CASE("cparse: the standards mode's preprocessor expands macros as tokens") {
  const test::TempDir dir;
  std::filesystem::create_directories(dir.path() / "inc");
  std::filesystem::create_directories(dir.path() / "sys");
  // C17 6.10.3.5's examples, GNU's and C23's variadics, # and ##, and #if in full.
  dir.write("m.h",
            "#define x 3\n#define f(a) f(x * (a))\n#undef x\n#define x 2\n#define g f\n#define z z[0]\n#define h g(~\n"
            "#define m(a) a(w)\n#define w 0,1\n#define t(a) a\n#define p() int\n#define q(x) x\n#define r(x,y) x ## y\n#define str(x) # x\n"
            "f(y+1) + f(f(z)) % t(t(g)(0) + t)(1);\ng(x+(3,4)-w) | h 5) & m\n(f)^m(m);\np() i[q()] = { q(1), r(2,3), r(4,), r(,5), r(,) };\n"
            "char c[2][6] = { str(hello), str() };\n"
            "#define V(...) v(0 __VA_OPT__(,) __VA_ARGS__)\nV(a,b) V()\n#define e(fmt, args...) pr(fmt, ## args)\ne(1) e(2, 3)\n"
            "#if 0xffffffffffffffff == -1 && -1 < 0 && -1 > 0u && (1 || 1/0) && !(0 && 1/0) && '\\377' < 0 && defined(V)\nyes\n#else\nno\n#endif\n"
            "#define D defined(x)\n#if D\nmacro_defined\n#endif\n");
  auto [text, messages] = standard_pp(dir, {(dir.path() / "m.h").string()});
  CHECK(messages == "");
  CHECK(text ==
        "f(2 * (y+1)) + f(2 * (f(2 * (z[0])))) % f(2 * (0)) + t(1); f(2 * (2 +(3,4)-0,1)) | f(2 * (~ 5)) & f(2 * (0,1)) ^m(0,1); "
        "int i[] = { 1, 23, 4, 5, }; char c[2][6] = { \"hello\", \"\" }; v(0 , a,b) v(0) pr(1) pr(2, 3) yes macro_defined");
}

TEST_CASE("cparse: the standards mode's preprocessor includes as GCC does, and reports errors and goes on") {
  const test::TempDir dir;
  std::filesystem::create_directories(dir.path() / "inc");
  std::filesystem::create_directories(dir.path() / "sys");
  dir.write("inc/a.h", "#pragma once\nonce_a\n#include_next <a.h>\n");
  dir.write("sys/a.h", "next_a\n");
  dir.write("inc/g.h", "#ifndef G_H\n#define G_H\nguarded\n#endif\n");
  dir.write("inc/e.h", "#ifndef E_H\n#define E_H\n#else\nelse_part\n#endif\n");
  dir.write("main.h",
            "#include <a.h>\n#include \"a.h\"\n#include <g.h>\n#include <g.h>\n#include <e.h>\n#include <e.h>\n#include <missing.h>\n"
            "#if __has_include(<g.h>) && !__has_include(<nope.h>) && defined(__has_include)\nhas\n#endif\n"
            "#bogus\n#if 1 +\n#endif\n#error stop here\nafter __LINE__\n#line 100 \"renamed.h\"\nline __LINE__ __FILE__\n"
            "#pragma pack(push, 4)\n#pragma GCC system_header\nend\n");
  auto [text, messages] = standard_pp(dir, {(dir.path() / "main.h").string()});
  CHECK(text == "once_a next_a guarded else_part has after 15 line 100 \"renamed.h\" #pragma pack(push, 4) end");
  CHECK(messages.find("main.h:7:2: error: missing.h: No such file or directory") != std::string::npos);
  CHECK(messages.find("main.h:11:2: error: invalid preprocessing directive #bogus") != std::string::npos);
  CHECK(messages.find("error: #error stop here") != std::string::npos);
  // A message in an included file says what included it.
  dir.write("inc/bad.h", "#if\n#endif\n");
  dir.write("outer.h", "\n#include <bad.h>\n");
  auto [t2, m2] = standard_pp(dir, {(dir.path() / "outer.h").string()});
  CHECK(m2.starts_with("In file included from " + (dir.path() / "outer.h").string() + ":2:\n"));
  // The error limit stops it.
  std::string many;
  for (int i = 0; i < 150; ++i) many += "#bogus\n";
  dir.write("many.h", many);
  auto [t3, m3] = standard_pp(dir, {(dir.path() / "many.h").string()});
  CHECK(m3.find("too many errors (100)") != std::string::npos);
}

TEST_CASE("cparse: MSVC's predefined set leaves __STDC__ out, and its operators as MSVC has them") {
  const test::TempDir dir;
  std::filesystem::create_directories(dir.path() / "inc");
  std::filesystem::create_directories(dir.path() / "sys");
  dir.write("s.h",
            "#ifdef __STDC__\nstdc\n#endif\n#ifdef _MSC_VER\nmsvc\n#endif\n#ifdef __has_builtin\nhas_builtin\n#endif\n"
            "#if defined(__has_feature) && __has_feature(c_static_assert)\nfeature\n#endif\n");
  CHECK(standard_pp(dir, {(dir.path() / "s.h").string()}, {}, "msvc-x86_64").first == "msvc");
  CHECK(standard_pp(dir, {(dir.path() / "s.h").string()}, {}, "gcc-x86_64-linux").first == "stdc has_builtin feature");
  CHECK(standard_pp(dir, {(dir.path() / "s.h").string()}, {}, "none").first == "stdc");
}

namespace {
namespace c17 = geryon::cparse::c17;

/// One of the layout cases, its records made afresh (each target lays them out again).
std::shared_ptr<c17::Record> layout_case(std::string_view name) {
  using c17::CK;
  const auto t = [](CK k) { return c17::CType::make(k); };
  struct M {
    std::string name;
    c17::CTypePtr type;
    int bits = -1;
    int align = 0;
  };
  const auto record = [](std::vector<M> ms, bool is_union = false) {
    auto r = std::make_shared<c17::Record>();
    r->tag = "S";
    r->is_union = is_union;
    r->complete = true;
    for (M& m : ms) r->members.push_back({.name = m.name, .type = m.type, .bits = m.bits, .align = m.align});
    return r;
  };
  const auto of = [](std::shared_ptr<c17::Record> r) {
    auto ty = c17::CType::make(CK::Record);
    ty->record = std::move(r);
    return ty;
  };
  const auto enum_of = [](std::vector<std::pair<std::string, std::int64_t>> values) {
    auto e = std::make_shared<c17::EnumDef>();
    e->tag = "E";
    e->complete = true;
    e->values = std::move(values);
    auto ty = c17::CType::make(CK::Enum);
    ty->enumdef = e;
    return ty;
  };
  if (name == "bf_after_char") return record({{"a", t(CK::Char)}, {"b", t(CK::Int), 20}});
  if (name == "zero_width") return record({{"a", t(CK::Char)}, {"", t(CK::Int), 0}, {"b", t(CK::Char)}});
  if (name == "mixed_types") return record({{"a", t(CK::Char), 1}, {"b", t(CK::Int), 1}});
  if (name == "excess_span") return record({{"a", t(CK::Char)}, {"b", t(CK::Char)}, {"c", t(CK::Char)}, {"d", t(CK::Int), 17}});
  if (name == "packed_bf") {
    auto r = record({{"c", t(CK::Char)}, {"x", t(CK::Int), 31}});
    r->packed = true;
    return r;
  }
  if (name == "pack2") {
    auto r = record({{"c", t(CK::Char)}, {"d", t(CK::Double)}});
    r->pack = 2;
    return r;
  }
  if (name == "llong") return record({{"c", t(CK::Char)}, {"x", t(CK::LLong)}, {"d", t(CK::Double)}});
  if (name == "flex") return record({{"n", t(CK::Int)}, {"data", c17::CType::make(CK::Array, t(CK::Char))}});
  if (name == "union") return record({{"c", t(CK::Char)}, {"i", t(CK::Int), 3}, {"d", t(CK::Double)}}, true);
  if (name == "packed_aligned") {
    auto r = record({{"c", t(CK::Char)}, {"i", t(CK::Int), -1, 2}});
    r->packed = true;
    return r;
  }
  if (name == "ms_runs") return record({{"a", t(CK::Char), 4}, {"b", t(CK::Char), 4}, {"c", t(CK::Short), 4}, {"d", t(CK::Int)}});
  if (name == "ms_zero_after_bf") return record({{"a", t(CK::Char), 3}, {"", t(CK::Int), 0}, {"b", t(CK::Char)}});
  if (name == "unnamed_bf_align") return record({{"a", t(CK::Char)}, {"", t(CK::Int), 3}});
  if (name == "aligned_struct") {
    auto r = record({{"c", t(CK::Char)}});
    r->align = 16;
    return r;
  }
  if (name == "pack1_bf") {
    auto r = record({{"c", t(CK::Char)}, {"x", t(CK::Int), 12}, {"y", t(CK::Short), 9}});
    r->pack = 1;
    return r;
  }
  if (name == "enum_small") return record({{"c", t(CK::Char)}, {"e", enum_of({{"A", 1}, {"B", 2}})}});
  if (name == "enum_big") return record({{"c", t(CK::Char)}, {"e", enum_of({{"A", 1}, {"B", 0x100000000LL}})}});
  if (name == "nested") {
    auto inner = record({{"c", t(CK::Char)}, {"s", t(CK::Short)}});
    inner->tag = "I";
    return record({{"a", t(CK::Char)}, {"i", of(inner)}, {"l", t(CK::Long)}});
  }
  if (name == "ldouble") return record({{"c", t(CK::Char)}, {"d", t(CK::LDouble)}});
  if (name == "required_under_pack") {
    // MSVC: a declared alignment isn't capped by #pragma pack; GCC caps it.
    auto inner = record({{"x", t(CK::Int)}});
    inner->tag = "I";
    inner->align = 16;
    auto r = record({{"a", t(CK::Int)}, {"i", of(inner)}});
    r->pack = 4;
    return r;
  }
  if (name == "ms_zero_union") {
    // MSVC: a union of zero-length arrays is as big as its alignment.
    auto u = record({{"x", c17::CType::make(CK::Array, t(CK::Char))}, {"y", c17::CType::make(CK::Array, t(CK::Int))}}, true);
    u->tag = "";
    for (auto& m : u->members) m.type->count = 0;
    return record({{"a", t(CK::Int)}, {"b", t(CK::Int)}, {"u", of(u)}});
  }
  return nullptr;
}

struct LayoutExpected {
  const char* name;
  const char* set;
  std::int64_t size;
  int align;
  std::vector<std::pair<std::string, std::int64_t>> bits;  ///< each member's first bit
};
}  // namespace

TEST_CASE("cparse: the standards mode lays structures out as the target's compiler does") {
  // What x86_64-linux-gnu-gcc, i686-linux-gnu-gcc, aarch64-linux-gnu-gcc, arm-linux-gnueabihf-gcc
  // and clang for *-pc-windows-msvc and hexagon made of the same declarations (GCC 15, Clang 21):
  // each structure's size and alignment and its members' first bits.
  const std::vector<LayoutExpected> expected = {
    {"bf_after_char", "gcc-x86_64-linux", 4, 4, {{"b", 8}}},
    {"bf_after_char", "gcc-i686-linux", 4, 4, {{"b", 8}}},
    {"bf_after_char", "gcc-aarch64-linux", 4, 4, {{"b", 8}}},
    {"bf_after_char", "gcc-arm-linux", 4, 4, {{"b", 8}}},
    {"bf_after_char", "msvc-x86_64", 8, 4, {{"b", 32}}},
    {"bf_after_char", "msvc-i686", 8, 4, {{"b", 32}}},
    {"bf_after_char", "clang-hexagon", 4, 4, {{"b", 8}}},
    {"zero_width", "gcc-x86_64-linux", 5, 1, {{"b", 32}}},
    {"zero_width", "gcc-i686-linux", 5, 1, {{"b", 32}}},
    {"zero_width", "gcc-aarch64-linux", 8, 4, {{"b", 32}}},
    {"zero_width", "gcc-arm-linux", 8, 4, {{"b", 32}}},
    {"zero_width", "msvc-x86_64", 2, 1, {{"b", 8}}},
    {"zero_width", "msvc-i686", 2, 1, {{"b", 8}}},
    {"zero_width", "clang-hexagon", 5, 1, {{"b", 32}}},
    {"mixed_types", "gcc-x86_64-linux", 4, 4, {{"a", 0}, {"b", 1}}},
    {"mixed_types", "gcc-i686-linux", 4, 4, {{"a", 0}, {"b", 1}}},
    {"mixed_types", "gcc-aarch64-linux", 4, 4, {{"a", 0}, {"b", 1}}},
    {"mixed_types", "gcc-arm-linux", 4, 4, {{"a", 0}, {"b", 1}}},
    {"mixed_types", "msvc-x86_64", 8, 4, {{"a", 0}, {"b", 32}}},
    {"mixed_types", "msvc-i686", 8, 4, {{"a", 0}, {"b", 32}}},
    {"mixed_types", "clang-hexagon", 4, 4, {{"a", 0}, {"b", 1}}},
    {"excess_span", "gcc-x86_64-linux", 8, 4, {{"d", 32}}},
    {"excess_span", "gcc-i686-linux", 8, 4, {{"d", 32}}},
    {"excess_span", "gcc-aarch64-linux", 8, 4, {{"d", 32}}},
    {"excess_span", "gcc-arm-linux", 8, 4, {{"d", 32}}},
    {"excess_span", "msvc-x86_64", 8, 4, {{"d", 32}}},
    {"excess_span", "msvc-i686", 8, 4, {{"d", 32}}},
    {"excess_span", "clang-hexagon", 8, 4, {{"d", 32}}},
    {"packed_bf", "gcc-x86_64-linux", 5, 1, {{"x", 8}}},
    {"packed_bf", "gcc-i686-linux", 5, 1, {{"x", 8}}},
    {"packed_bf", "gcc-aarch64-linux", 5, 1, {{"x", 8}}},
    {"packed_bf", "gcc-arm-linux", 5, 1, {{"x", 8}}},
    {"packed_bf", "msvc-x86_64", 5, 1, {{"x", 8}}},
    {"packed_bf", "msvc-i686", 5, 1, {{"x", 8}}},
    {"packed_bf", "clang-hexagon", 5, 1, {{"x", 8}}},
    {"pack2", "gcc-x86_64-linux", 10, 2, {{"d", 16}}},
    {"pack2", "gcc-i686-linux", 10, 2, {{"d", 16}}},
    {"pack2", "gcc-aarch64-linux", 10, 2, {{"d", 16}}},
    {"pack2", "gcc-arm-linux", 10, 2, {{"d", 16}}},
    {"pack2", "msvc-x86_64", 10, 2, {{"d", 16}}},
    {"pack2", "msvc-i686", 10, 2, {{"d", 16}}},
    {"pack2", "clang-hexagon", 10, 2, {{"d", 16}}},
    {"llong", "gcc-x86_64-linux", 24, 8, {{"x", 64}, {"d", 128}}},
    {"llong", "gcc-i686-linux", 20, 4, {{"x", 32}, {"d", 96}}},
    {"llong", "gcc-aarch64-linux", 24, 8, {{"x", 64}, {"d", 128}}},
    {"llong", "gcc-arm-linux", 24, 8, {{"x", 64}, {"d", 128}}},
    {"llong", "msvc-x86_64", 24, 8, {{"x", 64}, {"d", 128}}},
    {"llong", "msvc-i686", 24, 8, {{"x", 64}, {"d", 128}}},
    {"llong", "clang-hexagon", 24, 8, {{"x", 64}, {"d", 128}}},
    {"flex", "gcc-x86_64-linux", 4, 4, {{"data", 32}}},
    {"flex", "gcc-i686-linux", 4, 4, {{"data", 32}}},
    {"flex", "gcc-aarch64-linux", 4, 4, {{"data", 32}}},
    {"flex", "gcc-arm-linux", 4, 4, {{"data", 32}}},
    {"flex", "msvc-x86_64", 4, 4, {{"data", 32}}},
    {"flex", "msvc-i686", 4, 4, {{"data", 32}}},
    {"flex", "clang-hexagon", 4, 4, {{"data", 32}}},
    {"union", "gcc-x86_64-linux", 8, 8, {}},
    {"union", "gcc-i686-linux", 8, 4, {}},
    {"union", "gcc-aarch64-linux", 8, 8, {}},
    {"union", "gcc-arm-linux", 8, 8, {}},
    {"union", "msvc-x86_64", 8, 8, {}},
    {"union", "msvc-i686", 8, 8, {}},
    {"union", "clang-hexagon", 8, 8, {}},
    {"packed_aligned", "gcc-x86_64-linux", 6, 2, {{"i", 16}}},
    {"packed_aligned", "gcc-i686-linux", 6, 2, {{"i", 16}}},
    {"packed_aligned", "gcc-aarch64-linux", 6, 2, {{"i", 16}}},
    {"packed_aligned", "gcc-arm-linux", 6, 2, {{"i", 16}}},
    {"packed_aligned", "msvc-x86_64", 6, 2, {{"i", 16}}},
    {"packed_aligned", "msvc-i686", 6, 2, {{"i", 16}}},
    {"packed_aligned", "clang-hexagon", 6, 2, {{"i", 16}}},
    {"ms_runs", "gcc-x86_64-linux", 8, 4, {{"d", 32}, {"a", 0}, {"b", 4}, {"c", 8}}},
    {"ms_runs", "gcc-i686-linux", 8, 4, {{"d", 32}, {"a", 0}, {"b", 4}, {"c", 8}}},
    {"ms_runs", "gcc-aarch64-linux", 8, 4, {{"d", 32}, {"a", 0}, {"b", 4}, {"c", 8}}},
    {"ms_runs", "gcc-arm-linux", 8, 4, {{"d", 32}, {"a", 0}, {"b", 4}, {"c", 8}}},
    {"ms_runs", "msvc-x86_64", 8, 4, {{"d", 32}, {"a", 0}, {"b", 4}, {"c", 16}}},
    {"ms_runs", "msvc-i686", 8, 4, {{"d", 32}, {"a", 0}, {"b", 4}, {"c", 16}}},
    {"ms_runs", "clang-hexagon", 8, 4, {{"d", 32}, {"a", 0}, {"b", 4}, {"c", 8}}},
    {"ms_zero_after_bf", "gcc-x86_64-linux", 5, 1, {{"b", 32}}},
    {"ms_zero_after_bf", "gcc-i686-linux", 5, 1, {{"b", 32}}},
    {"ms_zero_after_bf", "gcc-aarch64-linux", 8, 4, {{"b", 32}}},
    {"ms_zero_after_bf", "gcc-arm-linux", 8, 4, {{"b", 32}}},
    {"ms_zero_after_bf", "msvc-x86_64", 8, 4, {{"b", 32}}},
    {"ms_zero_after_bf", "msvc-i686", 8, 4, {{"b", 32}}},
    {"ms_zero_after_bf", "clang-hexagon", 5, 1, {{"b", 32}}},
    {"unnamed_bf_align", "gcc-x86_64-linux", 2, 1, {}},
    {"unnamed_bf_align", "gcc-i686-linux", 2, 1, {}},
    {"unnamed_bf_align", "gcc-aarch64-linux", 4, 4, {}},
    {"unnamed_bf_align", "gcc-arm-linux", 4, 4, {}},
    {"unnamed_bf_align", "msvc-x86_64", 8, 4, {}},
    {"unnamed_bf_align", "msvc-i686", 8, 4, {}},
    {"unnamed_bf_align", "clang-hexagon", 2, 1, {}},
    {"aligned_struct", "gcc-x86_64-linux", 16, 16, {}},
    {"aligned_struct", "gcc-i686-linux", 16, 16, {}},
    {"aligned_struct", "gcc-aarch64-linux", 16, 16, {}},
    {"aligned_struct", "gcc-arm-linux", 16, 16, {}},
    {"aligned_struct", "msvc-x86_64", 16, 16, {}},
    {"aligned_struct", "msvc-i686", 16, 16, {}},
    {"aligned_struct", "clang-hexagon", 16, 16, {}},
    {"pack1_bf", "gcc-x86_64-linux", 4, 1, {{"x", 8}, {"y", 20}}},
    {"pack1_bf", "gcc-i686-linux", 4, 1, {{"x", 8}, {"y", 20}}},
    {"pack1_bf", "gcc-aarch64-linux", 4, 1, {{"x", 8}, {"y", 20}}},
    {"pack1_bf", "gcc-arm-linux", 4, 1, {{"x", 8}, {"y", 20}}},
    {"pack1_bf", "msvc-x86_64", 7, 1, {{"x", 8}, {"y", 40}}},
    {"pack1_bf", "msvc-i686", 7, 1, {{"x", 8}, {"y", 40}}},
    {"pack1_bf", "clang-hexagon", 4, 1, {{"x", 8}, {"y", 20}}},
    {"enum_small", "gcc-x86_64-linux", 8, 4, {{"e", 32}}},
    {"enum_small", "gcc-i686-linux", 8, 4, {{"e", 32}}},
    {"enum_small", "gcc-aarch64-linux", 8, 4, {{"e", 32}}},
    {"enum_small", "gcc-arm-linux", 8, 4, {{"e", 32}}},
    {"enum_small", "msvc-x86_64", 8, 4, {{"e", 32}}},
    {"enum_small", "msvc-i686", 8, 4, {{"e", 32}}},
    {"enum_small", "clang-hexagon", 2, 1, {{"e", 8}}},
    {"enum_big", "gcc-x86_64-linux", 16, 8, {{"e", 64}}},
    {"enum_big", "gcc-i686-linux", 12, 4, {{"e", 32}}},
    {"enum_big", "gcc-aarch64-linux", 16, 8, {{"e", 64}}},
    {"enum_big", "gcc-arm-linux", 16, 8, {{"e", 64}}},
    {"enum_big", "msvc-x86_64", 8, 4, {{"e", 32}}},
    {"enum_big", "msvc-i686", 8, 4, {{"e", 32}}},
    {"enum_big", "clang-hexagon", 16, 8, {{"e", 64}}},
    {"nested", "gcc-x86_64-linux", 16, 8, {{"i", 16}, {"l", 64}}},
    {"nested", "gcc-i686-linux", 12, 4, {{"i", 16}, {"l", 64}}},
    {"nested", "gcc-aarch64-linux", 16, 8, {{"i", 16}, {"l", 64}}},
    {"nested", "gcc-arm-linux", 12, 4, {{"i", 16}, {"l", 64}}},
    {"nested", "msvc-x86_64", 12, 4, {{"i", 16}, {"l", 64}}},
    {"nested", "msvc-i686", 12, 4, {{"i", 16}, {"l", 64}}},
    {"nested", "clang-hexagon", 12, 4, {{"i", 16}, {"l", 64}}},
    {"ldouble", "gcc-x86_64-linux", 32, 16, {{"d", 128}}},
    {"ldouble", "gcc-i686-linux", 16, 4, {{"d", 32}}},
    {"ldouble", "gcc-aarch64-linux", 32, 16, {{"d", 128}}},
    {"ldouble", "gcc-arm-linux", 16, 8, {{"d", 64}}},
    {"ldouble", "msvc-x86_64", 16, 8, {{"d", 64}}},
    {"ldouble", "msvc-i686", 16, 8, {{"d", 64}}},
    {"ldouble", "clang-hexagon", 16, 8, {{"d", 64}}},
    {"required_under_pack", "gcc-x86_64-linux", 20, 4, {{"i", 32}}},
    {"required_under_pack", "gcc-i686-linux", 20, 4, {{"i", 32}}},
    {"required_under_pack", "gcc-aarch64-linux", 20, 4, {{"i", 32}}},
    {"required_under_pack", "gcc-arm-linux", 20, 4, {{"i", 32}}},
    {"required_under_pack", "msvc-x86_64", 32, 16, {{"i", 128}}},
    {"required_under_pack", "msvc-i686", 32, 16, {{"i", 128}}},
    {"required_under_pack", "clang-hexagon", 20, 4, {{"i", 32}}},
    {"ms_zero_union", "gcc-x86_64-linux", 8, 4, {{"u", 64}}},
    {"ms_zero_union", "gcc-i686-linux", 8, 4, {{"u", 64}}},
    {"ms_zero_union", "gcc-aarch64-linux", 8, 4, {{"u", 64}}},
    {"ms_zero_union", "gcc-arm-linux", 8, 4, {{"u", 64}}},
    {"ms_zero_union", "msvc-x86_64", 12, 4, {{"u", 64}}},
    {"ms_zero_union", "msvc-i686", 12, 4, {{"u", 64}}},
    {"ms_zero_union", "clang-hexagon", 8, 4, {{"u", 64}}},
  };
  for (const LayoutExpected& e : expected) {
    CAPTURE(e.name);
    CAPTURE(e.set);
    const PredefinedSet* set = predefined_set(e.set);
    REQUIRE(set != nullptr);
    const c17::Target target = c17::Target::from_set(*set);
    auto r = layout_case(e.name);
    REQUIRE(r != nullptr);
    c17::lay_out(*r, target);
    CHECK(r->size == e.size);
    CHECK(r->alignment == e.align);
    for (const auto& [member, bit] : e.bits) {
      CAPTURE(member);
      const auto it = std::ranges::find_if(r->members, [&](const c17::Member& m) { return m.name == member; });
      REQUIRE(it != r->members.end());
      CHECK(it->offset * 8 + it->bit_offset == bit);
      // A bit-field's unit holds it.
      if (it->bits > 0) CHECK(it->bit_offset + it->bits <= it->unit * 8);
    }
  }
}

TEST_CASE("cparse: the standards mode makes Ghidra's types of a header, pointers back at a structure kept") {
  const test::TempDir dir;
  dir.write("s.h",
            "struct node { struct node *next; int v; };\n"
            "struct A { struct B *b; };\n"
            "struct B { struct A *a; int x; };\n"
            "char *(*fret(int))(double);\n"
            "typedef struct { char a; } *PANON, ANON;\n"
            "union { int x; } anon_var;\n"
            "typedef __int8 i8;\n"
            "#define ANSWER (6 * 7)\n"
            "#define NOT_A_NUMBER \"text\"\n");
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "s", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  ParseJob job;
  job.mode = ParseMode::Standard;
  job.more_files = {(dir.path() / "s.h").string()};
  job.working_dir = dir.path();
  auto parsed = parse_into(**editor, job, "s");
  REQUIRE(parsed);
  CHECK(parsed->errors == 1);  // __int8 without MSVC's set
  const auto& types = (*editor)->types();
  const auto component_type = [&](std::string_view composite, std::string_view member) -> std::string {
    const program::DataTypeRecord* rec = types.listed_named(composite);
    if (rec == nullptr) return "(no " + std::string(composite) + ")";
    for (const auto& c : rec->components) {
      if (c.name == member) return types.path(c.type);
    }
    return "(no member)";
  };
  // A pointer back at the structure being defined, and between two, are pointers to them.
  CHECK(component_type("/s.h/node", "next") == "/s.h/node *");
  CHECK(component_type("/s.h/A", "b") == "/s.h/B *");
  CHECK(component_type("/s.h/B", "a") == "/s.h/A *");
  // Only the declarator's own function takes its name; the one it returns is _func_N.
  CHECK(types.listed_named("/s.h/functions/fret") != nullptr);
  // A typedef names its anonymous structure; one only a variable has isn't made; one with an error isn't.
  CHECK(types.listed_named("/s.h/ANON") != nullptr);
  CHECK(types.listed_named("/s.h/i8") == nullptr);
  // A macro that's an integer constant expression is a define_NAME enum.
  CHECK(types.listed_named("/s.h/defines/define_ANSWER") != nullptr);
  CHECK(types.listed_named("/s.h/defines/define_NOT_A_NUMBER") == nullptr);
}

TEST_CASE("cparse: under MSVC's sets a header is found in another case, as on Windows") {
  const test::TempDir dir;
  std::filesystem::create_directories(dir.path() / "inc/Sub");
  std::filesystem::create_directories(dir.path() / "sys");
  dir.write("inc/Windows.h", "windows\n");
  dir.write("inc/Sub/DriverSpecs.h", "driverspecs\n");
  dir.write("w.h", "#include <windows.h>\n#include <sub\\driverspecs.h>\n");
  // MSVC finds them, Windows' file system ignoring case and taking a backslash as a separator.
  const auto [msvc, msvc_messages] = standard_pp(dir, {(dir.path() / "w.h").string()}, {}, "msvc-x86_64");
  CHECK(msvc == "windows driverspecs");
  CHECK(msvc_messages.empty());
  // GCC on Linux doesn't.
  const auto [gcc, gcc_messages] = standard_pp(dir, {(dir.path() / "w.h").string()}, {}, "gcc-x86_64-linux");
  CHECK(gcc.empty());
  CHECK(gcc_messages.find("windows.h: No such file") != std::string::npos);
}

TEST_CASE("cparse: a type written as C for the Data Types preview, its type names linked") {
  test::TempDir dir;
  Parsed p = parse_text(dir, "t.h", R"(
typedef struct node {
  int value;
  struct node *next;
  char name[8];
  void (*cb)(int, char *);
  unsigned flags : 3;
  unsigned more : 5;
  long long wide;
} node_t;
enum color { RED, GREEN = 5, BLUE = -1 };
typedef int (*cmp_fn)(const void *, const void *);
union u { int i; float f; };
)");
  const program::DataTypeManager& types = p.editor->types();
  const auto text = [&](std::string_view path, program::TypeTextOptions options = {}) {
    const program::DataTypeRecord* t = types.listed_named(path);
    REQUIRE_MESSAGE(t != nullptr, std::string(path));
    return program::plain_text(program::type_as_c(types, t->id, options));
  };
  const std::string node = text("/t.h/node");
  CHECK(node.starts_with("struct node {\n"));
  CHECK(node.find("/* 0x00 4 */ int value;\n") != std::string::npos);
  CHECK(node.find(" node *next;\n") != std::string::npos);
  CHECK(node.find(" char name[8];\n") != std::string::npos);
  CHECK(node.find(" void (*cb)(int, char *);\n") != std::string::npos);
  CHECK(node.find(":0 3b */ uint flags : 3;\n") != std::string::npos);
  CHECK(node.find(":3 5b */ uint more : 5;\n") != std::string::npos);
  CHECK(node.find("bytes of padding") != std::string::npos);  // before the long long
  CHECK(node.find("};") != std::string::npos);
  CHECK(node.find("/* size " + std::to_string(types.length(types.listed_named("/t.h/node")->id)) + ", alignment ") != std::string::npos);
  // Without offsets and sizes, just the C.
  const std::string bare = text("/t.h/node", {.offsets = false, .sizes = false});
  CHECK(bare.find("    int value;\n") != std::string::npos);
  CHECK(bare.find("/*") == std::string::npos);
  // The member's type is a link to the structure.
  const auto lines = program::type_as_c(types, types.listed_named("/t.h/node")->id);
  bool linked = false;
  for (const program::TypeLine& line : lines) {
    for (const program::TypeSpan& span : line) {
      if (span.kind == program::TypeSpan::Kind::Type && span.text == "node") linked = span.type == types.listed_named("/t.h/node")->id;
    }
  }
  CHECK(linked);

  const std::string color = text("/t.h/color");
  // Its values by value, as EnumDB.getNames gives them.
  CHECK(color == "enum color {\n    BLUE = -0x1,\n    RED = 0x0,\n    GREEN = 0x5\n}; /* size 4 */\n");
  CHECK(text("/t.h/color", {.hex = false}).find("    GREEN = 5\n") != std::string::npos);

  CHECK(text("/t.h/node_t").starts_with("typedef node node_t;"));
  CHECK(text("/t.h/cmp_fn").starts_with("typedef int (*cmp_fn)(void *, void *);"));
  // A pointer to an array (Ghidra's parser makes `int (*rows)[4]` an array; the type is made here).
  std::int64_t rows = 0;
  REQUIRE(p.editor->step("rows", [&]() -> Result<void> {
    auto spec = p.editor->parse_type("int[4] *");
    if (!spec) return std::unexpected(spec.error());
    auto id = p.editor->resolve_type(*spec);
    if (!id) return std::unexpected(id.error());
    rows = *id;
    return {};
  }));
  CHECK(program::plain_text({program::declaration(p.editor->types(), rows, "rows")}) == "int (*rows)[4]\n");
  const std::string u = text("/t.h/u");
  CHECK(u.find("union u {\n") == 0);
  CHECK(u.find("/* 0x00 4 */ float f;") != std::string::npos);
  CHECK(u.find("undefined bytes") == std::string::npos);
}

TEST_CASE("cparse: a macro expansion Ghidra grinds through can be canceled") {
  // A function-like macro whose body calls it again: Ghidra's DefineTable replaces it until its
  // 900000th replacement, the text growing each time (the fuzzer's find). Cancel reaches in there.
  const test::TempDir dir;
  dir.write("grind.h", "#define CAT(a,b) a##b STR(x)nt CAT(foo,bar)(const char *s);\nint CAT(foo,bar)(const char *s);\n");
  ParseJob job;
  job.more_files = {(dir.path() / "grind.h").string()};
  job.working_dir = dir.path();
  std::atomic<bool> stop{false};
  int seen = 0;
  ParseMonitor monitor;
  monitor.cancel = &stop;
  monitor.progress = [&](const ParseProgress&) {
    if (++seen == 3) stop = true;
  };
  auto editor = empty_archive("grind");
  auto parsed = parse_into(*editor, job, "grind", &monitor);
  REQUIRE_FALSE(parsed);
  CHECK(parsed.error().code == Errc::Canceled);
  CHECK(editor->types().listed().empty());
}

TEST_CASE("cparse: a declarator the parser's lookahead backtracks through for ever can be canceled") {
  // The fuzzer's find: parentheses nested in a declarator. The generated parser's
  // syntactic lookahead tries each way in again at every level, about twice the time per level
  // (14 levels 0.8 s), as JavaCC's Java does in Ghidra; forty is for ever. Cancel reaches in there.
  const test::TempDir dir;
  dir.write("nest.h", "struct noesds t{ cnt" + std::string(40, '(') + "x; }truct noes{ds .t{ int x;\n");
  ParseJob job;
  job.more_files = {(dir.path() / "nest.h").string()};
  job.working_dir = dir.path();
  std::atomic<bool> stop{false};
  int seen = 0;
  ParseMonitor monitor;
  monitor.cancel = &stop;
  monitor.progress = [&](const ParseProgress&) {
    if (++seen == 3) stop = true;
  };
  auto editor = empty_archive("nest");
  auto parsed = parse_into(*editor, job, "nest", &monitor);
  REQUIRE_FALSE(parsed);
  CHECK(parsed.error().code == Errc::Canceled);
  CHECK(editor->types().listed().empty());
}

TEST_CASE("cparse: what the header fuzzer found parses or stops when canceled") {
  // tests/fuzz/regressions/types_fuzz, each read as the fuzzer reads it: the first byte picks the
  // mode (and whether the standards mode predefines its set), a parse is canceled after a second.
  // Its third kind, an AI's answer about a type, has none yet.
  int headers = 0;
  for (const auto& file : std::filesystem::directory_iterator(std::filesystem::path(GERYON_FUZZ_REGRESSIONS) / "types_fuzz")) {
    INFO(file.path().string());
    std::ifstream in(file.path(), std::ios::binary);
    const std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (data.empty() || static_cast<unsigned char>(data[0]) % 3 == 2) continue;
    ++headers;
    const test::TempDir dir;
    dir.write("fuzz.h", data.substr(1));
    ParseJob job;
    job.more_files = {(dir.path() / "fuzz.h").string()};
    job.working_dir = dir.path();
    job.mode = static_cast<unsigned char>(data[0]) % 3 == 0 ? ParseMode::Ghidra : ParseMode::Standard;
    if ((static_cast<unsigned char>(data[0]) & 0x80) == 0) job.standard.predefined = "none";
    std::atomic<bool> stop{false};
    const auto started = std::chrono::steady_clock::now();
    ParseMonitor monitor;
    monitor.cancel = &stop;
    monitor.progress = [&](const ParseProgress&) {
      if (std::chrono::steady_clock::now() - started > std::chrono::seconds(1)) stop = true;
    };
    auto editor = empty_archive("fuzz");
    (void)parse_into(*editor, job, "fuzz", &monitor);
    CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(30));
  }
  CHECK(headers > 0);
}

TEST_CASE("cparse: an action Java would call through null ends the parse as Java's NullPointerException does") {
  // The fuzzer's find: `struct node {*e snxt; ...` reaches Pointer() with no declaration, whose
  // action calls dec.getDataType(). Ghidra's parse ends there in a ParseException (the oracle's
  // parse-check: equal), where the port called through a null pointer.
  const test::TempDir dir;
  dir.write("npe.h", std::string("struct node {*e snxt; iNt v; };iruct Aa\xf5\xf4\xf4\xf4\xf4\xf4\xf4\xf4\xf4\xf4\xf4\xf4\xf4\xf4\xf4\xf4\n"
                                 "int CAT(f\xf4\xf4\xf4\xf4\xf4\xf4\xf4\xf4o;\n"));
  ParseJob job;
  job.more_files = {(dir.path() / "npe.h").string()};
  job.working_dir = dir.path();
  auto editor = empty_archive("npe");
  auto parsed = parse_into(*editor, job, "npe");
  REQUIRE(parsed);
  CHECK_FALSE(parsed->ok);
  REQUIRE(parsed->thrown.has_value());
  CHECK(parsed->thrown->starts_with("ghidra.app.util.cparser.C.ParseException: C Parser:  Problem Parsing."));
}
