// Export: each format over a corpus program, read back.

#include <doctest/doctest.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>

#include "geryon/base/hash.hh"
#include "geryon/db/database.hh"
#include "geryon/db/packed.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/export/c_helpers.hh"
#include "geryon/export/export.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/packed.hh"
#include "geryon/program/symbols.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/project/project.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"

using namespace geryon;

namespace {

struct Opened {
  std::optional<lang::LanguageRegistry> languages;
  std::unique_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> model;
  std::filesystem::path item;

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
    item = found->data_dir;
    auto db = db::Database::open(found->data_dir, {});
    REQUIRE(db);
    auto registry = lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
    REQUIRE(registry);
    languages = std::move(*registry);
    auto read = program::Program::open(std::move(*db), name, *languages, *install->profile);
    REQUIRE(read);
    program = std::move(*read);
    auto listed = listing::ListingModel::open(*program, listing::ListingModel::default_config(*program));
    REQUIRE(listed);
    model = std::move(*listed);
    return true;
  }

  [[nodiscard]] exporting::Source source() const {
    exporting::Source s;
    s.program = program.get();
    s.model = model.get();
    const std::filesystem::path dir = item;
    s.buffer_file = [dir] { return db::current_buffer_file(dir); };
    return s;
  }
};

std::string text_of(const std::filesystem::path& p) {
  std::ifstream in(p, std::ios::binary);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::vector<std::string> lines_of(const std::filesystem::path& p) {
  std::vector<std::string> out;
  std::ifstream in(p);
  for (std::string line; std::getline(in, line);) out.push_back(line);
  return out;
}

std::vector<std::uint8_t> bytes_of_hex(std::string_view hex) {
  std::vector<std::uint8_t> out;
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2) out.push_back(static_cast<std::uint8_t>(std::stoul(std::string(hex.substr(i, 2)), nullptr, 16)));
  return out;
}

}  // namespace

TEST_CASE("each export format writes what its readers take back") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  const program::Program& p = *o.program;
  test::TempDir dir;
  const auto run = [&](const std::string& format, std::map<std::string, std::string> options = {}, std::optional<program::AddressSet> within = {}) {
    exporting::Request r;
    r.format = format;
    r.out = dir.path() / ("hello." + format);
    r.options = std::move(options);
    r.within = std::move(within);
    auto done = exporting::run(o.source(), r);
    REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
    CHECK_FALSE(std::filesystem::exists(r.out.string() + ".part"));
    return r.out;
  };

  // GZF: the program, packed as ItemSerializer packs it.
  const auto gzf = run("gzf");
  auto header = db::read_packed_header(gzf);
  REQUIRE(header);
  CHECK(header->item_name == "hello");
  CHECK(header->content_type == "Program");
  CHECK(header->file_type == 0);
  auto unpacked = db::Database::open(gzf, {});
  REQUIRE(unpacked);
  auto again = program::Program::open(std::move(*unpacked), "hello", *o.languages, *test::real_ghidra()->profile);
  REQUIRE(again);
  CHECK((*again)->blocks().size() == p.blocks().size());

  // Imported into a project as it's packed; a second time, as Loaded.save meets a taken name:
  // refused, or kept beside it as "hello.0".
  auto made = project::Project::create({dir.path(), "into"});
  REQUIRE(made);
  CHECK(importer::is_packed_program(gzf));
  auto first_import = importer::import_packed(**made, gzf, "/", *o.languages, *test::real_ghidra()->profile, {});
  REQUIRE_MESSAGE(first_import, (first_import ? "" : first_import.error().message));
  CHECK(first_import->path == "/hello");
  auto refused = importer::import_packed(**made, gzf, "/", *o.languages, *test::real_ghidra()->profile, {});
  REQUIRE_FALSE(refused);
  CHECK(refused.error().message == "Found conflicting program file in project: /hello");
  auto second_import = importer::import_packed(**made, gzf, "/", *o.languages, *test::real_ghidra()->profile, {}, {}, importer::ImportRequest::OnConflict::KeepBoth);
  REQUIRE(second_import);
  CHECK(second_import->path == "/hello.0");
  // GzfLoader.getPreferredFileName: named for the file, less ".gzf", not as it's packed; Geryon also
  // takes a packed program without the extension, named for the whole file.
  std::filesystem::copy_file(gzf, dir.path() / "renamed.GZF");
  std::filesystem::copy_file(gzf, dir.path() / "bare.packed");
  CHECK(importer::packed_program_name(dir.path() / "renamed.GZF") == "renamed");
  auto renamed = importer::import_packed(**made, dir.path() / "renamed.GZF", "/", *o.languages, *test::real_ghidra()->profile, {});
  REQUIRE_MESSAGE(renamed, (renamed ? "" : renamed.error().message));
  CHECK(renamed->path == "/renamed");
  CHECK(importer::is_packed_program(dir.path() / "bare.packed"));
  auto bare = importer::import_packed(**made, dir.path() / "bare.packed", "/", *o.languages, *test::real_ghidra()->profile, {});
  REQUIRE_MESSAGE(bare, (bare ? "" : bare.error().message));
  CHECK(bare->path == "/bare.packed");
  {
    auto item = (*made)->file_system("idata")->item("/", "hello");
    REQUIRE(item);
    auto db = db::Database::open(item->data_dir, {});
    REQUIRE(db);
    auto imported = program::Program::open(std::move(*db), "hello", *o.languages, *test::real_ghidra()->profile);
    REQUIRE(imported);
    CHECK((*imported)->blocks().size() == p.blocks().size());
    CHECK((*imported)->file_bytes().size() == p.file_bytes().size());
    CHECK((*imported)->name() == p.name());
  }

  // The original file: its MD5 is the one the import kept; unmodified, the same with no patches.
  const std::string file = text_of(run("original"));
  const std::optional<std::string> md5 = p.option("Program Information", "Executable MD5");
  REQUIRE(md5);
  CHECK(md5_hex(std::as_bytes(std::span(file.data(), file.size()))) == *md5);
  CHECK(text_of(run("original", {{"modified", "false"}})) == file);

  // Raw: initialized memory end to end; a selection's alone.
  const std::string raw = text_of(run("raw"));
  CHECK(raw.size() == p.all_initialized().count());
  const program::AddressSet::Range first = p.all_initialized().ranges().front();
  std::vector<std::byte> head(16);
  REQUIRE(p.read(first.first, head));
  CHECK(std::memcmp(raw.data(), head.data(), 16) == 0);
  program::AddressSet eight;
  eight.add(first.first, program::Address{first.first.space, first.first.offset + 7});
  CHECK(text_of(run("raw", {}, eight)).size() == 8);

  // Intel HEX: each record's checksum, and the bytes where they say, as memory has them.
  const auto check_ihex = [&](const std::vector<std::string>& lines, int size, bool align) {
    std::uint64_t upper = 0;
    std::map<std::uint64_t, std::uint8_t> got;
    bool start = false, eof = false;
    for (const std::string& line : lines) {
      REQUIRE(line.starts_with(':'));
      const std::vector<std::uint8_t> b = bytes_of_hex(std::string_view(line).substr(1));
      unsigned sum = 0;
      for (const std::uint8_t x : b) sum += x;
      CHECK_MESSAGE((sum & 0xff) == 0, line);
      const int len = b[0], type = b[3];
      const std::uint64_t offset = (static_cast<std::uint64_t>(b[1]) << 8) | b[2];
      if (type == 4) upper = ((static_cast<std::uint64_t>(b[4]) << 8) | b[5]) << 16;
      if (type == 0) {
        if (align) CHECK(len == size);
        for (int i = 0; i < len; ++i) got[upper + offset + static_cast<std::uint64_t>(i)] = b[4 + static_cast<std::size_t>(i)];
      }
      if (type == 5) start = true;
      if (type == 1) eof = true;
    }
    CHECK(eof);
    CHECK(start);
    CHECK(lines.back() == ":00000001FF");
    std::size_t matched = 0;
    for (const auto& [a, v] : got) {
      std::array<std::byte, 1> m{};
      REQUIRE(p.read(program::Address{p.addresses().default_space(), a}, m));
      matched += static_cast<std::uint8_t>(m[0]) == v ? 1 : 0;
    }
    CHECK(matched == got.size());
    return got.size();
  };
  const std::size_t all = check_ihex(lines_of(run("ihex")), 16, false);
  CHECK(all > 0);
  CHECK(check_ihex(lines_of(run("ihex", {{"record_size", "32"}, {"align", "true"}})), 32, true) <= all);

  // S-records: checksums, the count record, the end with the entry.
  const std::vector<std::string> s = lines_of(run("srec"));
  REQUIRE(s.size() > 3);
  CHECK(s.front().starts_with("S0"));
  int data = 0;
  for (const std::string& line : s) {
    const std::vector<std::uint8_t> b = bytes_of_hex(std::string_view(line).substr(2));
    unsigned sum = 0;
    for (const std::uint8_t x : b) sum += x;
    CHECK_MESSAGE((sum & 0xff) == 0xff, line);
    if (line[1] >= '1' && line[1] <= '3') ++data;
  }
  CHECK(s[s.size() - 2].starts_with("S5"));
  CHECK(std::stoi(s[s.size() - 2].substr(4, 4), nullptr, 16) == data);
  CHECK((s.back().starts_with("S7") || s.back().starts_with("S8") || s.back().starts_with("S9")));

  // Refused: a selection for GZF; an unknown format. Stopped: nothing left behind.
  exporting::Request bad;
  bad.format = "gzf";
  bad.out = dir.path() / "x.gzf";
  bad.within = eight;
  CHECK_FALSE(exporting::run(o.source(), bad));
  bad.format = "nope";
  bad.within.reset();
  CHECK_FALSE(exporting::run(o.source(), bad));
  exporting::Request stopped;
  stopped.format = "raw";
  stopped.out = dir.path() / "stopped.bin";
  stopped.progress = [](double) { return false; };
  auto halted = exporting::run(o.source(), stopped);
  REQUIRE_FALSE(halted);
  CHECK(halted.error().code == Errc::Canceled);
  CHECK_FALSE(std::filesystem::exists(stopped.out));
  CHECK_FALSE(std::filesystem::exists(stopped.out.string() + ".part"));
}

TEST_CASE("XML is Ghidra's XML: its document type, its sections in order, the bytes beside it") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  const program::Program& p = *o.program;
  test::TempDir dir;
  const auto run = [&](const std::string& name, std::map<std::string, std::string> options = {}) {
    exporting::Request r;
    r.format = "xml";
    r.out = dir.path() / name;
    r.options = std::move(options);
    auto done = exporting::run(o.source(), r);
    REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
    return r.out;
  };
  const auto xml = run("hello.xml");
  const std::string text = text_of(xml);
  CHECK(text.starts_with("<?xml version=\"1.0\" standalone=\"yes\"?>\n"));
  // The sections in ProgramXmlMgr's order.
  std::vector<std::string> sections;
  for (const std::string& line : lines_of(xml)) {
    if (line.size() > 5 && line.starts_with("    <") && line[5] != '/' && line[5] != ' ') sections.push_back(line.substr(5, line.find_first_of(" />", 5) - 5));
  }
  CHECK(sections == std::vector<std::string>{"INFO_SOURCE", "PROCESSOR", "DATATYPES", "MEMORY_MAP", "REGISTER_VALUES", "CODE", "DATA", "EQUATES",
                                             "COMMENTS", "PROPERTIES", "BOOKMARKS", "PROGRAM_TREES", "PROGRAM_ENTRY_POINTS", "RELOCATION_TABLE",
                                             "SYMBOL_TABLE", "FUNCTIONS", "MARKUP", "EXT_LIBRARY_TABLE"});
  CHECK(text.find("<PROGRAM NAME=\"hello\"") != std::string::npos);
  CHECK(text.find("<PROCESSOR NAME=\"x86\" LANGUAGE_PROVIDER=\"x86:LE:64:default:gcc\" ENDIAN=\"little\" />") != std::string::npos);
  CHECK(text.find("<FUNCTION ENTRY_POINT=\"00101080\" NAME=\"main\" LIBRARY_FUNCTION=\"n\">") != std::string::npos);
  // Geryon wrote it; the user's name only when asked for.
  CHECK(text.find("<INFO_SOURCE TOOL=\"Geryon ") != std::string::npos);
  CHECK(text.find("USER=") == std::string::npos);
  // The initialized blocks' bytes, end to end, in the .bytes file.
  std::uint64_t initialized = 0;
  for (const program::MemoryBlock& b : p.blocks()) {
    if (b.initialized()) initialized += b.length;
  }
  CHECK(std::filesystem::file_size(dir.path() / "hello.bytes") == initialized);
  CHECK(text.find("FILE_NAME=\"hello.bytes\" FILE_OFFSET=\"0x0\"") != std::string::npos);

  // A section left out, and the user's name asked for.
  const std::string less = text_of(run("less.xml", {{"data", "false"}, {"memory_contents", "false"}, {"user", "true"}}));
  CHECK(less.find("<DATATYPES") == std::string::npos);
  CHECK(less.find("<DATA>") == std::string::npos);
  CHECK(less.find("<MEMORY_CONTENTS") == std::string::npos);
  CHECK_FALSE(std::filesystem::exists(dir.path() / "less.bytes"));
  if (std::getenv("USER") != nullptr) CHECK(less.find("<INFO_SOURCE USER=\"") != std::string::npos);
}

TEST_CASE("the listing exports as it shows, as text and as HTML") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  listing::ListingModel& m = *o.model;
  const program::Function* main_function = nullptr;
  for (const program::Function& f : m.functions().all()) {
    if (f.symbol != nullptr && m.symbols().name(*f.symbol) == "main") main_function = &f;
  }
  REQUIRE(main_function != nullptr);
  const auto& body = main_function->body;
  program::AddressSet within;
  for (const auto& [first, last] : body) within.add(first, last);
  test::TempDir dir;
  const auto run = [&](const std::string& format, std::map<std::string, std::string> options = {}, std::optional<program::AddressSet> scope = {}) {
    exporting::Request r;
    r.format = format;
    r.out = dir.path() / ("hello." + format);
    r.options = std::move(options);
    r.within = std::move(scope);
    auto done = exporting::run(o.source(), r);
    REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
    return std::pair{r.out, *done};
  };

  // Text: each instruction's line has its address, then its mnemonic further along; the
  // function's plate is a box of '*'s; nothing ends in a space.
  const auto [text, report] = run("text", {}, within);
  const std::vector<std::string> lines = lines_of(text);
  REQUIRE_FALSE(lines.empty());
  bool plate = false;
  for (const std::string& line : lines) {
    CHECK_MESSAGE((line.empty() || line.back() != ' '), line);
    plate = plate || line.find("********") != std::string::npos;
  }
  CHECK(plate);
  int instructions = 0;
  for (const auto& [first, last] : body) {
    for (auto a = m.containing(first); a && *a <= last; a = m.after(*a)) {
      if (!m.is_instruction(*a)) continue;
      ++instructions;
      const std::string at = program::ghidra_address_string(*a);
      const std::string mnemonic = m.code_unit_text(*a).substr(0, m.code_unit_text(*a).find(' '));
      bool found = false;
      for (const std::string& line : lines) {
        const auto p = line.find(at);
        if (p != std::string::npos && line.find(mnemonic, p + at.size()) != std::string::npos) found = true;
      }
      CHECK_MESSAGE(found, (at + " " + mnemonic));
    }
  }
  CHECK(instructions > 3);
  // The whole program has more.
  CHECK(lines_of(run("text").first).size() > lines.size());

  // HTML: a page, an anchor for every code unit, every link to an anchor in it, text escaped.
  const auto [html_path, html_report] = run("html", {{"theme", "current"}}, within);
  CHECK(html_report.notes.size() == 1);  // no window, no theme: the print colors
  const std::string html = text_of(html_path);
  CHECK(html.starts_with("<!doctype html>"));
  CHECK(html.find("</pre></body></html>") != std::string::npos);
  CHECK(html.find("&lt;RETURN&gt;") != std::string::npos);
  CHECK(html.find("<RETURN>") == std::string::npos);
  const auto anchors = [](const std::string& page) {
    std::set<std::string> ids, hrefs;
    for (std::size_t p = page.find("id=\""); p != std::string::npos; p = page.find("id=\"", p + 1)) ids.insert(page.substr(p + 4, page.find('"', p + 4) - p - 4));
    for (std::size_t p = page.find("href=\"#"); p != std::string::npos; p = page.find("href=\"#", p + 1)) hrefs.insert(page.substr(p + 7, page.find('"', p + 7) - p - 7));
    return std::pair{ids, hrefs};
  };
  const auto [ids, hrefs] = anchors(html);
  CHECK(static_cast<int>(ids.size()) >= instructions);
  for (const std::string& h : hrefs) CHECK_MESSAGE(ids.contains(h), h);
  // The whole program's references (its xrefs) lead to anchors in it.
  const auto [all_ids, all_hrefs] = anchors(text_of(run("html").first));
  CHECK(all_hrefs.size() > 10);
  for (const std::string& h : all_hrefs) CHECK_MESSAGE(all_ids.contains(h), h);
  // Links off: none.
  CHECK(text_of(run("html", {{"links", "false"}}).first).find("href=") == std::string::npos);
  // The print colors: a class for mnemonics.
  CHECK(html.find(".s" + std::to_string(static_cast<int>(listing::Style::Mnemonic)) + "{color:#0033b3}") != std::string::npos);
}

TEST_CASE("the decompiler's helpers mean in C what they mean in p-code") {
  using K = exporting::CHelper::Kind;
  // A name says its sizes only up to two digits: CONCAT106 is 10 and 6, or 1 and 06.
  CHECK_FALSE(exporting::c_helper("CONCAT106"));
  const auto concat = exporting::c_helper("CONCAT106", {10, 6, 16});
  REQUIRE(concat);
  CHECK(concat->kind == K::Concat);
  CHECK(concat->a == 10);
  CHECK(concat->b == 6);
  CHECK_FALSE(exporting::c_helper("CONCAT106", {1, 6, 7}));  // sizes that aren't the name's
  const auto sub = exporting::c_helper("SUB1611", {16, 8, 11});
  REQUIRE(sub);
  CHECK(sub->kind == K::Sub);
  CHECK(sub->b == 11);
  CHECK(exporting::c_helper("SCARRY4")->kind == K::Scarry);
  CHECK(exporting::c_helper("SBORROW2")->a == 2);
  CHECK(exporting::c_helper("SEXT48")->kind == K::Sext);
  CHECK(exporting::c_helper("unkbyte10")->kind == K::MadeType);
  CHECK(exporting::c_helper("undefined4")->kind == K::Builtin);
  CHECK(exporting::c_helper("NAN")->kind == K::NanValue);
  CHECK(exporting::c_helper("NAN", {8, 0, 1})->kind == K::FloatNan);
  CHECK_FALSE(exporting::c_helper("main"));
  CHECK_FALSE(exporting::c_helper("unkint0"));

  std::set<exporting::CHelper> used;
  const std::vector<std::pair<std::string, std::array<int, 3>>> names = {
      {"CONCAT44", {4, 4, 8}},  {"CONCAT31", {3, 1, 4}},  {"CONCAT13", {1, 3, 4}}, {"CONCAT88", {8, 8, 16}}, {"SUB84", {8, 8, 4}},
      {"SUB83", {8, 8, 3}},     {"SUB168", {16, 8, 8}},   {"ZEXT48", {4, 0, 8}},   {"ZEXT36", {3, 0, 6}},   {"SEXT48", {4, 0, 8}},
      {"SEXT36", {3, 0, 6}},    {"SEXT12", {1, 0, 2}},    {"CARRY4", {4, 4, 1}},   {"CARRY3", {3, 3, 1}},   {"SCARRY4", {4, 4, 1}},
      {"SCARRY1", {1, 1, 1}},   {"SBORROW4", {4, 4, 1}},  {"SBORROW2", {2, 2, 1}}, {"POPCOUNT", {8, 0, 4}}, {"LZCOUNT", {4, 0, 4}},
      {"ABS", {8, 0, 8}},       {"NAN", {8, 0, 1}},       {"unkbyte10", {}},       {"unkint3", {}},         {"undefined4", {}},
      {"code", {}},             {"halt_baddata", {}},
  };
  for (const auto& [name, sizes] : names) {
    auto h = exporting::c_helper(name, sizes);
    REQUIRE_MESSAGE(h, name);
    used.insert(*h);
  }
  used.insert({K::Convention, "__stdcall", 0, 0});
  const std::string defs = exporting::c_helper_definitions(used, {"undefined4"}, false);
  CHECK(defs.find("undefined4") == std::string::npos);  // the types define it
  CHECK(defs.find("typedef void code();") != std::string::npos);
  CHECK(defs.find("void halt_baddata(void);") != std::string::npos);
  CHECK(exporting::c_helper_definitions({}, {}, false).empty());
  CHECK(exporting::c_helper_definitions(used, {}, true).find("// What the decompiler") == 0);

  // Compiled and run, where there's a C compiler: each as C computes it, against p-code's value.
  const char* cc_env = std::getenv("CC");
  const std::string cc = cc_env != nullptr && *cc_env != '\0' ? cc_env : "cc";
  if (std::system((cc + " --version > /dev/null 2>&1").c_str()) != 0) {
    MESSAGE("no C compiler (cc, or CC): the definitions aren't compiled");
    return;
  }
  test::TempDir dir;
  std::ofstream(dir.path() / "helpers.c") << defs << R"(
#include <stdio.h>
__stdcall int one(void) { return 1; }
int main(void) {
  double z = 0.0;
  printf("%llx\n", (unsigned long long)CONCAT44(0x12345678u, 0x9abcdef0u));
  printf("%llx\n", (unsigned long long)CONCAT31(0xabcdef12u, 0x34));
  printf("%llx\n", (unsigned long long)CONCAT13(0x1ff, 0x12345678u));
#ifdef GY_INT128
  printf("%llx\n", (unsigned long long)SUB168(CONCAT88(0x1111u, 0x2222u), 8));
  printf("%llx\n", (unsigned long long)SUB168(CONCAT88(0x1111u, 0x2222u), 0));
#else
  printf("1111\n2222\n"); /* no 128-bit integers here: CONCAT88 and SUB168 aren't defined */
#endif
  printf("%llx\n", (unsigned long long)SUB84(0x1122334455667788ULL, 4));
  printf("%llx\n", (unsigned long long)SUB84(0x1122334455667788ULL, 0));
  printf("%llx\n", (unsigned long long)SUB83(0x1122334455667788ULL, 1));
  printf("%llx\n", (unsigned long long)ZEXT48(0xffffffffu));
  printf("%llx\n", (unsigned long long)ZEXT36(0xff123456u));
  printf("%lld\n", (long long)SEXT48(0x80000000u));
  printf("%lld\n", (long long)SEXT36(0x800000u));
  printf("%lld\n", (long long)SEXT36(0x7fffffu));
  printf("%lld\n", (long long)SEXT12(0x80));
  printf("%d %d %d %d\n", CARRY4(0xffffffffu, 1), CARRY4(1, 2), CARRY3(0xffffff, 1), CARRY3(0x7fffff, 1));
  printf("%d %d %d %d\n", SCARRY4(0x7fffffff, 1), SCARRY4(0xffffffffu, 1), SCARRY1(0x7f, 1), SCARRY1(0x80, 0x80));
  printf("%d %d %d %d\n", SBORROW4(0x80000000u, 1), SBORROW4(5, 3), SBORROW2(0x8000, 1), SBORROW2(0, 0x8000));
  printf("%d %d %d %d\n", POPCOUNT(0xf0f0), LZCOUNT((gy_u32)1), LZCOUNT((gy_u64)1), LZCOUNT((gy_u8)0x10));
  printf("%g %d %d\n", ABS(-2.5), NAN(z / z), NAN(1.5));
  printf("%d %d %d\n", (int)sizeof(unkint3), (int)(sizeof(unkbyte10) >= 10), one());
  return 0;
}
)";
  const std::filesystem::path exe = dir.path() / "helpers";
  const std::string compile = cc + " -std=c11 -Wall -Wextra -Werror -o '" + exe.string() + "' '" + (dir.path() / "helpers.c").string() + "' 2>&1";
  REQUIRE(std::system(compile.c_str()) == 0);
  std::FILE* pipe = popen(("'" + exe.string() + "'").c_str(), "r");
  REQUIRE(pipe != nullptr);
  std::string got;
  for (char buf[256]; std::fgets(buf, sizeof buf, pipe) != nullptr;) got += buf;
  CHECK(pclose(pipe) == 0);
  CHECK(got ==
        "123456789abcdef0\n"
        "cdef1234\n"
        "ff345678\n"
        "1111\n"
        "2222\n"
        "11223344\n"
        "55667788\n"
        "556677\n"
        "ffffffff\n"
        "123456\n"
        "-2147483648\n"
        "-8388608\n"
        "8388607\n"
        "-128\n"
        "1 0 1 0\n"
        "1 0 1 1\n"
        "1 0 1 1\n"
        "8 31 63 3\n"
        "2.5 1 0\n"
        "4 1 1\n");
}

TEST_CASE("C export: each function decompiled, with the program's types, its globals and the helpers beside it") {
  Opened o;
  if (!o.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/globals_data")) return;
  const auto& install = test::real_ghidra();
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*install, tool).path.value_or(std::filesystem::path());
  }
  if (binary.empty()) {
    MESSAGE("no decompiler in the Ghidra install");
    return;
  }
  decomp::DecompilerPool::Options pool_options;
  pool_options.binary = binary;
  pool_options.processes = 2;
  pool_options.syntax_tree = false;  // the export asks for the tree it needs
  auto pool = decomp::DecompilerPool::open(*o.model, pool_options);
  REQUIRE(pool);
  auto editor = edit::Editor::open(*o.program, o.item);
  REQUIRE(editor);
  exporting::Source source = o.source();
  source.decompiler = [&]() -> Result<decomp::DecompilerPool*> { return pool->get(); };
  source.editor = [&]() -> Result<edit::Editor*> { return editor->get(); };
  test::TempDir dir;
  const auto run = [&](const std::string& name, std::map<std::string, std::string> options = {}, std::optional<program::AddressSet> within = {},
                       std::function<bool(double)> progress = {}) {
    exporting::Request r;
    r.format = "c";
    r.out = dir.path() / (name + ".c");
    r.options = std::move(options);
    r.within = std::move(within);
    r.progress = std::move(progress);
    return exporting::run(source, r);
  };
  const auto read = [&](const std::string& file) { return text_of(dir.path() / file); };

  auto done = run("globals_data");
  REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
  CHECK(done->notes.empty());
  CHECK_FALSE(std::filesystem::exists(dir.path() / "globals_data.c.part"));
  CHECK_FALSE(std::filesystem::exists(dir.path() / "globals_data.c.bodies.part"));
  const std::string h = read("globals_data.h");
  const std::string c = read("globals_data.c");
  CHECK(done->bytes == h.size() + c.size());
  // The header: guarded, the program's types, what the decompiler writes that C hasn't, prototypes.
  CHECK(h.find("#ifndef GLOBALS_DATA_H\n#define GLOBALS_DATA_H\n") != std::string::npos);
  CHECK(h.find("typedef dword u32;") != std::string::npos);
  CHECK(h.find("#ifndef processEntry\n#define processEntry\n#endif") != std::string::npos);
  CHECK(h.find("\nu32 crc4(uchar *p,size_t n);\n") != std::string::npos);
  CHECK(h.find("\nundefined __gmon_start__();\n") != std::string::npos);  // no instruction at its entry: a prototype alone
  // A thunk's external function has the thunk's name: one prototype.
  CHECK(h.find("\nvoid __cxa_finalize(void);\n") != std::string::npos);
  CHECK(h.find("\nundefined __cxa_finalize();\n") == std::string::npos);
  // The C: the header, the globals its functions use by address with the program's types, each
  // function headed by where it is.
  CHECK(c.find("#include \"globals_data.h\"\n") != std::string::npos);
  CHECK(c.find("\nu32 crc_table[16]; /* 00102020 */\nstruct entry registry[2]; /* 00103dc0 */\n") != std::string::npos);
  CHECK(c.find("\nlong zeroed_array[128]; /* 001040a0 */\n") != std::string::npos);
  CHECK(c.find(" main;") == std::string::npos);  // a function passed as a pointer isn't a variable
  CHECK(c.find("/* crc4 at 00101129 */\n\nu32 crc4(uchar *p,size_t n)\n") != std::string::npos);
  CHECK(c.find("crc_table[(p[i] ^ crc) & 0xf]") != std::string::npos);

  // No header: it's all in the C. C++ comments; no addresses.
  done = run("one", {{"header", "false"}, {"comment_style", "cplusplus"}, {"addresses", "false"}});
  REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
  CHECK_FALSE(std::filesystem::exists(dir.path() / "one.h"));
  const std::string one = read("one.c");
  CHECK(one.find("// one.c: globals_data, decompiled by Geryon") == 0);
  CHECK(one.find("#include") == std::string::npos);
  CHECK(one.find("typedef dword u32;") < one.find("u32 crc4(uchar *p,size_t n);"));
  CHECK(one.find("u32 crc4(uchar *p,size_t n);") < one.find("u32 crc_table[16];\n"));
  CHECK(one.find(" at 00101129") == std::string::npos);
  CHECK(one.find("// WARNING: ") != std::string::npos);  // the decompiler's own comments follow the style

  // Only the selection's functions; library code (thunks) left out; no types, globals or helpers.
  program::AddressSet within;
  within.add(*o.program->addresses().parse("101000"), *o.program->addresses().parse("101128"));
  done = run("part", {{"skip_library", "true"}, {"types", "false"}, {"globals", "false"}, {"helpers", "false"}}, within);
  REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
  const std::string part = read("part.c") + read("part.h");
  CHECK(part.find("__do_global_dtors_aux at 001010e0") != std::string::npos);
  CHECK(part.find("crc4") == std::string::npos);
  CHECK(part.find("__cxa_finalize at") == std::string::npos);  // thunks
  CHECK(part.find("frame_dummy at") == std::string::npos);
  CHECK(part.find("typedef") == std::string::npos);
  CHECK(part.find("processEntry\n#endif") == std::string::npos);
  CHECK(part.find("__dso_handle;") == std::string::npos);

  // Stopped part way: an error, and nothing written.
  int calls = 0;
  done = run("stopped", {}, {}, [&](double) { return ++calls < 3; });
  REQUIRE_FALSE(done);
  CHECK(done.error().code == Errc::Canceled);
  CHECK_FALSE(std::filesystem::exists(dir.path() / "stopped.c"));
  CHECK_FALSE(std::filesystem::exists(dir.path() / "stopped.h"));
  CHECK_FALSE(std::filesystem::exists(dir.path() / "stopped.c.bodies.part"));
  // A name ending .h would put the header over itself.
  done = [&] {
    exporting::Request r;
    r.format = "c";
    r.out = dir.path() / "x.h";
    return exporting::run(source, r);
  }();
  CHECK_FALSE(done);
}
