// Native imports: a new program as `new ProgramDB` makes one, loader options as
// analyzeHeadless sets them, and a raw binary imported into a project.

#include <doctest/doctest.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>

#include <archive.h>
#include <archive_entry.h>

#include "geryon/analysis/beside.hh"
#include "geryon/analysis/jni.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/program/data.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/base/hash.hh"
#include "geryon/db/database.hh"
#include "geryon/db/writer.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/importer/importer.hh"
#include "geryon/importer/importer_settings.hh"
#include "geryon/importer/set_language.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/loaders/container.hh"
#include "golang.hh"
#include "java_hash.hh"
#include "minimal_pe.hh"
#include "pe/demangle.hh"
#include "pe/dvrt.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/project/project_state.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"
#include "fuzz/trial_program.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pic.hh"
#include "geryon/formats/pdb/pdb.hh"
#include "ghidra_fixture.hh"
#include "pdb/applicator.hh"
#include "pdb/applicator_internal.hh"
#include "minimal_elf.hh"
#include "test_support.hh"

using namespace geryon;

namespace {

struct Install {
  lang::LanguageRegistry languages;
  lang::OpinionService opinions;
  const compat::Profile* profile = nullptr;
};

const Install* install() {
  static const std::optional<Install> loaded = []() -> std::optional<Install> {
    const auto& ghidra = test::real_ghidra();
    if (!ghidra || ghidra->profile == nullptr) return std::nullopt;
    auto languages = lang::LanguageRegistry::scan(ghidra->root / "Ghidra" / "Processors");
    auto opinions = lang::read_opinions(ghidra->root / "Ghidra");
    if (!languages || !opinions) return std::nullopt;
    Install i{std::move(*languages), {}, ghidra->profile};
    i.opinions = lang::OpinionService::build(*opinions, i.languages);
    return i;
  }();
  return loaded ? &*loaded : nullptr;
}

std::string option(const program::Program& p, std::string_view name) { return p.option("Program Information", name).value_or("<none>"); }

/// A COFF file header and one empty section header; TI's carries a target id.
std::string coff_object(std::uint16_t magic, const char* section, std::optional<std::uint16_t> target = std::nullopt) {
  std::string f;
  const auto put = [&](std::uint64_t v, int n) {
    for (int i = 0; i < n; ++i) f.push_back(static_cast<char>(i < 8 ? (v >> (8 * i)) & 0xff : 0));
  };
  put(magic, 2), put(1, 2), put(0, 4), put(0, 4), put(0, 4), put(0, 2), put(0, 2);
  if (target) put(*target, 2);
  std::string name(section);
  name.resize(8, '\0');
  f += name;
  f.resize(f.size() + (target ? 40 : 32), '\0');  // the rest of the header, TI COFF2's 48 bytes
  return f;
}

loaders::ByteProvider provider_of(const std::string& s, std::string name) {
  std::vector<std::byte> bytes(s.size());
  std::memcpy(bytes.data(), s.data(), s.size());
  return loaders::ByteProvider::from_bytes(std::move(bytes), std::move(name));
}

std::string slurp(const std::filesystem::path& file) {
  std::ifstream in(file, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

/// An ar member: its header, then the payload, padded to an even length.
std::string ar_member(std::string name, const std::string& payload) {
  name.resize(16, ' ');
  std::string size = std::to_string(payload.size());
  size.resize(10, ' ');
  return name + "0           0     0     100644  " + size + "`\n" + payload + (payload.size() % 2 != 0 ? "\n" : "");
}

}  // namespace

TEST_CASE("a new program starts with the tables and records Ghidra's do") {
  const Install* in = install();
  if (in == nullptr) return;
  const lang::LanguageDescription* x64 = in->languages.find("x86:LE:64:default");
  REQUIRE(x64 != nullptr);
  auto store = edit::create_program_database({"empty", x64->id, x64->version, "gcc"}, *in->profile, 1'700'000'000'000);
  REQUIRE(store.has_value());
  auto db = db::Database::open(*store);
  REQUIRE(db.has_value());
  // The release's tables, in its order, each index after its table.
  std::vector<std::pair<std::string, int>> made;
  for (const db::TableInfo& t : (*db)->tables()) made.emplace_back(t.name, t.indexed_column);
  REQUIRE(made.size() == in->profile->new_program_tables.size());
  for (std::size_t i = 0; i < made.size(); ++i) {
    CHECK(made[i].first == in->profile->new_program_tables[i].name);
    CHECK((made[i].second >= 0) == !in->profile->new_program_tables[i].indexed_column.empty());
  }
  auto program = program::Program::open(std::move(*db), "empty", in->languages, *in->profile);
  REQUIRE(program.has_value());
  CHECK((*program)->language_id() == "x86:LE:64:default");
  CHECK((*program)->compiler_spec_id() == "gcc");
  CHECK((*program)->db_version() == in->profile->program_db_version);
  CHECK((*program)->pointer_size() == 8);
  CHECK((*program)->blocks().empty());
  CHECK(option(**program, "Created With Ghidra Version") == in->profile->ghidra_version);
  CHECK(option(**program, "Date Created") == "1700000000000");

  // A language the profile has no data organization for can't be made.
  auto none = edit::create_program_database({"x", "nope:LE:8:none", "1.0", "default"}, *in->profile, 0);
  CHECK_FALSE(none.has_value());
}

TEST_CASE("loader options take analyzeHeadless's arguments") {
  const Install* in = install();
  if (in == nullptr) return;
  const lang::LanguageDescription* x64 = in->languages.find("x86:LE:64:default");
  REQUIRE(x64 != nullptr);
  auto language = loaders::Language::open(*x64, "gcc");
  REQUIRE(language.has_value());
  const loaders::Loader* binary = loaders::find_loader("Raw Binary");
  REQUIRE(binary != nullptr);
  const auto provider = loaders::ByteProvider::from_bytes(std::vector<std::byte>(64, std::byte{0x90}), "nops");
  const loaders::LoadSpec spec{"Raw Binary", 0, x64->id, "gcc", false, true};
  std::vector<loaders::Option> options = binary->default_options(provider, spec, language->get(), nullptr);
  const auto named = [&](std::string_view name) { return std::ranges::find(options, name, &loaders::Option::name); };
  REQUIRE(named("Base Address") != options.end());
  CHECK_FALSE(named("Base Address")->as_address().has_value());
  CHECK(named("Length")->as_long() == 64);
  CHECK(named("Base Address")->parse("ram:0x401000", language->get()));
  CHECK(named("Base Address")->as_address() == loaders::AddressValue{"ram", 0x401000});
  CHECK(named("Base Address")->parse("1000", language->get()));
  CHECK(named("Base Address")->as_address() == loaders::AddressValue{"ram", 0x1000});
  CHECK_FALSE(named("Base Address")->parse("nowhere:10", language->get()));
  CHECK(named("Length")->parse("0x20", language->get()));
  CHECK(named("Length")->as_long() == 0x20);
  CHECK_FALSE(named("Length")->parse("twenty", language->get()));
  CHECK(named(loaders::kApplyLabelsOption)->as_bool());
  CHECK_FALSE(binary->validate_options(provider, spec, options, **language, nullptr).has_value());
  CHECK(named("File Offset")->parse("40", language->get()));
  CHECK(binary->validate_options(provider, spec, options, **language, nullptr) ==
        "File Offset must be greater than or equal to 0 and less than file length 64 (0x40)");
  CHECK(named("File Offset")->parse("30", language->get()));
  CHECK(binary->validate_options(provider, spec, options, **language, nullptr) ==
        "File Offset + Length (0x50) too large; set length to 0x10");
}

TEST_CASE("a universal binary offers each Mach-O's preferred spec, an archive's members among them") {
  const Install* in = install();
  if (in == nullptr) return;
  // An x86-64 Mach-O header with no commands; an arm64 one inside an ar archive, behind a
  // symbol table member and with a BSD name.
  const auto header = [](std::uint32_t cputype, std::uint32_t subtype) {
    std::string h;
    for (const std::uint32_t v : {0xfeedfacfU, cputype, subtype, 6U, 0U, 0U, 0U, 0U}) {
      for (int i = 0; i < 4; ++i) h.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
    }
    return h;
  };
  const auto member = [](std::string name, const std::string& payload) {
    std::string m = name;
    m.resize(16, ' ');
    m += "0           0     0     100644  ";
    std::string size = std::to_string(payload.size());
    size.resize(10, ' ');
    return m + size + "`\n" + payload + (payload.size() % 2 != 0 ? "\n" : "");
  };
  const std::string x64 = header(0x01000007U, 3);
  const std::string archive = "!<arch>\n" + member("__.SYMDEF", std::string(8, '\0')) + member("#1/12", std::string("arm64.o\0\0\0\0\0", 12) + header(0x0100000cU, 0));
  const auto be = [](std::uint32_t v) {
    std::string b;
    for (int i = 3; i >= 0; --i) b.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
    return b;
  };
  std::string fat = be(0xcafebabeU) + be(2);
  fat += be(0x01000007U) + be(3) + be(0x1000) + be(static_cast<std::uint32_t>(x64.size())) + be(12);
  fat += be(0x0100000cU) + be(0) + be(0x2000) + be(static_cast<std::uint32_t>(archive.size())) + be(12);
  fat.resize(0x1000, '\0');
  fat += x64;
  fat.resize(0x2000, '\0');
  fat += archive;
  std::vector<std::byte> bytes(fat.size());
  std::memcpy(bytes.data(), fat.data(), fat.size());
  const auto provider = loaders::ByteProvider::from_bytes(std::move(bytes), "both.dylib");
  const loaders::Loader* macho = loaders::find_loader("Mac OS X Mach-O");
  REQUIRE(macho != nullptr);
  const loaders::Environment environment{in->languages, in->opinions, *in->profile};
  const std::vector<loaders::LoadSpec> specs = macho->find_load_specs(provider, environment);
  REQUIRE(specs.size() == 2);
  CHECK(specs[0].language == "x86:LE:64:default");
  CHECK(specs[0].compiler_spec == "gcc");
  CHECK(specs[1].language == "AARCH64:LE:64:AppleSilicon");
  CHECK(std::ranges::all_of(specs, &loaders::LoadSpec::preferred));

  // Without a Mach-O behind every arch, it's no universal binary at all.
  std::string bad = fat;
  bad[0x1000] = 'X';
  std::vector<std::byte> bad_bytes(bad.size());
  std::memcpy(bad_bytes.data(), bad.data(), bad.size());
  CHECK(macho->find_load_specs(loaders::ByteProvider::from_bytes(std::move(bad_bytes), "bad.dylib"), environment).empty());
}

TEST_CASE("a .COM file is a guess from its DOS calls, asked only when no other loader but Raw Binary takes it") {
  const Install* in = install();
  if (in == nullptr) return;
  const loaders::Loader* com = loaders::find_loader("Old-style DOS Executable (COM)");
  REQUIRE(com != nullptr);
  CHECK(com->is_fallback());
  const loaders::Environment environment{in->languages, in->opinions, *in->profile};
  // mov ah,9; int 21h scores 7, mov ax,4c00h; int 21h 6: twelve is enough. The scan stops two
  // bytes short of the end, as Java's does, so a ret follows.
  const std::string print = "\xb4\x09\xcd\x21", quit = std::string("\xb8\x00\x4c\xcd\x21\xc3", 6);
  CHECK(com->find_load_specs(provider_of(print + quit.substr(0, 5), "hello.com"), environment).empty());
  const auto specs = com->find_load_specs(provider_of(print + quit, "HELLO.COM"), environment);
  REQUIRE(specs.size() == 1);
  CHECK(specs[0].language == "x86:LE:16:Real Mode");
  CHECK(specs[0].compiler_spec == "default");
  CHECK(specs[0].preferred);
  CHECK(com->find_load_specs(provider_of(print + quit, "hello.bin"), environment).empty());
  CHECK(com->find_load_specs(provider_of("MZ" + print + quit, "hello.com"), environment).empty());
  // One call and a '$' string are ten.
  CHECK(com->find_load_specs(provider_of(print + "Hello$", "hello.com"), environment).empty());
  CHECK(com->find_load_specs(provider_of(print + "Hello$" + quit, "hello.com"), environment).size() == 1);

  const auto loaders_of = [&](const loaders::ByteProvider& provider) {
    std::vector<std::string> names;
    for (const loaders::SupportedSpecs& s : loaders::supported_load_specs(provider, environment)) names.emplace_back(s.loader->name());
    return names;
  };
  CHECK(loaders_of(provider_of(print + quit, "hello.com")) == std::vector<std::string>{"Old-style DOS Executable (COM)", "Raw Binary"});
  // A Mach-O named .com, with the same calls after its header: COM isn't asked.
  std::string macho;
  for (const std::uint32_t v : {0xfeedfacfU, 0x01000007U, 3U, 6U, 0U, 0U, 0U, 0U}) {
    for (int i = 0; i < 4; ++i) macho.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
  }
  CHECK(loaders_of(provider_of(macho + print + quit, "hello.com")) == std::vector<std::string>{"Mac OS X Mach-O", "Raw Binary"});
}

TEST_CASE("an MZ executable loads at segment 0x1000, each block keeping its segment, a far-return prologue moved to the block before") {
  const Install* in = install();
  if (in == nullptr) return;
  // Three relocations (mov dx,seg2's immediate; a far call's segment; one in DATA, which can't
  // be written), segment 0x1002 starting with far returns at 2 and 7, extra bytes after.
  const std::string mz1 =
      "4d5a76000100030004001000ffff030000010000000000001c00000001000000080000003a000000000000000000000000000000000000000000000000000000"
      "ba02008eda9a03000200b8004ccd2190909090909090909090909090909090909090cbb409cd21cb48656c6c6f2066726f6d204d5a244f564c00000000454e44";
  std::string bytes;
  for (std::size_t i = 0; i < mz1.size(); i += 2) bytes.push_back(static_cast<char>(std::stoi(mz1.substr(i, 2), nullptr, 16)));
  // e_cblp 0 is a full last page: 1024 bytes in all, a 32-byte header.
  std::string full = "MZ";
  for (const int w : {0, 2, 0, 2, 1, 0xffff, 0, 0x100, 0, 0, 0, 0x1c, 0}) {
    full.push_back(static_cast<char>(w & 0xff));
    full.push_back(static_cast<char>(w >> 8));
  }
  full.resize(32, '\0');
  full.resize(1024, '\x90');
  test::TempDir dir;
  dir.write("mz1.exe", bytes);
  dir.write("full.exe", full);
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  const auto open = [&](const char* name) {
    importer::ImportRequest request;
    request.file = dir.path() / name;
    auto result = importer.import(**project, request);
    REQUIRE_MESSAGE(result.has_value(), (result ? "" : result.error().to_string()));
    CHECK(result->loader == "Old-style DOS Executable (MZ)");
    auto files = (*project)->files("/");
    REQUIRE(files.has_value());
    const auto it = std::ranges::find_if(*files, [&](const project::FileEntry& f) { return f.name == name; });
    REQUIRE(it != files->end());
    auto db = db::Database::open(it->item.data_dir);
    REQUIRE(db.has_value());
    auto program = program::Program::open(std::move(*db), name, in->languages, *in->profile);
    REQUIRE(program.has_value());
    return std::move(*program);
  };
  const auto p = open("mz1.exe");
  std::vector<std::tuple<std::string, std::string, std::uint64_t, std::uint32_t>> blocks;
  for (const program::MemoryBlock& b : p->blocks()) blocks.emplace_back(b.name, b.start.str(), b.length, b.segment);
  using Block = std::tuple<std::string, std::string, std::uint64_t, std::uint32_t>;
  CHECK(blocks == std::vector<Block>{Block{"CODE_0", "ram:10000", 0x28, 0x1000}, Block{"CODE_1", "ram:10028", 0x0e, 0x1002},
                                     Block{"DATA", "ram:10036", 0x100, 0x1002}, Block{"HEADER", "HEADER:0", 0x40, 0}});
  // The split's rest keeps the name and source; a split's comment is none.
  CHECK(p->blocks()[1].source == "mz");
  CHECK_FALSE(p->blocks()[1].comment.has_value());
  // CS per block, from its segment; DS from the entry's mov dx, relocated.
  const auto context = p->register_context();
  REQUIRE(context.has_value());
  const auto ranges = [&](std::string_view name) {
    std::vector<std::tuple<std::string, std::string, std::string>> out;
    for (const program::RegisterContext& c : *context) {
      if (c.name != name) continue;
      for (const auto& r : c.ranges) out.emplace_back(r.first.str(), r.last.str(), r.value);
    }
    return out;
  };
  using Range = std::tuple<std::string, std::string, std::string>;
  CHECK(ranges("CS") == std::vector<Range>{Range{"ram:10000", "ram:10027", "1000"}, Range{"ram:10028", "ram:10135", "1002"}});
  CHECK(ranges("DS") == std::vector<Range>{Range{"ram:10000", "ram:10135", "1002"}});
  CHECK(ranges("SS") == std::vector<Range>{Range{"ram:10000", "ram:10000", "1003"}});
  std::vector<std::byte> fixed(2);
  REQUIRE(p->read_block(p->blocks()[0], 1, fixed).has_value());
  CHECK(fixed == std::vector<std::byte>{std::byte{0x02}, std::byte{0x10}});

  // Ghidra's (e_cp - 1) * 512 + e_cblp would lose the last page.
  const auto f = open("full.exe");
  REQUIRE(f->blocks().size() == 3);
  CHECK(f->blocks()[0].name == "CODE_0");
  CHECK(f->blocks()[0].length == 1024 - 32);
}

TEST_CASE("an NE loads each segment at its own protected-mode selector, its exports at the ordinals their entries take") {
  const Install* in = install();
  if (in == nullptr) return;
  // A library: code 1000:0000 longer than its allocation, read-only data at selector 1008, and
  // two moveable entries, the first in a segment that isn't there (ordinal 1), the second at
  // 1000:0010 (ordinal 2) named SECOND; FIRST names ordinal 1.
  const std::string ne2 =
      "4d5a40000100000004000000ffff0000b80000000000000040000000000000000000000000000000000000000000000000000000000000000000000040000000"
      "4e4504006c000f000000000001800200000000000000000000000000020000000b004000500050006b006b00bb00000002000400000001810000000000000003"
      "0d003000000010001000100081001000064c494254574f00000546495253540100065345434f4e440200000002ff03cd3f09000003cd3f01100000074c696272"
      "6172790000000000000000000000000090909090909090909090909090909090cbcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
      "72656164206f6e6c7920646174612e2e";
  std::string bytes;
  for (std::size_t i = 0; i < ne2.size(); i += 2) bytes.push_back(static_cast<char>(std::stoi(ne2.substr(i, 2), nullptr, 16)));
  test::TempDir dir;
  dir.write("ne2.dll", bytes);
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest request;
  request.file = dir.path() / "ne2.dll";
  auto result = importer.import(**project, request);
  REQUIRE_MESSAGE(result.has_value(), (result ? "" : result.error().to_string()));
  CHECK(result->loader == "New Executable (NE)");
  REQUIRE(result->programs.size() == 1);
  CHECK(result->programs[0].language == "x86:LE:16:Protected Mode");
  auto files = (*project)->files("/");
  REQUIRE(files.has_value());
  REQUIRE(files->size() == 1);
  auto db = db::Database::open(files->front().item.data_dir);
  REQUIRE(db.has_value());
  auto opened = program::Program::open(std::move(*db), "ne2.dll", in->languages, *in->profile);
  REQUIRE(opened.has_value());
  const program::Program& p = **opened;
  CHECK(p.addresses().default_space()->protected_mode);
  std::vector<std::tuple<std::string, std::string, std::uint64_t, std::uint32_t, int>> blocks;
  for (const program::MemoryBlock& b : p.blocks()) blocks.emplace_back(b.name, b.start.str(), b.length, b.segment, b.flags);
  using Block = std::tuple<std::string, std::string, std::uint64_t, std::uint32_t, int>;
  CHECK(blocks == std::vector<Block>{Block{"Code1", "ram:10000000", 0x30, 0x1000, program::MemoryBlock::Read | program::MemoryBlock::Execute},
                                     Block{"Data2", "ram:10080000", 0x10, 0x1008, program::MemoryBlock::Read}});
  // A protected-mode address shows its selector, the offset its low 16 bits.
  CHECK(program::ghidra_address_string(program::Address{p.addresses().default_space(), 0x10080004}, 0x1008) == "1008:0004");
  auto model = listing::ListingModel::open(p, listing::ListingModel::default_config(p));
  REQUIRE(model.has_value());
  std::vector<std::pair<std::string, std::uint64_t>> labels;
  for (const program::Symbol& sym : (*model)->symbols().all()) {
    if (sym.address.space == p.addresses().default_space()) labels.emplace_back(sym.stored_name, sym.address.offset);
  }
  std::ranges::sort(labels);
  // Ordinal 1's entry is no address, so FIRST goes nowhere (Ghidra's list skips it, and FIRST
  // lands on ordinal 2's entry, a slip of Ghidra's not copied).
  CHECK(labels == std::vector<std::pair<std::string, std::uint64_t>>{{"Ordinal_2", 0x10000010}, {"SECOND", 0x10000010}});
}

TEST_CASE("a decompiler debug dump loads back as a program, an equate in it passed over; a decompiler data test loads too") {
  const Install* in = install();
  if (in == nullptr) return;
  const std::string dump = R"(<xml_savefile name="inc" target="default" adjustvma="0">
<binaryimage arch="x86:LE:32:default:gcc">
<bytechunk space="ram" offset="0x1000" readonly="true">
5589e58b450883c0015dc3
</bytechunk>
</binaryimage>
<coretypes>
  <type name="int" size="4" metatype="int" id="0xc000000000000099"/>
  <type name="undefined4" size="4" metatype="unknown" id="0xc0000000000000c0"/>
</coretypes><save_state>
<typegrp structalign="4">
  <type name="pair" id="0x100000000000001" metatype="struct" size="8">
    <field name="a" offset="0" id="0"><typeref name="int" id="0xc000000000000099"/></field>
    <field name="b" offset="4" id="1"><typeref name="int" id="0xc000000000000099"/></field>
  </type>
</typegrp><db scopeidbyname="false">
<scope name="" id="0x0">
<symbollist>
<mapsym>
  <function id="0x40" name="inc" size="8">
    <addr space="ram" offset="0x1000"/>
    <localdb lock="false" main="stack">
      <scope name="inc">
        <parent id="0x0"/>
        <rangelist/>
        <symbollist>
          <mapsym>
            <symbol id="0x50" name="x" typelock="true" namelock="true" cat="0" index="0x0">
              <typeref name="int" id="0xc000000000000099"/>
            </symbol>
            <addr space="stack" offset="0x4" size="4"/>
            <rangelist/>
          </mapsym>
          <mapsym>
            <equatesymbol name="ONE" typelock="false" namelock="true" cat="1"><value>0x1</value></equatesymbol>
            <hash val="0x1234"/>
            <rangelist><range space="ram" first="0x1006" last="0x1006"/></rangelist>
          </mapsym>
          <mapsym>
            <symbol id="0x51" name="tmp" typelock="true" namelock="true" cat="-1">
              <typeref name="undefined4" id="0xc0000000000000c0"/>
            </symbol>
            <addr space="stack" offset="0xfffffffffffffff8" size="4"/>
            <rangelist/>
          </mapsym>
        </symbollist>
      </scope>
    </localdb>
    <prototype extrapop="4" model="__cdecl" modellock="true">
      <returnsym typelock="true">
        <addr space="register" offset="0x0" size="4"/>
        <typeref name="int" id="0xc000000000000099"/>
      </returnsym>
    </prototype>
  </function>
  <addr space="ram" offset="0x1000" size="1"/>
  <rangelist/>
</mapsym>
<mapsym>
  <symbol id="0x60" name="g_pair" typelock="true" namelock="true" cat="-1">
    <typeref name="pair" id="0x100000000000001"/>
  </symbol>
  <addr space="ram" offset="0x2000" size="8"/>
  <rangelist/>
</mapsym>
</symbollist>
</scope>
</db>
</save_state>
</xml_savefile>
)";
  const std::string datatest = R"(<decompilertest>
<binaryimage arch="x86:LE:32:default:win">
<bytechunk space="ram" offset="0x400000" readonly="true">
  c3
</bytechunk>
<symbol space="ram" offset="0x400000" name="just_ret"/>
</binaryimage>
<script><com>lo fu just_ret</com></script>
<stringmatch name="Ret" min="1" max="1">return;</stringmatch>
</decompilertest>
)";
  test::TempDir dir;
  dir.write("inc.xml", dump);
  dir.write("ret.xml", datatest);
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  const auto load = [&](const char* name) {
    importer::ImportRequest request;
    request.file = dir.path() / name;
    auto result = importer.import(**project, request);
    REQUIRE_MESSAGE(result.has_value(), (result ? "" : result.error().to_string()));
    CHECK(result->loader == "Decompiler Debug XML");
    return std::move(*result);
  };
  const auto open = [&](const char* name) {
    auto files = (*project)->files("/");
    REQUIRE(files.has_value());
    const auto it = std::ranges::find_if(*files, [&](const project::FileEntry& f) { return f.name == name; });
    REQUIRE(it != files->end());
    auto db = db::Database::open(it->item.data_dir);
    REQUIRE(db.has_value());
    auto program = program::Program::open(std::move(*db), name, in->languages, *in->profile);
    REQUIRE(program.has_value());
    return std::move(*program);
  };

  const importer::ImportResult dumped = load("inc.xml");
  // Ghidra's loader fails on the equate; Geryon logs it as a tag it doesn't read.
  CHECK(dumped.log_text.find("tag not currently supported: equatesymbol") != std::string::npos);
  const auto p = open("inc.xml");
  std::vector<std::tuple<std::string, std::string, std::uint64_t>> blocks;
  for (const program::MemoryBlock& b : p->blocks()) blocks.emplace_back(b.name, b.start.str(), b.length);
  using Block = std::tuple<std::string, std::string, std::uint64_t>;
  // The chunk, and a block for the symbol that had no memory: each named after the program.
  CHECK(blocks == std::vector<Block>{Block{"inc.xml", "ram:1000", 11}, Block{"inc.xml", "ram:2000", 8}});
  auto model = listing::ListingModel::open(*p, listing::ListingModel::default_config(*p));
  REQUIRE(model.has_value());
  const program::Function* f = (*model)->function_at(program::Address{p->addresses().default_space(), 0x1000});
  REQUIRE(f != nullptr);
  CHECK(f->custom_storage());
  REQUIRE(f->params.size() == 1);
  CHECK(f->params[0].name == "x");
  REQUIRE(f->locals.size() == 1);
  CHECK(f->locals[0].name == "tmp");
  const auto unit = (*model)->data_unit(program::Address{p->addresses().default_space(), 0x2000}, {});
  REQUIRE(unit.has_value());
  CHECK((*model)->types().path(unit->type) == "/pair");

  // A data test: its compiler spec "win" is windows, its symbol a label, its script in the log.
  const importer::ImportResult tested = load("ret.xml");
  CHECK(tested.spec.compiler_spec == "windows");
  CHECK(tested.log_text.find("Script: lo fu just_ret") != std::string::npos);
  CHECK(tested.log_text.find("Expected Ret (1 to 1 times): return;") != std::string::npos);
  const auto t = open("ret.xml");
  auto tmodel = listing::ListingModel::open(*t, listing::ListingModel::default_config(*t));
  REQUIRE(tmodel.has_value());
  bool labeled = false;
  for (const program::Symbol& sym : (*tmodel)->symbols().all()) labeled = labeled || (sym.stored_name == "just_ret" && sym.address.offset == 0x400000);
  CHECK(labeled);
}

TEST_CASE("a minidump's exception context replaces its thread's, its RVAs are references, and an ARM64 dump has ARM64's context") {
  const Install* in = install();
  if (in == nullptr) return;
  // A dump with a system info, a thread whose context the exception stream shares, and a memory
  // range: x86-64 (architecture 9) with CONTEXT's RIP and RAX, or ARM64 (12) with Pc and X0.
  const auto minidump = [](std::uint16_t architecture) {
    std::string f;
    const auto put = [&](std::uint64_t v, int n) {
      for (int i = 0; i < n; ++i) f.push_back(static_cast<char>(i < 8 ? (v >> (8 * i)) & 0xff : 0));
    };
    const auto patch = [&](std::size_t at, std::uint64_t v, int n) {
      for (int i = 0; i < n; ++i) f[at + static_cast<std::size_t>(i)] = static_cast<char>(i < 8 ? (v >> (8 * i)) & 0xff : 0);
    };
    const bool arm64 = architecture == 12;
    put(0x504D444D, 4), put(0xA793, 4), put(4, 4), put(32, 4), put(0, 4), put(0x5f000000, 4), put(0, 8);
    f.resize(32 + 4 * 12, '\0');
    std::vector<std::tuple<int, std::size_t, std::size_t>> streams;
    const auto stream = [&](int kind, std::size_t at) { streams.emplace_back(kind, at, f.size() - at); };
    const std::size_t csd = f.size();
    put(2, 4), put(0x78, 2), put(0, 2);  // "x"
    std::size_t at = f.size();
    put(architecture, 2), put(6, 2), put(0x3d04, 2), put(4, 1), put(1, 1), put(10, 4), put(0, 4), put(19045, 4), put(2, 4), put(csd, 4);
    put(0x100, 2), put(0, 2), f += "GenuineIntel", put(0x306f2, 4), put(0xbfebfbff, 4), put(0, 4);
    stream(7, at);
    const std::uint64_t pc = 0x500004;
    const std::size_t context = f.size();
    f.resize(context + (arm64 ? 0x390 : 0x4d0), '\0');
    if (arm64) {
      patch(context + 0x8, 0x1234, 8);  // X0
      patch(context + 0x108, pc, 8);    // Pc
    } else {
      patch(context + 0x30, 0x10001f, 4);  // ContextFlags
      patch(context + 0x78, 0x1234, 8);    // Rax
      patch(context + 0xf8, pc, 8);        // Rip
    }
    const std::size_t memory = f.size();
    for (int i = 0; i < 16; ++i) put(0x90, 1);
    at = f.size();
    put(1, 4), put(0x1a2b, 4), put(0, 4), put(0x20, 4), put(0, 4), put(0x7ff0000, 8), put(0x1ff000, 8), put(0, 4), put(0, 4);
    put(arm64 ? 0x390 : 0x4d0, 4), put(context, 4);
    stream(3, at);
    at = f.size();
    put(1, 4), put(0x500000, 8), put(16, 4), put(memory, 4);
    stream(5, at);
    at = f.size();
    put(0x1a2b, 4), put(0, 4), put(0xc0000005, 4), put(0, 4), put(0, 8), put(pc, 8), put(0, 4), put(0, 4);
    for (int i = 0; i < 15; ++i) put(0, 8);
    put(arm64 ? 0x390 : 0x4d0, 4), put(context, 4);
    stream(6, at);
    for (std::size_t i = 0; i < streams.size(); ++i) {
      const auto& [kind, where, size] = streams[i];
      patch(32 + 12 * i, static_cast<std::uint64_t>(kind), 4), patch(32 + 12 * i + 4, size, 4), patch(32 + 12 * i + 8, where, 4);
    }
    return std::pair{f, context};
  };
  const auto& ghidra = test::real_ghidra();
  test::TempDir dir;
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile, {}, ghidra->root);
  const auto load = [&](const std::string& name, const std::string& bytes) {
    dir.write(name, bytes);
    importer::ImportRequest request;
    request.file = dir.path() / name;
    auto result = importer.import(**project, request);
    REQUIRE_MESSAGE(result.has_value(), (result ? "" : result.error().to_string()));
    CHECK(result->loader == "Dump File Loader");
    REQUIRE(result->programs.size() == 1);
    auto files = (*project)->files("/");
    REQUIRE(files.has_value());
    const auto it = std::ranges::find_if(*files, [&](const project::FileEntry& e) { return e.name == name; });
    REQUIRE(it != files->end());
    auto db = db::Database::open(it->item.data_dir);
    REQUIRE(db.has_value());
    auto program = program::Program::open(std::move(*db), name, in->languages, *in->profile);
    REQUIRE(program.has_value());
    return std::pair{result->programs[0].language, std::move(*program)};
  };
  // The register's value at the PC, as stored.
  const auto value_at_pc = [](const program::Program& p, std::string_view reg) {
    auto contexts = p.register_context();
    REQUIRE(contexts.has_value());
    for (const program::RegisterContext& c : *contexts) {
      if (c.name != reg) continue;
      for (const auto& r : c.ranges) {
        if (r.first.offset == 0x500004) return r.value;
      }
    }
    return std::string("<none>");
  };

  const auto [x64, x64_context] = minidump(9);
  const auto [x64_language, x64_program] = load("x64.dmp", x64);
  CHECK(x64_language == "x86:LE:64:default");
  auto model = listing::ListingModel::open(*x64_program, listing::ListingModel::default_config(*x64_program));
  REQUIRE(model.has_value());
  const program::AddressSpace* ram = x64_program->addresses().default_space();
  // CHECK_FOR_SPACE: the exception's context fits within the thread's CONTEXT, which goes.
  CHECK((*model)->data_type_path_at(program::Address{ram, x64_context}) == std::optional<std::string>("/ExceptionContext_1a2b"));
  CHECK(value_at_pc(*x64_program, "RAX") == "1234");
  // The header's StreamDirectoryRVA, a 4-byte pointer in a 64-bit program, refers to the directory.
  const auto refs = (*model)->references().from().find(program::Address{ram, 0xc});
  REQUIRE(refs != (*model)->references().from().end());
  REQUIRE(refs->second.size() == 1);
  CHECK(refs->second.front().to == program::Address{ram, 0x20});

  // ARM64 (Ghidra finds no language for it): AARCH64's, its context ARM64_NT_CONTEXT, X0 is x0.
  const auto [arm, arm_context] = minidump(12);
  const auto [arm_language, arm_program] = load("arm64.dmp", arm);
  CHECK(arm_language == "AARCH64:LE:64:v8A");
  auto arm_model = listing::ListingModel::open(*arm_program, listing::ListingModel::default_config(*arm_program));
  REQUIRE(arm_model.has_value());
  CHECK((*arm_model)->data_type_path_at(program::Address{arm_program->addresses().default_space(), arm_context}) ==
        std::optional<std::string>("/winnt.h/ARM64_NT_CONTEXT"));
  CHECK(value_at_pc(*arm_program, "x0") == "1234");
  CHECK(value_at_pc(*arm_program, "pc") == "500004");
}

TEST_CASE("a minidump's chosen module is marked up as its PE, its sections fragments of a module named after it, as DumpPeShim does") {
  const Install* in = install();
  if (in == nullptr) return;
  // A 32-bit dump whose one module, C:\m\base.dll at 0x10000000, is the test DLL as Windows maps
  // it: its headers, then its .text at RVA 0x1000.
  const std::vector<std::byte> dll = test::minimal_pe_dll();
  std::string image(0x2000, '\0');
  std::memcpy(image.data(), dll.data(), 0x200);
  std::memcpy(image.data() + 0x1000, dll.data() + 0x200, 0x200);
  std::string f;
  const auto put = [&](std::uint64_t v, int n) {
    for (int i = 0; i < n; ++i) f.push_back(static_cast<char>(i < 8 ? (v >> (8 * i)) & 0xff : 0));
  };
  const auto patch = [&](std::size_t at, std::uint64_t v, int n) {
    for (int i = 0; i < n; ++i) f[at + static_cast<std::size_t>(i)] = static_cast<char>(i < 8 ? (v >> (8 * i)) & 0xff : 0);
  };
  const auto wide = [&](const std::string& s) {
    const std::size_t at = f.size();
    put(2 * s.size(), 4);
    for (const char c : s) put(static_cast<unsigned char>(c), 2);
    put(0, 2);
    return at;
  };
  put(0x504D444D, 4), put(0xA793, 4), put(3, 4), put(32, 4), put(0, 4), put(0x5f000000, 4), put(0, 8);
  f.resize(32 + 3 * 12, '\0');
  std::vector<std::tuple<int, std::size_t, std::size_t>> streams;
  const std::size_t csd = wide("x");
  std::size_t at = f.size();
  put(0, 2), put(6, 2), put(0x3d04, 2), put(1, 1), put(1, 1), put(10, 4), put(0, 4), put(19045, 4), put(2, 4), put(csd, 4);
  put(0x100, 2), put(0, 2), f += "GenuineIntel", put(0, 12);
  streams.emplace_back(7, at, f.size() - at);
  const std::size_t name = wide("C:\\m\\base.dll");
  at = f.size();
  put(1, 4), put(0x10000000, 8), put(0x2000, 4), put(0, 4), put(0, 4), put(name, 4);
  for (int i = 0; i < 13 + 4 + 4; ++i) put(0, 4);  // VS_FIXEDFILEINFO, the CodeView and misc records, the reserved
  streams.emplace_back(4, at, f.size() - at);
  while (f.size() % 16 != 0) f.push_back('\0');
  const std::size_t memory = f.size();
  f += image;
  at = f.size();
  put(1, 4), put(0x10000000, 8), put(0x2000, 4), put(memory, 4);
  streams.emplace_back(5, at, f.size() - at);
  for (std::size_t i = 0; i < streams.size(); ++i) {
    const auto& [kind, where, size] = streams[i];
    patch(32 + 12 * i, static_cast<std::uint64_t>(kind), 4), patch(32 + 12 * i + 4, size, 4), patch(32 + 12 * i + 8, where, 4);
  }

  const auto& ghidra = test::real_ghidra();
  test::TempDir dir;
  dir.write("x86.dmp", f);
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile, {}, ghidra->root);
  const auto load = [&](const std::string& as, bool chosen) {
    importer::ImportRequest request;
    request.file = dir.path() / "x86.dmp";
    request.name = as;
    if (chosen) request.loader_args.emplace_back("-loader-embeddedExecutables", "base.dll");
    auto result = importer.import(**project, request);
    REQUIRE_MESSAGE(result.has_value(), (result ? "" : result.error().to_string()));
    CHECK(result->loader == "Dump File Loader");
    auto files = (*project)->files("/");
    REQUIRE(files.has_value());
    const auto it = std::ranges::find_if(*files, [&](const project::FileEntry& e) { return e.name == as; });
    REQUIRE(it != files->end());
    auto db = db::Database::open(it->item.data_dir);
    REQUIRE(db.has_value());
    auto program = program::Program::open(std::move(*db), as, in->languages, *in->profile);
    REQUIRE(program.has_value());
    return std::move(*program);
  };
  const auto labels = [](const program::Program& p) {
    auto model = listing::ListingModel::open(p, listing::ListingModel::default_config(p));
    REQUIRE(model.has_value());
    std::vector<std::pair<std::string, std::uint64_t>> out;
    for (const program::Symbol& sym : (*model)->symbols().all()) {
      if (sym.stored_name == "alpha" || sym.stored_name == "beta") out.emplace_back(sym.stored_name, sym.address.offset);
    }
    std::ranges::sort(out);
    return out;
  };
  const auto fragments = [](const program::Program& p) {
    auto all = p.tree_fragments();
    REQUIRE(all.has_value());
    std::vector<std::string> out;
    for (const program::TreeFragment& t : *all) out.push_back(t.path);
    return out;
  };

  // None chosen, as by default: the module is a fragment of memory, no more.
  const auto plain = load("plain", false);
  CHECK(labels(*plain).empty());
  const std::vector<std::string> plain_paths = fragments(*plain);
  CHECK(std::ranges::find(plain_paths, "/C:\\m\\base.dll") != plain_paths.end());

  // Chosen: its exports labeled where it's mapped, and its fragment the module's, padding last.
  const auto marked = load("marked", true);
  CHECK(labels(*marked) == std::vector<std::pair<std::string, std::uint64_t>>{{"alpha", 0x10001000}, {"beta", 0x10001004}});
  const std::vector<std::string> paths = fragments(*marked);
  std::vector<std::string> module;
  for (const std::string& path : paths) {
    if (path.starts_with("/C:\\m\\base.dll/")) module.push_back(path);
  }
  CHECK(module == std::vector<std::string>{"/C:\\m\\base.dll/C:\\m\\base.dll_Headers", "/C:\\m\\base.dll/C:\\m\\base.dll_.text",
                                           "/C:\\m\\base.dll/C:\\m\\base.dll_pad"});
  // Its export table's image-base offsets count from where it's mapped (setEffectiveImageBase),
  // not the dump's image base.
  auto model = listing::ListingModel::open(*marked, listing::ListingModel::default_config(*marked));
  REQUIRE(model.has_value());
  const program::AddressSpace* ram = marked->addresses().default_space();
  const auto refs = (*model)->references().from().find(program::Address{ram, 0x10001140});
  REQUIRE(refs != (*model)->references().from().end());
  REQUIRE(refs->second.size() == 1);
  CHECK(refs->second.front().to == program::Address{ram, 0x10001000});
}

TEST_CASE("an export table's empty slot ends its function pointers' markup, as an ImageBaseOffset32 of 0 has no value") {
  const Install* in = install();
  if (in == nullptr) return;
  // The test DLL's AddressOfFunctions (RVA 0x1140, file 0x340) with its second slot emptied.
  std::vector<std::byte> dll = test::minimal_pe_dll();
  for (std::size_t i = 0x344; i < 0x348; ++i) dll[i] = std::byte{0};
  std::string bytes(dll.size(), '\0');
  std::memcpy(bytes.data(), dll.data(), dll.size());
  test::TempDir dir;
  dir.write("holes.dll", bytes);
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest request;
  request.file = dir.path() / "holes.dll";
  auto result = importer.import(**project, request);
  REQUIRE_MESSAGE(result.has_value(), (result ? "" : result.error().to_string()));
  auto files = (*project)->files("/");
  REQUIRE(files.has_value());
  auto db = db::Database::open(files->front().item.data_dir);
  REQUIRE(db.has_value());
  auto opened = program::Program::open(std::move(*db), "holes.dll", in->languages, *in->profile);
  REQUIRE(opened.has_value());
  auto model = listing::ListingModel::open(**opened, listing::ListingModel::default_config(**opened));
  REQUIRE(model.has_value());
  const program::AddressSpace* ram = (*opened)->addresses().default_space();
  const auto at = [&](std::uint64_t a) { return program::Address{ram, a}; };
  // The first slot points at its function; the empty one is laid down and ends the table's loop.
  CHECK((*model)->data_type_path_at(at(0x10001140)) == std::optional<std::string>("/ImageBaseOffset32"));
  CHECK((*model)->references().from().contains(at(0x10001140)));
  CHECK((*model)->data_type_path_at(at(0x10001144)) == std::optional<std::string>("/ImageBaseOffset32"));
  CHECK_FALSE((*model)->references().from().contains(at(0x10001144)));
  CHECK((*model)->data_type_path_at(at(0x10001148)) != std::optional<std::string>("/ImageBaseOffset32"));
}

TEST_CASE("one of the COFF loaders takes an object, by whether Visual Studio's sections are there") {
  const Install* in = install();
  if (in == nullptr) return;
  const auto object = [](std::uint16_t magic, const char* section, std::optional<std::uint16_t> target = std::nullopt) {
    return provider_of(coff_object(magic, section, target), "x.obj");
  };
  const loaders::Loader* coff = loaders::find_loader("Common Object File Format (COFF)");
  const loaders::Loader* ms = loaders::find_loader("MS Common Object File Format (COFF)");
  REQUIRE(coff != nullptr);
  REQUIRE(ms != nullptr);
  const loaders::Environment environment{in->languages, in->opinions, *in->profile};

  const auto msvc = object(0x14c, ".drectve");
  CHECK(coff->find_load_specs(msvc, environment).empty());
  // Every compiler spec of the languages the opinion names comes, the one it names preferred.
  const auto has = [](const std::vector<loaders::LoadSpec>& specs, const char* compiler_spec) {
    return std::ranges::any_of(specs, [&](const loaders::LoadSpec& s) {
      return s.language == "x86:LE:32:default" && s.compiler_spec == compiler_spec && s.preferred && s.image_base == 0;
    });
  };
  const auto ms_specs = ms->find_load_specs(msvc, environment);
  CHECK(has(ms_specs, "windows"));
  CHECK_FALSE(has(ms_specs, "gcc"));

  const auto gcc = object(0x14c, ".text");
  CHECK(ms->find_load_specs(gcc, environment).empty());
  const auto gcc_specs = coff->find_load_specs(gcc, environment);
  CHECK(has(gcc_specs, "gcc"));
  CHECK_FALSE(has(gcc_specs, "windows"));

  // TI COFF2 for an MSP430: only the MS loader's opinion names it, so CoffLoader's spec needs a
  // language.
  const auto ti = coff->find_load_specs(object(0xc2, ".text", 0xa0), environment);
  REQUIRE(ti.size() == 1);
  CHECK(ti[0].language.empty());
  CHECK_FALSE(ti[0].complete());

  // An unknown magic is no COFF at all.
  CHECK(coff->find_load_specs(object(0x1234, ".text"), environment).empty());
}

TEST_CASE("with -recursive, an archive's members are imported, each a program in a folder named for it") {
  const Install* in = install();
  if (in == nullptr) return;
  // GNU names: a repeat, a Windows path, a dot name and one a project can't hold.
  const std::string x86 = coff_object(0x14c, ".drectve"), x64 = coff_object(0x8664, ".drectve");
  const std::string archive = "!<arch>\n" + ar_member("/", std::string(4, '\0')) + ar_member("a.obj/", x86) + ar_member("a.obj/", x64) +
                              ar_member("dir\\b.obj/", x64) + ar_member(".x.obj/", x86) + ar_member("q?.obj/", x86);

  // CoffArchiveFileSystem's layout: the linker member left out, the repeat numbered by the file
  // count when it came, the path's directory made.
  const auto container = loaders::probe_container(provider_of(archive, "t.a"));
  REQUIRE(container.has_value());
  CHECK(container->type() == "coff");
  std::vector<std::string> names;
  for (const std::size_t i : container->root().listing) names.push_back(container->entry(i).name + (container->entry(i).directory ? "/" : ""));
  std::ranges::sort(names);
  CHECK(names == std::vector<std::string>{".x.obj", "a.obj", "a.obj[2]", "dir/", "q?.obj"});
  CHECK_FALSE(loaders::probe_container(provider_of(x86, "x.obj")).has_value());

  test::TempDir dir;
  dir.write("t.a", archive);
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest request;
  request.file = dir.path() / "t.a";

  // Without -recursive the archive goes to the loaders, and none takes it.
  const auto alone = importer.import_batch(**project, request, {});
  REQUIRE(alone.size() == 1);
  CHECK_FALSE(alone[0].result.has_value());

  const auto items = importer.import_batch(**project, request, {.recursive = true, .depth = {}});
  std::vector<std::string> imported, skipped;
  for (const importer::BatchItem& item : items) {
    if (item.skipped) {
      skipped.push_back(item.source.substr(item.source.rfind('/') + 1));
      continue;
    }
    const std::string why = item.source + ": " + (item.result ? std::string() : item.result.error().to_string());
    REQUIRE_MESSAGE(item.result.has_value(), why);
    for (const importer::ImportedProgram& p : item.result->programs) imported.push_back(p.path);
    CHECK(item.source.starts_with("file://"));
    CHECK(item.source.find("|coff:///") != std::string::npos);
  }
  std::ranges::sort(imported);
  std::ranges::sort(skipped);
  CHECK(imported == std::vector<std::string>{"/t.a/a.obj", "/t.a/a.obj[2]", "/t.a/dir/b.obj"});
  // Its origin as Ghidra's FSRL, each level with its MD5: the archive's as well as the member's.
  {
    auto files = (*project)->files("/t.a/dir");
    REQUIRE(files.has_value());
    REQUIRE(files->size() == 1);
    auto db = db::Database::open(files->front().item.data_dir);
    REQUIRE(db.has_value());
    auto program = program::Program::open(std::move(*db), "b.obj", in->languages, *in->profile);
    REQUIRE(program.has_value());
    const auto md5 = [](const std::string& text) { return md5_hex(std::as_bytes(std::span(text.data(), text.size()))); };
    const std::string archive_fsrl = "file://" + loaders::fsrl_escape((dir.path() / "t.a").string());
    CHECK(option(**program, "FSRL") == archive_fsrl + "?MD5=" + md5(archive) + "|coff:///dir/b.obj?MD5=" + md5(x64));
  }
  CHECK(skipped == std::vector<std::string>{".x.obj", "q%3f.obj"});  // as their FSRLs escape them (escapeEncode's lower-case hex)

  // Canceled, the walk imports nothing more.
  test::TempDir again;
  again.write("t.a", archive);
  auto other = project::Project::create({again.path(), "canceled"});
  REQUIRE(other.has_value());
  const std::atomic<bool> canceled = true;
  importer::ImportRequest stopped;
  stopped.file = again.path() / "t.a";
  stopped.canceled = &canceled;
  for (const importer::BatchItem& item : importer.import_batch(**other, stopped, {.recursive = true, .depth = {}})) CHECK_FALSE(item.result.has_value());
  auto left = (*other)->files("/t.a");
  CHECK((!left || left->empty()));
  auto one = importer.import(**other, stopped);
  REQUIRE_FALSE(one.has_value());
  CHECK(importer::is_cancellation(one.error()));
}

TEST_CASE("a member whose folder a project can't hold is loaded, and fails at its save with the load's log, as Loaded.save does") {
  const Install* in = install();
  if (in == nullptr) return;
  // An MS COFF object with a .drectve and four bytes of .text: memory, so analyzeHeadless gets
  // as far as the save.
  std::string obj;
  const auto put = [&](std::uint64_t v, int n) {
    for (int i = 0; i < n; ++i) obj.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
  };
  put(0x8664, 2), put(2, 2), put(0, 4), put(0, 4), put(0, 4), put(0, 2), put(0, 2);
  obj += std::string(".drectve", 8), put(0, 4), put(0, 4), put(0, 4), put(0, 4), put(0, 4), put(0, 4), put(0, 2), put(0, 2), put(0x100a00, 4);
  obj += std::string(".text\0\0\0", 8), put(0, 4), put(0, 4), put(4, 4), put(100, 4), put(0, 4), put(0, 4), put(0, 2), put(0, 2), put(0x60500020, 4);
  obj += "\xc3\xc3\xc3\xc3";
  // processFS takes a drive's colon out only with a path after it: "D:/c.obj" goes in a folder
  // named "D:".
  const std::string archive = "!<arch>\n" + ar_member("/", std::string(4, '\0')) + ar_member("D:/c.obj/", obj);
  test::TempDir dir;
  dir.write("t.a", archive);
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest request;
  request.file = dir.path() / "t.a";
  const auto items = importer.import_batch(**project, request, {.recursive = true, .depth = {}});
  REQUIRE(items.size() == 1);
  CHECK(items[0].folder == "/t.a/D:");
  REQUIRE_FALSE(items[0].result.has_value());
  CHECK(items[0].result.error().message == "D: contains an invalid character: ':'");
  // What ProgramLoader echoed before the save.
  CHECK(items[0].log_text.starts_with("Loading file://"));
  CHECK(items[0].log_text.find("|coff:///D:/c.obj?MD5=") != std::string::npos);
  CHECK(items[0].log_text.find("Created Initialized Block: .text") != std::string::npos);
  CHECK(items[0].log_text.ends_with("------------------------------------------------\n\n"));
  // createDomainFolderPath made /t.a before failing at "D:"; nothing went in it.
  CHECK((*project)->real_folder("/t.a") == std::optional<std::string>("/t.a"));
  const auto folders = (*project)->folders("/t.a");
  REQUIRE(folders.has_value());
  CHECK(folders->empty());
  const auto files = (*project)->files("/t.a");
  REQUIRE(files.has_value());
  CHECK(files->empty());
}

TEST_CASE("with -recursive, a compressed tar's files are imported; its links, FIFOs and what no loader takes aren't") {
  const Install* in = install();
  if (in == nullptr) return;
  const std::vector<std::byte> elf = test::minimal_elf_x86_64(0x401000, 0x40);
  std::vector<std::byte> tar(1 << 20);
  std::size_t used = 0;
  archive* a = archive_write_new();
  archive_write_set_format_pax_restricted(a);
  archive_write_add_filter_gzip(a);
  archive_write_open_memory(a, tar.data(), tar.size(), &used);
  const auto add = [&](const char* path, unsigned type, std::span<const std::byte> data, const char* link) {
    archive_entry* e = archive_entry_new();
    archive_entry_set_pathname(e, path);
    archive_entry_set_filetype(e, type);
    archive_entry_set_perm(e, 0755);
    archive_entry_set_size(e, static_cast<la_int64_t>(data.size()));
    if (link != nullptr) archive_entry_set_symlink(e, link);
    archive_write_header(a, e);
    if (!data.empty()) archive_write_data(a, data.data(), data.size());
    archive_entry_free(e);
  };
  const std::string note = "not a program\n";
  add("bin/prog", AE_IFREG, elf, nullptr);
  add("bin/alias", AE_IFLNK, {}, "prog");
  add("run/pipe", AE_IFIFO, {}, nullptr);
  add("notes.txt", AE_IFREG, std::as_bytes(std::span(note.data(), note.size())), nullptr);
  archive_write_close(a);
  archive_write_free(a);
  tar.resize(used);
  test::TempDir dir;
  dir.write("fw.tgz", std::string(reinterpret_cast<const char*>(tar.data()), tar.size()));
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest request;
  request.file = dir.path() / "fw.tgz";
  request.headless = true;
  std::map<std::string, std::string> outcome;
  for (const importer::BatchItem& item : importer.import_batch(**project, request, {.recursive = true, .depth = {}})) {
    const std::string path = item.source.substr(item.source.rfind("tar://") + 6);
    outcome[path.substr(0, path.find('?'))] = item.skipped ? "skipped: " + item.result.error().message
                                              : item.result ? "imported " + item.result->programs.front().path
                                                            : "failed: " + item.result.error().message;
  }
  CHECK(outcome == std::map<std::string, std::string>{
                       {"/bin/alias", "skipped: a link to prog"},
                       {"/bin/prog", "imported /fw.tgz/bin/prog"},
                       {"/notes.txt", "failed: No load spec found for import file: notes.txt"},
                       {"/run/pipe", "skipped: a device, a FIFO or a socket"},
                   });
}

TEST_CASE("an import writes the project at its save: conflicts, folder links and failed saves") {
  const Install* in = install();
  if (in == nullptr) return;
  test::TempDir dir;
  dir.write("data.srec", "S00600004844521B\nS107000001020304EE\nS9030000FC\n");
  dir.write("empty.srec", "S00600004844521B\nS9030000FC\n");
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  const auto request = [&](const char* file, const char* folder, const char* name) {
    importer::ImportRequest r;
    r.file = dir.path() / file;
    r.folder = folder;
    r.name = name;
    r.loader = "Motorola Hex";
    r.language = "x86:LE:32:default";
    r.compiler_spec = "gcc";
    r.headless = true;
    return r;
  };
  const auto names = [&](const char* folder) {
    std::vector<std::string> out;
    if (auto f = (*project)->folders(folder)) {
      for (const std::string& n : *f) out.push_back(n + "/");
    }
    if (auto f = (*project)->files(folder)) {
      for (const project::FileEntry& e : *f) out.push_back(e.name);
    }
    std::ranges::sort(out);
    return out;
  };

  // A load refused before its save leaves nothing, not even the folders it would have gone in.
  CHECK_FALSE(importer.import(**project, request("empty.srec", "/fresh/deep", "e")).has_value());
  CHECK(names("/").empty());

  // A name the project has: refused before the load; kept beside it as "x.0"; replaced.
  auto first = importer.import(**project, request("data.srec", "/", "x"));
  REQUIRE_MESSAGE(first, (first ? "" : first.error().to_string()));
  const auto again = importer.import(**project, request("data.srec", "/", "x"));
  REQUIRE_FALSE(again.has_value());
  CHECK(again.error().message == "Found conflicting program file in project: /x");
  auto keep = request("data.srec", "/", "x");
  keep.on_conflict = importer::ImportRequest::OnConflict::KeepBoth;
  auto both = importer.import(**project, keep);
  REQUIRE_MESSAGE(both, (both ? "" : both.error().to_string()));
  REQUIRE(both->programs.size() == 1);
  CHECK(both->programs[0].path == "/x.0");
  CHECK(both->renamed == std::vector<std::pair<std::string, std::string>>{{"/x", "/x.0"}});
  CHECK(names("/") == std::vector<std::string>{"x", "x.0"});
  // --overwrite deletes the old file at the save, so a load refused before it keeps it.
  auto replace = request("empty.srec", "/", "x");
  replace.overwrite = true;
  CHECK_FALSE(importer.import(**project, replace).has_value());
  CHECK(names("/") == std::vector<std::string>{"x", "x.0"});
  replace.file = dir.path() / "data.srec";
  auto replaced = importer.import(**project, replace);
  REQUIRE_MESSAGE(replaced, (replaced ? "" : replaced.error().to_string()));
  CHECK(replaced->replaced == std::vector<std::string>{"/x"});

  // A file may share a folder's name (IndexedLocalFileSystem checks items only).
  REQUIRE((*project)->create_folder("/", "y"));
  auto beside = importer.import(**project, request("data.srec", "/", "y"));
  REQUIRE_MESSAGE(beside, (beside ? "" : beside.error().to_string()));
  CHECK(names("/") == std::vector<std::string>{"x", "x.0", "y", "y/"});

  // createDomainFolderPath follows an internal folder link; a broken one is a save that fails
  // ("Save failed for"), the import partial, and no folder made beside the link.
  REQUIRE((*project)->create_folder("/", "real"));
  REQUIRE((*project)->create_link_file("/", "lnk", "/real", false, true));
  auto linked = importer.import(**project, request("data.srec", "/lnk", "z"));
  REQUIRE_MESSAGE(linked, (linked ? "" : linked.error().to_string()));
  REQUIRE(linked->programs.size() == 1);
  CHECK(linked->programs[0].path == "/real/z");
  REQUIRE((*project)->create_link_file("/", "broken", "/nowhere", false, true));
  auto unsaved = importer.import(**project, request("data.srec", "/broken/in", "w"));
  REQUIRE_MESSAGE(unsaved, (unsaved ? "" : unsaved.error().to_string()));
  CHECK(unsaved->programs.empty());
  REQUIRE(unsaved->unsaved.size() == 1);
  CHECK(unsaved->unsaved[0].first == "/broken/in/w");
  CHECK(unsaved->unsaved[0].second == "May not follow broken folder-link: imports:/broken");
  CHECK(names("/") == std::vector<std::string>{"broken", "lnk", "real/", "x", "x.0", "y", "y/"});
}

TEST_CASE("as analyzeHeadless imports it, a program with no initialized memory isn't saved") {
  const Install* in = install();
  if (in == nullptr) return;
  // An S-record file with its header and end records and no data: no memory at all.
  test::TempDir dir;
  dir.write("empty.srec", "S00600004844521B\nS9030000FC\n");
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest request;
  request.file = dir.path() / "empty.srec";
  request.loader = "Motorola Hex";
  request.language = "x86:LE:32:default";
  request.compiler_spec = "gcc";
  request.headless = true;
  std::string log_text;
  const auto refused = importer.import(**project, request, &log_text);
  REQUIRE_FALSE(refused.has_value());
  CHECK(refused.error().message == "Error: No memory blocks were defined for file file://" + (dir.path() / "empty.srec").string());
  const auto none = (*project)->files("/");
  REQUIRE(none.has_value());
  CHECK(none->empty());
  // The import dialog saves it, as Ghidra's does.
  request.headless = false;
  const auto saved = importer.import(**project, request);
  REQUIRE_MESSAGE(saved.has_value(), (saved ? std::string() : saved.error().to_string()));
  CHECK(saved->programs.size() == 1);
}

TEST_CASE("an import's name is a path below its folder, as Loaded.save splits it") {
  const Install* in = install();
  if (in == nullptr) return;
  // An MS COFF object with four bytes of .text: its loader logs ("Loading …").
  std::string obj;
  const auto put = [&](std::uint64_t v, int n) {
    for (int i = 0; i < n; ++i) obj.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
  };
  put(0x8664, 2), put(2, 2), put(0, 4), put(0, 4), put(0, 4), put(0, 2), put(0, 2);
  obj += std::string(".drectve", 8), put(0, 4), put(0, 4), put(0, 4), put(0, 4), put(0, 4), put(0, 4), put(0, 2), put(0, 2), put(0x100a00, 4);
  obj += std::string(".text\0\0\0", 8), put(0, 4), put(0, 4), put(4, 4), put(100, 4), put(0, 4), put(0, 4), put(0, 2), put(0, 2), put(0x60500020, 4);
  obj += "\xc3\xc3\xc3\xc3";
  test::TempDir dir;
  dir.write("a:b.obj", obj);
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest request;
  request.file = dir.path() / "a:b.obj";
  // getPreferredFileName makes "a:b.obj" "a/b.obj": a program "b.obj" in a folder "a".
  std::string log_text;
  const auto made = importer.import(**project, request, &log_text);
  REQUIRE_MESSAGE(made.has_value(), (made ? std::string() : made.error().to_string()));
  REQUIRE(made->programs.size() == 1);
  CHECK(made->programs[0].path == "/a/b.obj");
  CHECK(made->log_text.starts_with("Loading file://"));
  CHECK(log_text == made->log_text);
  // A name the project can't hold fails at the save, with the load's log, the folders before it
  // made.
  request.name = "x/y:z";
  std::string failed_log;
  const auto failed = importer.import(**project, request, &failed_log);
  REQUIRE_FALSE(failed.has_value());
  CHECK(failed.error().message == "y:z contains an invalid character: ':'");
  CHECK(failed_log == made->log_text);
  CHECK((*project)->real_folder("/x") == std::optional<std::string>("/x"));
  const auto in_x = (*project)->files("/x");
  REQUIRE(in_x.has_value());
  CHECK(in_x->empty());
  // FilenameUtils.getFullPath takes a "~" with no separator after it for a home prefix: the
  // program goes in a folder of its own name.
  request.name = "~home";
  const auto tilde = importer.import(**project, request);
  REQUIRE_MESSAGE(tilde.has_value(), (tilde ? std::string() : tilde.error().to_string()));
  REQUIRE(tilde->programs.size() == 1);
  CHECK(tilde->programs[0].path == "/~home/~home");
  // createDomainFolderPath skips a folder path's empty elements.
  request.name = "plain";
  request.folder = "/one//two";
  const auto doubled = importer.import(**project, request);
  REQUIRE_MESSAGE(doubled.has_value(), (doubled ? std::string() : doubled.error().to_string()));
  REQUIRE(doubled->programs.size() == 1);
  CHECK(doubled->programs[0].path == "/one/two/plain");
  request.folder.clear();
  // getPrefixLength's UNC host: an IPv6 address is one, so its folder ("::1") is the name's and
  // can't be held; a host that's no RFC 3986 name makes no prefix, and getFullPath nothing.
  request.name = "//::1/v6";
  const auto v6 = importer.import(**project, request);
  REQUIRE_FALSE(v6.has_value());
  CHECK(v6.error().message == "::1 contains an invalid character: ':'");
  request.name = "//bad_host/nohost";
  const auto nohost = importer.import(**project, request);
  REQUIRE_MESSAGE(nohost.has_value(), (nohost ? std::string() : nohost.error().to_string()));
  CHECK(nohost->programs[0].path == "/nohost");
  request.name = "~user/home";
  const auto user = importer.import(**project, request);
  REQUIRE_MESSAGE(user.has_value(), (user ? std::string() : user.error().to_string()));
  CHECK(user->programs[0].path == "/~user/home");
  // A directory walk takes a file named with a backslash (checkValidFilename looks past it, as
  // FilenameUtils.getName does), and the name's backslash is a folder.
  test::TempDir walked;
  walked.write("d/x\\y.obj", obj);
  auto walk_project = project::Project::create({walked.path(), "walked"});
  REQUIRE(walk_project.has_value());
  importer::ImportRequest walk;
  walk.file = walked.path() / "d";
  const auto items = importer.import_batch(**walk_project, walk, {});
  REQUIRE(items.size() == 1);
  CHECK_FALSE(items[0].skipped);
  REQUIRE_MESSAGE(items[0].result.has_value(), (items[0].result ? std::string() : items[0].result.error().to_string()));
  REQUIRE(items[0].result->programs.size() == 1);
  CHECK(items[0].result->programs[0].path == "/d/x/y.obj");
}

TEST_CASE("a project's library search paths are the ones Ghidra saved in its projectState") {
  test::TempDir dir;
  auto project = project::Project::create({dir.path(), "paths"});
  REQUIRE(project.has_value());
  const project::Locator& locator = (*project)->locator();
  // None saved yet.
  auto none = project::saved_strings(locator, project::kLoaderOptionsState, project::kLibrarySearchPaths);
  REQUIRE(none.has_value());
  CHECK_FALSE(none->has_value());
  // DefaultProject.save's layout: a later SaveState for the key replaces an earlier one.
  dir.write("paths.rep/projectState", R"(<?xml version="1.0" encoding="UTF-8"?>
<PROJECT>
    <PROJECT_DATA_XML_NAME NAME="LOADER_OPTIONS">
        <SAVE_STATE>
            <ARRAY NAME="Library Search Paths" TYPE="string">
                <A VALUE="/old" />
            </ARRAY>
        </SAVE_STATE>
        <SAVE_STATE>
            <STATE NAME="Perform Library Ordinal Lookup" TYPE="boolean" VALUE="true" />
            <ARRAY NAME="Library Search Paths" TYPE="string">
                <A VALUE="." />
                <A VALUE="/opt/libs" />
                <A VALUE="file:///opt/x.a|coff://" />
            </ARRAY>
        </SAVE_STATE>
    </PROJECT_DATA_XML_NAME>
    <PROJECT_DATA_XML_NAME NAME="OTHER">
        <SAVE_STATE>
            <ARRAY NAME="Library Search Paths" TYPE="string">
                <A VALUE="/not/these" />
            </ARRAY>
        </SAVE_STATE>
    </PROJECT_DATA_XML_NAME>
</PROJECT>
)");
  auto saved = project::saved_strings(locator, project::kLoaderOptionsState, project::kLibrarySearchPaths);
  REQUIRE(saved.has_value());
  REQUIRE(saved->has_value());
  CHECK(**saved == std::vector<std::string>{".", "/opt/libs", "file:///opt/x.a|coff://"});

  // Saving changes the key's last SaveState and leaves the rest of the file as it was.
  const std::string before = slurp(dir.path() / "paths.rep" / "projectState");
  REQUIRE(project::save_state(locator, project::kLoaderOptionsState,
                              {{"Perform Library Ordinal Lookup", {"boolean", "false", std::nullopt}},
                               {"Library Destination Folder", {"string", "/libs", std::nullopt}},
                               {std::string(project::kLibrarySearchPaths), {"string", std::nullopt, std::vector<std::string>{"/a", "b&c"}}}})
              .has_value());
  const std::string after = slurp(dir.path() / "paths.rep" / "projectState");
  CHECK(after.starts_with(before.substr(0, before.find("<SAVE_STATE>\n            <STATE"))));
  CHECK(after.ends_with(before.substr(before.find("    <PROJECT_DATA_XML_NAME NAME=\"OTHER\">"))));
  auto state = project::saved_state(locator, project::kLoaderOptionsState);
  REQUIRE(state.has_value());
  CHECK(state->at("Perform Library Ordinal Lookup").value == std::optional<std::string>("false"));
  CHECK(state->at("Library Destination Folder").value == std::optional<std::string>("/libs"));
  CHECK(*state->at(std::string(project::kLibrarySearchPaths)).values == std::vector<std::string>{"/a", "b&c"});

  // A project Ghidra's GUI never saved has no projectState: Geryon keeps its copy in the sidecar.
  auto fresh = project::Project::create({dir.path(), "fresh"});
  REQUIRE(fresh.has_value());
  REQUIRE(project::save_state((*fresh)->locator(), project::kLoaderOptionsState, {{"Load Libraries From Disk", {"boolean", "true", std::nullopt}}}).has_value());
  CHECK_FALSE(std::filesystem::exists(dir.path() / "fresh.rep" / "projectState"));
  auto copy = project::saved_state((*fresh)->locator(), project::kLoaderOptionsState);
  REQUIRE(copy.has_value());
  CHECK(copy->at("Load Libraries From Disk").value == std::optional<std::string>("true"));

  // Ghidra's defaults when there's no list: "." first, then the Linux directories.
  const auto defaults = importer::ghidra_default_search_paths();
  REQUIRE(defaults.size() > 2);
  CHECK(defaults[0] == ".");
  CHECK(defaults[1] == "/bin");
  CHECK(std::ranges::find(defaults, "/lib/aarch64-linux-gnu") != defaults.end());
}

TEST_CASE("a raw binary imports into a project") {
  const Install* in = install();
  if (in == nullptr) return;
  test::TempDir dir;
  std::string bytes(300, '\0');
  for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<char>(i * 7);
  dir.write("blob.bin", bytes);
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest request;
  request.file = dir.path() / "blob.bin";
  request.folder = "/raw";
  request.loader = "BinaryLoader";
  request.language = "x86:LE:32:default";
  request.loader_args = {{"-loader-baseAddr", "0x1000"}, {"-loader-blockName", "image"}};
  auto result = importer.import(**project, request);
  REQUIRE_MESSAGE(result.has_value(), (result ? "" : result.error().to_string()));
  CHECK(result->loader == "Raw Binary");
  REQUIRE(result->programs.size() == 1);
  CHECK(result->programs[0].path == "/raw/blob.bin");
  CHECK(result->programs[0].compiler_spec == "windows");  // the language's first

  // Importing again over it needs overwrite.
  CHECK_FALSE(importer.import(**project, request).has_value());

  // Named otherwise, the project's file takes the name; the bytes keep the file's.
  importer::ImportRequest renamed = request;
  renamed.name = "renamed";
  auto named = importer.import(**project, renamed);
  REQUIRE_MESSAGE(named.has_value(), (named ? "" : named.error().to_string()));
  REQUIRE(named->programs.size() == 1);
  CHECK(named->programs[0].path == "/raw/renamed");
  {
    auto renamed_files = (*project)->files("/raw");
    REQUIRE(renamed_files.has_value());
    const auto it = std::ranges::find_if(*renamed_files, [](const project::FileEntry& f) { return f.name == "renamed"; });
    REQUIRE(it != renamed_files->end());
    auto renamed_db = db::Database::open(it->item.data_dir);
    REQUIRE(renamed_db.has_value());
    auto renamed_program = program::Program::open(std::move(*renamed_db), "renamed", in->languages, *in->profile);
    REQUIRE(renamed_program.has_value());
    REQUIRE((*renamed_program)->file_bytes().size() == 1);
    CHECK((*renamed_program)->file_bytes().front().name == "blob.bin");
    CHECK((*renamed_program)->blocks().front().source == "Binary Loader");
  }
  REQUIRE(importer::Importer(in->languages, in->opinions, *in->profile).summary(**project, "/raw/renamed").has_value());

  auto files = (*project)->files("/raw");
  REQUIRE(files.has_value());
  REQUIRE(files->size() == 2);
  REQUIRE(files->front().name == "blob.bin");
  auto db = db::Database::open(files->front().item.data_dir);
  REQUIRE(db.has_value());
  auto program = program::Program::open(std::move(*db), "blob.bin", in->languages, *in->profile);
  REQUIRE(program.has_value());
  const program::Program& p = **program;
  REQUIRE(p.blocks().size() == 1);
  const program::MemoryBlock& b = p.blocks().front();
  CHECK(b.name == "image");
  CHECK(b.start.str() == "ram:1000");
  CHECK(b.length == 300);
  CHECK(b.source == "Binary Loader");
  CHECK(b.flags == (program::MemoryBlock::Read | program::MemoryBlock::Write | program::MemoryBlock::Execute));
  std::vector<std::byte> read(300);
  REQUIRE(p.read_block(b, 0, read).has_value());
  CHECK(std::memcmp(read.data(), bytes.data(), bytes.size()) == 0);
  REQUIRE(p.file_bytes().size() == 1);
  CHECK(p.file_bytes().front().name == "blob.bin");
  CHECK(p.file_bytes().front().size == 300);
  CHECK(option(p, "Executable Format") == "Raw Binary");
  CHECK(option(p, "Executable MD5").size() == 32);
  CHECK(option(p, "Executable SHA256") == sha256_hex(bytes));
  CHECK(option(p, "Source Languages").empty());
  auto fragments = p.tree_fragments();
  REQUIRE(fragments.has_value());
  REQUIRE(fragments->size() == 1);
  CHECK(fragments->front().path == "/image");
}

TEST_CASE("Add to Program loads a file into an open program as one step") {
  const Install* in = install();
  if (in == nullptr) return;
  test::TempDir dir;
  dir.write("blob.bin", std::string(300, '\x90'));
  dir.write("more.bin", std::string(64, '\xcc'));
  // Intel HEX: four bytes at 0x1000, where the program has memory already, then the end.
  dir.write("over.hex", ":04100000DEADBEEFB4\n:00000001FF\n");
  auto project = project::Project::create({dir.path(), "into"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest first;
  first.file = dir.path() / "blob.bin";
  first.loader = "BinaryLoader";
  first.language = "x86:LE:32:default";
  first.loader_args = {{"-loader-baseAddr", "0x1000"}};
  REQUIRE(importer.import(**project, first).has_value());
  auto files = (*project)->files("/");
  REQUIRE(files.has_value());
  REQUIRE(files->size() == 1);
  const project::FileEntry file = files->front();
  auto db = db::Database::open(file.item.data_dir);
  REQUIRE(db.has_value());
  auto opened = program::Program::open(std::move(*db), "blob.bin", in->languages, *in->profile);
  REQUIRE(opened.has_value());
  program::Program& p = **opened;
  auto editor = edit::Editor::open(p, file.item.data_dir);
  REQUIRE(editor.has_value());
  auto model = listing::ListingModel::open(p, listing::ListingModel::default_config(p));
  REQUIRE(model.has_value());
  (*editor)->use_model(model->get());

  // Only the loaders that can load into a program, in its language.
  const importer::FilePlan plan = importer.plan_into(dir.path() / "more.bin", p);
  REQUIRE_FALSE(plan.supported.empty());
  for (const loaders::SupportedSpecs& s : plan.supported) {
    CHECK(s.loader->supports_load_into());
    REQUIRE(s.specs.size() == 1);
    CHECK(s.specs.front().language == "x86:LE:32:default");
    CHECK(s.specs.front().compiler_spec == "windows");
  }
  REQUIRE(plan.chosen);
  CHECK(plan.chosen->loader == "Raw Binary");
  const loaders::ExistingProgram existing = importer::existing_program(p);
  REQUIRE(existing.blocks.size() == 1);
  CHECK(existing.blocks.front().start == 0x1000);
  CHECK(existing.blocks.front().end == 0x112b);
  auto provider = loaders::ByteProvider::open(dir.path() / "more.bin");
  REQUIRE(provider.has_value());
  auto options = importer.options_for(**project, *plan.chosen, *provider, &existing);
  REQUIRE(options.has_value());
  const auto named = [&](std::string_view name) { return std::ranges::find_if(*options, [&](const loaders::Option& o) { return o.name == name; }); };
  REQUIRE(named("Overlay") != options->end());  // only when loading into a program
  const auto language = loaders::Language::open(*in->languages.find("x86:LE:32:default"), "windows");
  REQUIRE(language.has_value());

  importer::ImportRequest request;
  request.file = dir.path() / "more.bin";
  request.spec = plan.chosen;
  // Where there's memory already, without an overlay: the options are refused, and nothing changes.
  REQUIRE(named("Base Address")->parse("0x1010", language->get()));
  request.options = *options;
  auto refused = importer.import_into(**editor, p, **model, request);
  REQUIRE_FALSE(refused.has_value());
  CHECK(refused.error().message == "Memory Conflict: Use <Options...> to change the base address!");
  CHECK(p.blocks().size() == 1);
  CHECK_FALSE((*editor)->can_undo());

  REQUIRE(named("Base Address")->parse("0x2000", language->get()));
  REQUIRE(named("Block Name")->parse("more", language->get()));
  request.options = *options;
  db::Changes changed;
  auto added = importer.import_into(**editor, p, **model, request, &changed);
  REQUIRE_MESSAGE(added.has_value(), (added ? "" : added.error().to_string()));
  CHECK(added->loader == "Raw Binary");
  CHECK(added->programs.empty());
  CHECK_FALSE(changed.records.empty());
  REQUIRE(p.blocks().size() == 2);
  const auto more = std::ranges::find_if(p.blocks(), [](const program::MemoryBlock& b) { return b.name == "more"; });
  REQUIRE(more != p.blocks().end());
  CHECK(more->start.offset == 0x2000);
  CHECK(more->length == 64);
  CHECK(p.file_bytes().size() == 2);
  REQUIRE((*editor)->undo_names().size() == 1);  // the file bytes and the block: one step
  CHECK((*editor)->undo_names().front() == "Loading - Raw Binary");
  CHECK((*editor)->commits() >= 1);

  // The summary has the program as it is now.
  auto summary = importer.summary(**project, "/blob.bin", **editor);
  REQUIRE(summary.has_value());
  CHECK(std::ranges::find(*summary, std::pair<std::string, std::string>{"# of Memory Blocks", "2"}) != summary->end());
  CHECK(summary->front() == std::pair<std::string, std::string>{"Project File Name", "blob.bin"});

  // A hex record over memory there already goes into a new overlay, as MemoryBlockUtils puts it.
  const importer::FilePlan hex = importer.plan_into(dir.path() / "over.hex", p);
  const auto intel = std::ranges::find_if(hex.supported, [](const loaders::SupportedSpecs& s) { return s.loader->name() == "Intel Hex"; });
  REQUIRE(intel != hex.supported.end());
  importer::ImportRequest overlay;
  overlay.file = dir.path() / "over.hex";
  overlay.spec = intel->specs.front();
  auto put = importer.import_into(**editor, p, **model, overlay);
  REQUIRE_MESSAGE(put.has_value(), (put ? "" : put.error().to_string()));
  CHECK(std::ranges::any_of(put->log, [](const std::string& line) { return line.starts_with("Conflict attempting to create memory block"); }));
  REQUIRE(p.blocks().size() == 3);
  CHECK(std::ranges::any_of(p.blocks(), [](const program::MemoryBlock& b) { return b.start.space->is_overlay() && b.length == 4; }));
  CHECK((*editor)->undo_names().front() == "Loading - Intel Hex");

  // With no undo kept (db.max_undos 0), the load still has its step while it runs, and none after.
  (*editor)->set_max_undos(0);
  importer::ImportRequest none = request;
  REQUIRE(named("Base Address")->parse("0x3000", language->get()));
  REQUIRE(named("Block Name")->parse("none", language->get()));
  none.options = *options;
  REQUIRE(importer.import_into(**editor, p, **model, none).has_value());
  CHECK((*editor)->max_undos() == 0);
  CHECK_FALSE((*editor)->can_undo());
  CHECK(p.blocks().size() == 4);
  (*editor)->set_max_undos(50);
  overlay.file = dir.path() / "over.hex";
  REQUIRE(importer.import_into(**editor, p, **model, overlay).has_value());
  REQUIRE(p.blocks().size() == 5);

  // Undone, it's gone again; and undone for good, as a failed load is, nothing's left to redo.
  REQUIRE((*editor)->undo().has_value());
  (*model)->apply((*editor)->changes());
  CHECK(p.blocks().size() == 4);
  CHECK((*editor)->can_redo());
  (*editor)->discard_undone();
  CHECK_FALSE((*editor)->can_redo());
  CHECK((*editor)->undo_names().empty());  // what came before went with db.max_undos 0
}

TEST_CASE("a trial load makes its programs in memory and keeps none") {
  const Install* in = install();
  if (in == nullptr) return;
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  const std::string bytes(128, '\x90');
  const loaders::ByteProvider provider = provider_of(bytes, "blob.bin");
  const auto specs = loaders::supported_load_specs(provider, importer.environment());
  const auto raw = std::ranges::find_if(specs, [](const loaders::SupportedSpecs& s) { return s.loader->name() == "Raw Binary"; });
  REQUIRE(raw != specs.end());
  loaders::LoadSpec spec = raw->specs.front();
  spec.language = "x86:LE:32:default";
  spec.compiler_spec = "windows";
  const auto language = loaders::Language::open(*in->languages.find(spec.language), spec.compiler_spec);
  REQUIRE(language.has_value());
  test::TempDir dir;
  const std::filesystem::path scratch = dir.path() / "scratch";
  auto loaded = importer.trial_load(provider, spec, **language, scratch);
  REQUIRE_MESSAGE(loaded.has_value(), (loaded ? "" : loaded.error().to_string()));
  CHECK(loaded->loader == "Raw Binary");
  CHECK(loaded->programs.empty());
  CHECK_FALSE(std::filesystem::exists(scratch));
  // What a loader can't take is an error, not a crash.
  const loaders::ByteProvider junk = provider_of(std::string("\x7f" "ELF\x02\x01\x01", 7), "junk");
  loaders::LoadSpec elf = spec;
  elf.loader = "Executable and Linking Format (ELF)";
  CHECK_FALSE(importer.trial_load(junk, elf, **language, scratch).has_value());
}

TEST_CASE("what the loader fuzzers found loads without harm") {
  const Install* in = install();
  if (in == nullptr) return;
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  // tests/fuzz/regressions/<fuzzer>/<input>, each fuzzer named for its loader.
  const std::map<std::string, std::string> loaders = {
      {"raw_load_fuzz", "Raw Binary"}, {"ihex_load_fuzz", "Intel Hex"}, {"srec_load_fuzz", "Motorola Hex"},
      {"elf_load_fuzz", "Executable and Linking Format (ELF)"}, {"pe_load_fuzz", "Portable Executable (PE)"},
      {"macho_load_fuzz", "Mac OS X Mach-O"}, {"coff_load_fuzz", "Common Object File Format (COFF)"},
      {"mscoff_load_fuzz", "MS Common Object File Format (COFF)"}};
  int inputs = 0;
  test::TempDir scratch;
  for (const auto& dir : std::filesystem::directory_iterator(GERYON_FUZZ_REGRESSIONS)) {
    // The prototype fuzzer's are C prototypes, which changeset_test applies, and the changeset
    // fuzzer's ChangeSets, which it reads; the PDB and Function ID fuzzers' are formats_test's, the
    // PDB applicator's are applied below, the DWARF and GCC exception fuzzers' are only their seeds,
    // the MCP fuzzer's (mcp.toml, a batch) are in settings_test, mcp_test and ai_actions_test, and
    // the coverage readers' and set expressions' are overlays_test's, and the database
    // writer fuzzer's are databases, used as its seeds when it runs; the BinDiff readers' are a
    // BinExport file and a .BinDiff result (bindiff_test's); the value fuzzer's are Edit Value's text
    // (program_test's); the header fuzzer's are cparse_test's.
    const std::string fuzzer = dir.path().filename().string();
    if (fuzzer == "prototype_fuzz" || fuzzer == "changeset_fuzz" || fuzzer == "pdb_fuzz" || fuzzer == "fid_fuzz" || fuzzer == "pdb_apply_fuzz" ||
        fuzzer == "dwarf_fuzz" || fuzzer == "gcc_exceptions_fuzz" || fuzzer == "mcp_fuzz" || fuzzer == "drcov_fuzz" || fuzzer == "modoff_fuzz" ||
        fuzzer == "addresses_fuzz" || fuzzer == "coverage_expr_fuzz" || fuzzer == "db_write_fuzz" || fuzzer == "binexport_fuzz" || fuzzer == "bindiff_fuzz" ||
        fuzzer == "value_fuzz" || fuzzer == "types_fuzz") {
      continue;
    }
    if (dir.path().filename() == "dyld_fuzz" || dir.path().filename() == "archive_fuzz") {
      // The dyld cache's file system, and the archives: mounted, every
      // file opened.
      for (const auto& file : std::filesystem::directory_iterator(dir.path())) {
        INFO(file.path().string());
        ++inputs;
        auto provider = loaders::ByteProvider::open(file.path());
        REQUIRE(provider.has_value());
        std::optional<loaders::Container> cache;
        try {
          cache = loaders::probe_container(*provider, fuzzer == "dyld_fuzz");
        } catch (const loaders::ContainerFailure&) {
          continue;  // a RuntimeException as Java's mount throws one
        }
        if (!cache) continue;
        std::function<void(const loaders::Container::Entry&)> open_all = [&](const loaders::Container::Entry& folder) {
          for (const std::size_t i : folder.listing) {
            const loaders::Container::Entry& e = cache->entry(i);
            if (e.directory) {
              open_all(e);
              continue;
            }
            try {
              (void)cache->open(e);
            } catch (const loaders::IoError&) {
            } catch (const loaders::ContainerFailure&) {
            }
          }
        };
        open_all(cache->root());
      }
      continue;
    }
    const auto named = loaders.find(dir.path().filename().string());
    REQUIRE(named != loaders.end());
    const loaders::Loader* loader = loaders::find_loader(named->second);
    REQUIRE(loader != nullptr);
    for (const auto& file : std::filesystem::directory_iterator(dir.path())) {
      INFO(file.path().string());
      ++inputs;
      auto provider = loaders::ByteProvider::open(file.path());
      REQUIRE(provider.has_value());
      std::vector<loaders::LoadSpec> specs;
      try {
        specs = loader->find_load_specs(*provider, importer.environment());
      } catch (const loaders::IoError&) {
        continue;
      }
      // As the harness does: the first preferred spec, a language-less one given x86's.
      if (specs.empty()) continue;
      loaders::LoadSpec spec = specs.front();
      for (const loaders::LoadSpec& s : specs) {
        if (s.preferred) {
          spec = s;
          break;
        }
      }
      if (spec.language.empty()) {
        spec.language = "x86:LE:32:default";
        spec.compiler_spec = "windows";
      }
      const auto language = loaders::Language::open(*in->languages.find(spec.language), spec.compiler_spec);
      REQUIRE(language.has_value());
      (void)importer.trial_load(*provider, spec, **language, scratch.path() / "trial");
    }
  }
  CHECK(inputs > 0);
}

TEST_CASE("what the PDB applicator fuzzer found applies to a small PE without hanging") {
  // tests/fuzz/regressions/pdb_apply_fuzz, as the fuzzer applies them. Each keeps Java's
  // MultiphaseDataTypeResolver going round for ever, a pointer to itself waiting on itself and a
  // pointer into the other stream asking again and again for what was applied under another
  // number; here an IllegalStateException ends the application.
  auto trial = test::TrialProgram::load(test::minimal_pe_dll(), "pdb-apply-regressions", "Portable Executable (PE)");
  if (trial == nullptr) return;
  std::map<std::string, std::string> endless;
  for (const auto& file : std::filesystem::directory_iterator(std::filesystem::path(GERYON_FUZZ_REGRESSIONS) / "pdb_apply_fuzz")) {
    INFO(file.path().string());
    auto provider = formats::ByteProvider::open(file.path());
    REQUIRE(provider.has_value());
    std::unique_ptr<formats::pdb::Pdb> pdb;
    try {
      pdb = formats::pdb::Pdb::parse(std::move(*provider));
      pdb->deserialize_directory();
      pdb->deserialize_type_streams();
    } catch (const formats::pdb::PdbError&) {
      continue;
    } catch (const formats::IoError&) {
      continue;
    }
    trial->analyze([&](analysis::Manager& manager) {
      auto state = analysis::pdb::new_analysis_state();
      try {
        (void)analysis::pdb::apply_types_and_main_symbols(manager, *pdb, file.path().string(), {}, *state);
      } catch (const analysis::pdb::JavaError& e) {
        if (e.type == "java.lang.IllegalStateException") endless[file.path().filename().string()] = e.what();
      } catch (const formats::pdb::PdbRuntimeError&) {
      }
    });
  }
  CHECK(endless["pointer-to-itself"] == "type record TYPE[4096] waits on records that wait on it");
  CHECK(endless["pointer-into-the-other-stream"].ends_with("is applied again: what waits on it doesn't find it"));
}

TEST_CASE("Apply Function Variables makes S_REGREL32 records on the stack pointer stack variables, after the prolog's change") {
  // The corpus's regrel PDB: lld's, each local rewritten as an S_REGREL32 (every third on RBP).
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path dir = corpus / "bin/pe-pdb/x86_64-pc-windows-msvc/regrel";
  if (!std::filesystem::exists(dir / "pe_pdb.exe") || !std::filesystem::exists(dir / "pe_pdb.pdb")) return;
  const std::string exe = slurp(dir / "pe_pdb.exe");
  std::vector<std::byte> bytes(exe.size());
  std::memcpy(bytes.data(), exe.data(), exe.size());
  auto trial = test::TrialProgram::load(std::move(bytes), "regrel", "Portable Executable (PE)");
  if (trial == nullptr) return;
  auto provider = formats::ByteProvider::open(dir / "pe_pdb.pdb");
  REQUIRE(provider.has_value());
  auto pdb = formats::pdb::Pdb::parse(std::move(*provider));
  pdb->deserialize_directory();
  pdb->deserialize_type_streams();
  const auto variables = [](const program::Function& f) {
    std::vector<std::string> out;
    for (const auto* list : {&f.params, &f.locals}) {
      for (const program::Variable& v : *list) {
        const std::string storage = program::serialize_storage(v.storage);
        if (storage.starts_with("Stack")) out.push_back(v.name + "@" + storage);
      }
    }
    std::ranges::sort(out);
    return out;
  };
  trial->analyze([&](analysis::Manager& manager) {
    analysis::pdb::ApplicatorOptions options;
    options.apply_function_variables = true;
    auto state = analysis::pdb::new_analysis_state();
    REQUIRE(analysis::pdb::apply_types_and_main_symbols(manager, *pdb, (dir / "pe_pdb.pdb").string(), options, *state).value_or(false));
    REQUIRE(analysis::pdb::apply_function_internals(manager, *pdb, (dir / "pe_pdb.pdb").string(), options, *state).value_or(false));
    const listing::ListingModel& model = manager.model();
    const program::AddressSpace* ram = model.program().addresses().default_space();
    // memset: dst at 8, the second "dst" at 0x14 as dst@14, RBP's n left out, d at 0.
    const program::Function* memset = model.function_at(program::Address{ram, 0x140001000});
    REQUIRE(memset != nullptr);
    CHECK(variables(*memset) == std::vector<std::string>{"d@Stack[0x0]:8", "dst@14@Stack[0x14]:4", "dst@Stack[0x8]:8"});
    // entry: img, a struct the convention passes by reference, a pointer on the stack at 0x40.
    const program::Function* entry = model.function_at(program::Address{ram, 0x1400010d0});
    REQUIRE(entry != nullptr);
    CHECK(variables(*entry) == std::vector<std::string>{"i@Stack[0x3c]:4", "img@Stack[0x40]:8"});
  });
}

TEST_CASE("a container's file searches its own folder in the container for its libraries: '.'") {
  const Install* in = install();
  if (in == nullptr) return;
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path native = corpus / "bin/system/aarch64-linux-gnu/native";
  if (!std::filesystem::exists(native / "libz.so.1") || !std::filesystem::exists(native / "ssh")) return;
  // usr/bin/ssh and usr/bin/libz.so.1 side by side in a tar.gz.
  std::vector<std::byte> tar(64 << 20);
  std::size_t used = 0;
  archive* a = archive_write_new();
  archive_write_set_format_pax_restricted(a);
  archive_write_add_filter_gzip(a);
  archive_write_open_memory(a, tar.data(), tar.size(), &used);
  for (const char* name : {"ssh", "libz.so.1"}) {
    std::ifstream f(native / name, std::ios::binary);
    const std::string bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    archive_entry* e = archive_entry_new();
    archive_entry_set_pathname(e, (std::string("usr/bin/") + name).c_str());
    archive_entry_set_filetype(e, AE_IFREG);
    archive_entry_set_perm(e, 0755);
    archive_entry_set_size(e, static_cast<la_int64_t>(bytes.size()));
    archive_write_header(a, e);
    archive_write_data(a, bytes.data(), bytes.size());
    archive_entry_free(e);
  }
  archive_write_close(a);
  archive_write_free(a);
  tar.resize(used);
  test::TempDir dir;
  dir.write("fw.tgz", std::string(reinterpret_cast<const char*>(tar.data()), tar.size()));
  auto outer = loaders::ByteProvider::open(dir.path() / "fw.tgz");
  REQUIRE(outer.has_value());
  auto ssh = loaders::locate(*outer, "/usr/bin/ssh");
  REQUIRE_MESSAGE(ssh, (ssh ? "" : ssh.error().message));
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest request;
  request.file = dir.path() / "fw.tgz";
  request.headless = true;
  request.loader_args = {{"-loader-loadLibraries", "true"}};
  request.library_search_paths = std::vector<std::string>{"."};
  auto result = importer.import(**project, request, *ssh->file);
  REQUIRE_MESSAGE(result.has_value(), (result ? "" : result.error().to_string()));
  INFO(result->log_text);
  std::vector<std::string> paths;
  for (const importer::ImportedProgram& p : result->programs) paths.push_back(p.path);
  CHECK(paths == std::vector<std::string>{"/ssh", "/libz.so.1"});
  CHECK(result->log_text.find("Loading file://" + (dir.path() / "fw.tgz").string() + "?MD5=") != std::string::npos);
  CHECK(result->log_text.find("|tar:///usr/bin/libz.so.1?MD5=") != std::string::npos);
  CHECK(result->log_text.find("[libz.so.1] -> [/libz.so.1]") != std::string::npos);
}

TEST_CASE("an ELF links to a library already in its folder, and its exports move there") {
  const Install* in = install();
  if (in == nullptr) return;
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path native = corpus / "bin/system/aarch64-linux-gnu/native";
  if (!std::filesystem::exists(native / "libz.so.1") || !std::filesystem::exists(native / "ssh")) return;
  test::TempDir dir;
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  const auto import = [&](const char* name, const char* folder) {
    importer::ImportRequest request;
    request.file = native / name;
    request.folder = folder;
    auto result = importer.import(**project, request);
    REQUIRE_MESSAGE(result.has_value(), (result ? "" : result.error().to_string()));
    return *result;
  };
  import("libz.so.1", "/native");
  const auto linked = import("ssh", "/native");
  CHECK(std::ranges::any_of(linked.log, [](const std::string& l) { return l == "  [libz.so.1] -> [/native/libz.so.1] (previously imported)"; }));
  const auto unlinked = import("ssh", "/alone");
  CHECK(std::ranges::any_of(unlinked.log, [](const std::string& l) { return l == "  [libz.so.1] -> not found in project"; }));

  // In the folder with libz, libz.so.1 is that program, and the six functions it exports are its.
  const auto in_libz = [&](const char* folder) {
    auto files = (*project)->files(folder);
    REQUIRE(files.has_value());
    const auto ssh = std::ranges::find_if(*files, [](const project::FileEntry& f) { return f.name == "ssh"; });
    REQUIRE(ssh != files->end());
    auto db = db::Database::open(ssh->item.data_dir);
    REQUIRE(db.has_value());
    auto program = program::Program::open(std::move(*db), "ssh", in->languages, *in->profile);
    REQUIRE(program.has_value());
    auto symbols = program::SymbolTable::load(**program);
    REQUIRE(symbols.has_value());
    std::optional<std::int64_t> libz;
    std::optional<std::string> path;
    for (const program::Symbol& s : symbols->all()) {
      if (symbols->type_name(s) == "Library" && s.stored_name == "libz.so.1") {
        libz = s.id;
        path = s.library_path;
      }
    }
    REQUIRE(libz);
    const auto functions = std::ranges::count_if(symbols->all(), [&](const program::Symbol& s) { return s.parent == *libz && symbols->type_name(s) == "Function"; });
    return std::pair{path, functions};
  };
  const auto [path, functions] = in_libz("/native");
  CHECK(path == std::optional<std::string>{"/native/libz.so.1"});
  CHECK(functions == 6);
  const auto [no_path, none] = in_libz("/alone");
  CHECK_FALSE(no_path);
  CHECK(none == 0);
}

TEST_CASE("JavaHashMap iterates as java.util.HashMap does, its tree bins too") {
  // Orders java.util.HashMap gave (JDK 26) for the same puts.
  using loaders::detail::JavaHashMap;
  using loaders::detail::java_string_hash;
  const auto collide = [](int pairs) {
    // "Aa" and "BB" hash alike, so every string of n of them does.
    std::vector<std::string> out;
    for (int m = 0; m < (1 << pairs); ++m) {
      std::string s;
      for (int i = pairs - 1; i >= 0; --i) s += ((m >> i) & 1) == 0 ? "Aa" : "BB";
      out.push_back(s);
    }
    return out;
  };
  const auto keys = [](const auto& map) {
    std::vector<std::string> out;
    for (const auto& [k, v] : map.ordered()) {
      if constexpr (std::is_same_v<std::decay_t<decltype(k)>, std::string>) {
        out.push_back(k);
      } else {
        out.push_back(std::to_string(k));
      }
    }
    return out;
  };
  const auto put = [](auto& map, const std::string& s) { map.put(s, 0, java_string_hash(s)); };
  for (const int n : {9, 11, 16}) {
    JavaHashMap<std::string, int> m;
    for (int i = 0; i < n; ++i) put(m, collide(4)[static_cast<std::size_t>(i)]);
    INFO(n);
    if (n == 9) CHECK(keys(m) == std::vector<std::string>{"AaAaAaAa", "AaAaAaBB", "AaAaBBAa", "AaAaBBBB", "AaBBAaAa", "AaBBAaBB", "AaBBBBAa", "AaBBBBBB", "BBAaAaAa"});
    if (n == 11) CHECK(keys(m) == std::vector<std::string>{"AaAaBBBB", "AaAaAaAa", "AaAaAaBB", "AaAaBBAa", "AaBBAaAa", "AaBBAaBB", "AaBBBBAa", "AaBBBBBB", "BBAaAaAa", "BBAaAaBB", "BBAaBBAa"});
    if (n == 16) CHECK(keys(m) == std::vector<std::string>{"AaAaBBBB", "AaAaAaAa", "AaAaAaBB", "AaAaBBAa", "AaBBAaAa", "AaBBAaBB", "AaBBBBAa", "AaBBBBBB", "BBAaAaAa", "BBAaAaBB", "BBAaBBAa", "BBAaBBBB", "BBBBAaAa", "BBBBAaBB", "BBBBBBAa", "BBBBBBBB"});
  }
  JavaHashMap<std::string, int> mixed;
  for (int i = 0; i < 40; ++i) {
    put(mixed, "f" + std::to_string(i));
    if (i < 16) put(mixed, collide(4)[static_cast<std::size_t>(i)]);
  }
  CHECK(keys(mixed) == std::vector<std::string>{"f10", "f12", "f11", "f14", "f13", "f0", "f16", "f1", "f15", "f2", "f18", "f3", "f17", "f4", "f5", "f19", "f6", "f7", "f8", "f9", "f21", "f20", "f23", "f22", "f25", "f24", "f27", "f26", "f29", "f28", "f30", "f32", "f31", "f34", "f33", "f36", "AaAaBBBB", "AaAaAaAa", "AaAaAaBB", "AaAaBBAa", "AaBBAaAa", "AaBBAaBB", "AaBBBBAa", "AaBBBBBB", "BBAaAaAa", "BBAaAaBB", "BBAaBBAa", "BBAaBBBB", "BBBBAaAa", "BBBBBBAa", "BBBBBBBB", "f35", "BBBBAaBB", "f38", "f37", "f39"});
  // Grown past 64 buckets with a tree bin, then split and untreeified as more names come.
  JavaHashMap<std::string, int> grow;
  for (const std::string& s : collide(6)) put(grow, s);
  for (int i = 0; i < 200; ++i) put(grow, "g" + std::to_string(i));
  CHECK(keys(grow) == std::vector<std::string>{"g105", "g104", "g103", "g102", "g101", "g100", "g109", "g108", "g107", "g106", "g127", "g126", "g125", "g124", "g123", "g122", "g121", "g120", "g129", "g128", "g116", "g115", "g114", "g113", "g112", "g111", "g110", "g119", "g118", "g117", "g149", "g148", "g147", "g146", "g145", "g144", "g143", "g142", "g141", "g140", "AaBBAaAaAaBB", "AaAaBBBBBBBB", "AaAaAaBBBBBB", "AaAaAaAaBBBB", "AaAaAaAaAaAa", "g138", "AaAaAaAaAaBB", "AaAaAaAaBBAa", "AaAaAaBBAaAa", "AaAaAaBBAaBB", "AaAaAaBBBBAa", "AaAaBBAaAaAa", "AaAaBBAaAaBB", "AaAaBBAaBBAa", "AaAaBBAaBBBB", "AaAaBBBBAaAa", "AaAaBBBBAaBB", "AaAaBBBBBBAa", "AaBBAaAaAaAa", "AaBBAaAaBBAa", "AaBBAaAaBBBB", "AaBBAaBBAaAa", "AaBBAaBBAaBB", "AaBBAaBBBBAa", "AaBBAaBBBBBB", "AaBBBBAaAaAa", "AaBBBBAaAaBB", "AaBBBBAaBBAa", "AaBBBBAaBBBB", "AaBBBBBBAaAa", "AaBBBBBBAaBB", "AaBBBBBBBBAa", "AaBBBBBBBBBB", "BBAaAaAaAaAa", "BBAaAaAaAaBB", "BBAaAaAaBBAa", "BBAaAaAaBBBB", "BBAaAaBBAaAa", "BBAaAaBBAaBB", "BBAaAaBBBBAa", "BBAaAaBBBBBB", "BBAaBBAaAaAa", "BBAaBBAaAaBB", "BBAaBBAaBBAa", "BBAaBBAaBBBB", "BBAaBBBBAaAa", "BBAaBBBBAaBB", "BBAaBBBBBBAa", "BBAaBBBBBBBB", "BBBBAaAaAaAa", "BBBBAaAaAaBB", "BBBBAaAaBBAa", "BBBBAaAaBBBB", "BBBBAaBBAaAa", "BBBBAaBBAaBB", "BBBBAaBBBBAa", "BBBBAaBBBBBB", "BBBBBBAaAaAa", "BBBBBBAaAaBB", "BBBBBBAaBBAa", "BBBBBBAaBBBB", "BBBBBBBBAaAa", "BBBBBBBBAaBB", "BBBBBBBBBBAa", "BBBBBBBBBBBB", "g137", "g136", "g135", "g134", "g133", "g132", "g131", "g130", "g0", "g1", "g2", "g3", "g4", "g5", "g6", "g7", "g8", "g9", "g139", "g169", "g168", "g167", "g166", "g11", "g165", "g10", "g164", "g13", "g163", "g12", "g162", "g15", "g161", "g14", "g160", "g17", "g16", "g19", "g18", "g159", "g158", "g157", "g20", "g156", "g155", "g22", "g154", "g21", "g153", "g24", "g152", "g23", "g151", "g26", "g150", "g25", "g28", "g27", "g29", "g31", "g189", "g30", "g188", "g33", "g187", "g32", "g186", "g35", "g185", "g34", "g184", "g37", "g183", "g36", "g182", "g39", "g181", "g38", "g180", "g40", "g179", "g42", "g178", "g41", "g177", "g44", "g176", "g43", "g175", "g46", "g174", "g45", "g173", "g48", "g172", "g47", "g171", "g170", "g49", "g51", "g50", "g53", "g52", "g55", "g54", "g57", "g56", "g59", "g58", "g60", "g62", "g61", "g64", "g63", "g199", "g66", "g198", "g65", "g197", "g68", "g196", "g67", "g195", "g194", "g69", "g193", "g192", "g191", "g190", "g71", "g70", "g73", "g72", "g75", "g74", "g77", "g76", "g79", "g78", "g80", "g82", "g81", "g84", "g83", "g86", "g85", "g88", "g87", "g89", "g91", "g90", "g93", "g92", "g95", "g94", "g97", "g96", "g99", "g98"});
  // Long.hashCode, keys sharing a bucket at every size.
  JavaHashMap<std::int64_t, int> longs;
  const auto put_long = [&](std::int64_t v) { longs.put(v, 0, static_cast<std::int32_t>(static_cast<std::uint64_t>(v) ^ (static_cast<std::uint64_t>(v) >> 32))); };
  for (std::int64_t i = 0; i < 70; ++i) put_long(i << 20);
  for (std::int64_t i = 0; i < 30; ++i) put_long(i * 7 + 1);
  CHECK(keys(longs) == std::vector<std::string>{"0", "16777216", "33554432", "50331648", "67108864", "1", "8", "15", "1048576", "17825792", "34603008", "51380224", "68157440", "22", "29", "2097152", "18874368", "35651584", "52428800", "69206016", "36", "43", "3145728", "19922944", "36700160", "53477376", "70254592", "50", "57", "4194304", "64", "20971520", "37748736", "54525952", "71303168", "71", "78", "5242880", "22020096", "38797312", "55574528", "72351744", "85", "92", "6291456", "23068672", "39845888", "56623104", "99", "106", "7340032", "24117248", "40894464", "57671680", "113", "120", "127", "25165824", "8388608", "41943040", "58720256", "134", "141", "26214400", "9437184", "42991616", "59768832", "148", "155", "27262976", "10485760", "44040192", "60817408", "162", "169", "28311552", "176", "11534336", "45088768", "61865984", "183", "190", "29360128", "12582912", "46137344", "62914560", "197", "204", "30408704", "13631488", "47185920", "63963136", "14680064", "31457280", "48234496", "65011712", "15728640", "32505856", "49283072", "66060288"});
}

TEST_CASE("the Apple inputs left to Ghidra are told apart: a whole dyld cache, a dylib extracted from one, a kernelcache") {
  // A 64-bit Mach-O with one segment of that name and nothing in it.
  const auto macho = [](std::string_view segment) {
    std::vector<std::byte> out(32 + 72);
    const auto le32 = [&](std::size_t at, std::uint32_t v) {
      for (int i = 0; i < 4; ++i) out[at + static_cast<std::size_t>(i)] = static_cast<std::byte>(v >> (8 * i));
    };
    le32(0, 0xfeedfacf);
    le32(4, 0x0100000c);  // arm64
    le32(12, 2);          // MH_EXECUTE
    le32(16, 1);
    le32(20, 72);
    le32(32, 0x19);  // LC_SEGMENT_64
    le32(36, 72);
    for (std::size_t i = 0; i < segment.size(); ++i) out[40 + i] = static_cast<std::byte>(segment[i]);
    return loaders::ByteProvider::from_bytes(std::move(out), "k");
  };
  CHECK(loaders::left_to_ghidra(macho("__PRELINK_TEXT")) == "a kernelcache (a prelinked kernel)");
  CHECK_FALSE(loaders::left_to_ghidra(macho("__TEXT")));
  CHECK_FALSE(loaders::left_to_ghidra(loaders::ByteProvider::from_bytes(std::vector<std::byte>(64), "zeros")));
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path split = corpus / "bin/dyld/arm64-apple-macos11.0/split";
  if (!std::filesystem::exists(split / "dyld_shared_cache_arm64.symbols")) return;
  auto base = loaders::ByteProvider::open(split / "dyld_shared_cache_arm64");
  REQUIRE(base.has_value());
  CHECK(loaders::left_to_ghidra(*base) == "a dyld shared cache");
  const auto cache = loaders::probe_container(*base, true);
  REQUIRE(cache);
  const loaders::Container::Entry* plib = cache->lookup("/usr/lib/libplib.dylib", [](std::string_view a, std::string_view b) { return a.compare(b); });
  REQUIRE(plib != nullptr);
  CHECK(loaders::left_to_ghidra(cache->open(*plib)) == "a dylib extracted from a dyld shared cache");
}

TEST_CASE("a dyld shared cache is a library search path, its dylibs loaded from it, split or not") {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path split = corpus / "bin/dyld/arm64-apple-macos11.0/split";
  if (!std::filesystem::exists(split / "dyld_shared_cache_arm64.symbols")) return;
  auto base = loaders::ByteProvider::open(split / "dyld_shared_cache_arm64");
  REQUIRE(base.has_value());
  // Only a search path opens one: a batch import's probe leaves it alone.
  CHECK_FALSE(loaders::probe_container(*base));
  const auto cache = loaders::probe_container(*base, true);
  REQUIRE(cache);
  CHECK(cache->type() == "dyldcachev1");
  const auto exact = [](std::string_view a, std::string_view b) { return a.compare(b); };
  // Each dylib by its image's path; the alias at libplib's address and the image no mapping
  // holds aren't there.
  const loaders::Container::Entry* plib = cache->lookup("/usr/lib/libplib.dylib", exact);
  REQUIRE(plib != nullptr);
  const loaders::Container::Entry* q = cache->lookup("/System/Library/Frameworks/Q.framework/Versions/A/Q", exact);
  REQUIRE(q != nullptr);
  CHECK(cache->lookup("/usr/lib/libplib.A.dylib", exact) == nullptr);
  CHECK(cache->lookup("/usr/lib/libnowhere.dylib", exact) == nullptr);
  // What no dylib holds, a file per piece of each mapping, named for its file and its flags.
  CHECK(cache->lookup("/DYLD/dyld_shared_cache_arm64/AUTH.1.0x180010000-0x180014000", exact) != nullptr);
  CHECK(cache->lookup("/DYLD/dyld_shared_cache_arm64.1/DATA_DIRTY.1.0x180110000-0x180114000", exact) != nullptr);
  CHECK(cache->lookup("/DYLD/dyld_shared_cache_arm64.2/DYLD.0.0x180200000-0x180204000", exact) != nullptr);
  // A dylib comes out as a Mach-O of its own, the local symbols the cache moved to its .symbols
  // file back in its symbol table, and the extractor's footer last.
  const loaders::ByteProvider dylib = cache->open(*plib);
  CHECK(dylib.fsrl() == base->fsrl() + "|dyldcachev1:///usr/lib/libplib.dylib");
  const std::string_view text(reinterpret_cast<const char*>(dylib.bytes().data()), dylib.length());
  CHECK(text.substr(0, 4) == std::string_view("\xcf\xfa\xed\xfe", 4));
  CHECK(text.ends_with("Ghidra DYLD extraction v1"));
  CHECK(text.find(std::string_view("_helper\0", 8)) != std::string_view::npos);
  // A subcache on its own, and a one-file cache whose full header names no subcaches, are taken
  // for subcaches: nothing opens them.
  auto sub = loaders::ByteProvider::open(split / "dyld_shared_cache_arm64.1");
  REQUIRE(sub.has_value());
  CHECK_FALSE(loaders::probe_container(*sub, true));
  auto refused = loaders::ByteProvider::open(corpus / "bin/dyld/arm64-apple-macos11.0/refused/dyld_shared_cache_arm64");
  REQUIRE(refused.has_value());
  CHECK_FALSE(loaders::probe_container(*refused, true));

  // An app that links to both, with the cache its search path, loads them from it: the
  // framework it names as Q.framework/Q from the image under Versions/A (MachoLoader's lookup).
  const Install* in = install();
  if (in == nullptr) return;
  test::TempDir dir;
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest request;
  request.file = split / "app";
  request.loader_args = {{"-loader-loadLibraries", "true"}};
  request.library_search_paths = std::vector<std::string>{(split / "dyld_shared_cache_arm64").string()};
  auto result = importer.import(**project, request);
  REQUIRE_MESSAGE(result.has_value(), (result ? "" : result.error().to_string()));
  std::vector<std::string> paths;
  for (const importer::ImportedProgram& p : result->programs) paths.push_back(p.path);
  CHECK(paths == std::vector<std::string>{"/app", "/System/Library/Frameworks/Q.framework/Q", "/usr/lib/libplib.dylib"});
  const std::string loading = "Loading " + base->qualified_fsrl() + "|dyldcachev1:///System/Library/Frameworks/Q.framework/Versions/A/Q?MD5=";
  CHECK(result->log_text.find(loading) != std::string::npos);
  CHECK(result->log_text.find("  [/usr/lib/libplib.dylib] -> [/usr/lib/libplib.dylib] (previously imported)") != std::string::npos);

  // A project holding the framework under its version links to it there (lookupLibraryInFolder).
  auto linked = project::Project::create({dir.path(), "linked"});
  REQUIRE(linked.has_value());
  const loaders::ByteProvider framework = cache->open(*q);
  {
    std::ofstream out(dir.path() / "Q", std::ios::binary);
    out.write(reinterpret_cast<const char*>(framework.bytes().data()), static_cast<std::streamsize>(framework.length()));
  }
  importer::ImportRequest lib;
  lib.file = dir.path() / "Q";
  lib.folder = "/System/Library/Frameworks/Q.framework/Versions/A";
  REQUIRE(importer.import(**linked, lib).has_value());
  importer::ImportRequest app;
  app.file = split / "app";
  auto alone = importer.import(**linked, app);
  REQUIRE_MESSAGE(alone.has_value(), (alone ? "" : alone.error().to_string()));
  CHECK(alone->log_text.find("  [/System/Library/Frameworks/Q.framework/Q] -> [/System/Library/Frameworks/Q.framework/Versions/A/Q] (previously imported)") !=
        std::string::npos);

  // Libraries bound for a folder the project can't hold: the app is saved first and stays, and
  // the first library's save fails (HeadlessAnalyzer's save loop, with nothing rolled back).
  auto kept = project::Project::create({dir.path(), "kept"});
  REQUIRE(kept.has_value());
  importer::ImportRequest bad = request;
  bad.loader_args.push_back({"-loader-libraryDestinationFolder", "/my:libs"});
  std::string bad_log;
  const auto failed = importer.import(**kept, bad, &bad_log);
  REQUIRE_FALSE(failed.has_value());
  CHECK(failed.error().message == "my:libs contains an invalid character: ':'");
  CHECK(bad_log.find(loading) != std::string::npos);
  const auto top = (*kept)->files("/");
  REQUIRE(top.has_value());
  CHECK((top->size() == 1 && top->front().name == "app"));
  const auto top_folders = (*kept)->folders("/");
  REQUIRE(top_folders.has_value());
  CHECK(top_folders->empty());
}

TEST_CASE("an ELF's Go build info and annobin build attributes are marked up as Ghidra marks them") {
  const Install* in = install();
  if (in == nullptr) return;
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  // The system family's Go program and the Ghidra install's lzfse (built with annobin).
  const std::filesystem::path native = corpus / "bin/system/aarch64-linux-gnu/native";
  if (!std::filesystem::exists(native / "snapd-apparmor") || !std::filesystem::exists(native / "lzfse")) return;
  test::TempDir dir;
  auto project = project::Project::create({dir.path(), "imports"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  const auto open = [&](const char* name) {
    importer::ImportRequest request;
    request.file = native / name;
    request.folder = "/";
    auto result = importer.import(**project, request);
    REQUIRE_MESSAGE(result.has_value(), (result ? "" : result.error().to_string()));
    auto files = (*project)->files("/");
    REQUIRE(files.has_value());
    const auto file = std::ranges::find_if(*files, [&](const project::FileEntry& f) { return f.name == name; });
    REQUIRE(file != files->end());
    auto db = db::Database::open(file->item.data_dir);
    REQUIRE(db.has_value());
    auto program = program::Program::open(std::move(*db), name, in->languages, *in->profile);
    REQUIRE(program.has_value());
    return std::move(*program);
  };

  // GoBuildInfo's inline strings, read into the program's information.
  const auto go = open("snapd-apparmor");
  CHECK(option(*go, "Golang app path") == "github.com/snapcore/snapd/cmd/snapd-apparmor");
  CHECK(option(*go, "Golang build[GOARCH]") == "arm64");
  CHECK(option(*go, "Golang build[-buildmode]") == "pie");
  CHECK(option(*go, "Golang go version") != "<none>");
  CHECK(option(*go, "Golang BuildId") != "<none>");

  // GnuBuildAttributes: a label per note, and each range's ends commented with its notes.
  const auto annobin = open("lzfse");
  auto symbols = program::SymbolTable::load(*annobin);
  REQUIRE(symbols.has_value());
  CHECK(std::ranges::any_of(symbols->all(), [&](const program::Symbol& s) { return symbols->name(s) == "gnu.build.attribute_OPEN_VERSION=3p1113"; }));
  CHECK(std::ranges::any_of(symbols->all(), [&](const program::Symbol& s) { return symbols->name(s) == "gnu.build.attribute_OPEN_TOOL=annobin_gcc_8.5.0_20210514"; }));
  auto comments = annobin->comments();
  REQUIRE(comments.has_value());
  CHECK(std::ranges::any_of(*comments, [](const program::Comment& c) {
    return c.kind == 0 && c.text.starts_with("start gnu build attribs(open range) ") && c.text.find("\nVERSION=3p1113, TOOL=running gcc 8.5.0") != std::string::npos;
  }));
}

TEST_CASE("a PE's dynamic value relocation table is read as ImageDynamicRelocationTable reads it") {
  using loaders::pe::dvrt::Kind;
  std::vector<std::byte> bytes;
  const auto u16 = [&](std::uint32_t v) {
    for (int i = 0; i < 2; ++i) bytes.push_back(static_cast<std::byte>(v >> (8 * i)));
  };
  const auto u32 = [&](std::uint32_t v) {
    for (int i = 0; i < 4; ++i) bytes.push_back(static_cast<std::byte>(v >> (8 * i)));
  };
  const auto u64 = [&](std::uint64_t v) {
    for (int i = 0; i < 8; ++i) bytes.push_back(static_cast<std::byte>(v >> (8 * i)));
  };
  // Version 1, then: an ARM64X block with one 4-byte value; a function override whose first base
  // relocation's odd SizeOfBlock moves the next one's markup; an unknown symbol's bytes.
  u32(1);
  u32(90);
  u64(6);
  u32(14);
  u32(0x1000);
  u32(14);
  u16(0x9040);
  u32(0xCAFEF00D);
  u64(7);
  u32(4 + 34);
  u32(34);  // FuncOverrideSize: the one override
  u32(0x1500);
  u32(0);
  u32(0);   // RvaSize: no RVAs
  u32(18);  // BaseRelocSize: two blocks, 9 and 10 bytes declared
  u32(0x1000);
  u32(9);
  u32(0x2000);
  u32(10);
  u16(0x3001);
  u64(0x1234);
  u32(2);
  u16(0xBEEF);
  const auto provider = loaders::ByteProvider::from_bytes(bytes, "dvrt");
  const auto items = loaders::pe::dvrt::read(provider, 0, 0x5000, true);
  std::vector<std::pair<Kind, std::int64_t>> laid;
  for (const auto& item : items) laid.emplace_back(item.kind, item.rva);
  const std::vector<std::pair<Kind, std::int64_t>> expected = {
      {Kind::Table, 0x5000},         {Kind::Relocation, 0x5008},     {Kind::Arm64xBlock, 0x5014},    {Kind::Arm64xEntry, 0x501c},
      {Kind::Value, 0x501e},         {Kind::Plate, 0x5008},          {Kind::Relocation, 0x5022},     {Kind::OverrideHeader, 0x502e},
      {Kind::OverrideEntry, 0x5032}, {Kind::BaseRelocation, 0x5042}, {Kind::BaseRelocation, 0x504b}, {Kind::Word, 0x5053},
      {Kind::Plate, 0x5022},         {Kind::UnknownRelocation, 0x5054}, {Kind::Bytes, 0x5060},        {Kind::Plate, 0x5054}};
  CHECK(laid == expected);
  CHECK(items[4].n == 4);
  // A relocation whose bytes run past the file: Java's IOException, nothing kept.
  std::vector<std::byte> cut(bytes.begin(), bytes.begin() + 8);
  cut[4] = std::byte{0x40};
  for (const std::uint32_t v : {1U, 0U, 0x100U}) {  // GUARD_RF_PROLOGUE, 256 bytes
    for (int i = 0; i < 4; ++i) cut.push_back(static_cast<std::byte>(v >> (8 * i)));
  }
  const auto short_of = loaders::ByteProvider::from_bytes(cut, "cut");
  try {
    (void)loaders::pe::dvrt::read(short_of, 0, 0x5000, true);
    FAIL("read past the end");
  } catch (const loaders::IoError& e) {
    CHECK(std::string(e.what()) == "Unable to read past EOF: 20, 256");
  }
}

TEST_CASE("a PE debug symbol's demangled signatures are its plate, as DemanglerUtil gives them") {
  // The texts are Ghidra's, from the synthetic COFF debug samples.
  loaders::pe::SymbolDemangler x86({}, "windows", 32);
  CHECK(x86.plate("?dbg_func@@YAHH@Z", false) == "int __cdecl dbg_func(int) ");
  CHECK(x86.plate("??$max@H@@YAHHH@Z", false) == "int __cdecl max<int>(int,\n                     int) ");
  CHECK(x86.plate("?area@Widget@@QBENXZ", false) == "public double __thiscall Widget::area(void) const ");
  // A decorated C name is a function's only where one starts (FUNCTION_IF_EXISTS), and only on 32 bits.
  CHECK(x86.plate("_dbg_func@8", true) == "__stdcall dbg_func(void)");
  CHECK(x86.plate("_dbg_func@8", false).empty());
  loaders::pe::SymbolDemangler x64({}, "windows", 64);
  CHECK(x64.plate("_dbg_func@8", true).empty());
  CHECK(x64.plate("?area@Widget@@QEBANXZ", false) == "public double __thiscall Widget::area(void) const __ptr64 ");
  // An MDException, and characters left over, are nothing; so is GCC's mangling under a Windows spec.
  CHECK(x86.plate("?broken@@YA", false).empty());
  CHECK(x86.plate("?x@@3HAjunk", false).empty());
  CHECK(x86.plate("_Z3addii", false).empty());
  // Under another spec GNU's demangler takes it, and a Microsoft name goes on to Microsoft's.
  const auto& ghidra = test::real_ghidra();
  if (!ghidra) return;
  loaders::pe::SymbolDemangler ppc(ghidra->root, "default", 32);
  CHECK(ppc.plate("_Z3addii", false) == "undefined add(int,\n              int)");
  CHECK(ppc.plate("?only@@YAXXZ", false) == "void __cdecl only(void) ");
  CHECK(ppc.plate("_Z3fooi@plt", false).empty());  // versioned: skipped
}

TEST_CASE("a load's MessageLog keeps Java's: blanks dropped, 500 kept, the rest counted") {
  loaders::MessageLog log;
  log.append("");
  log.append(" \t\n");
  CHECK(log.empty());
  log.append("PeLoader", "a message");
  log.error("Origin", "another");
  CHECK(log.text() == "PeLoader> a message\nOrigin> another\n");
  for (int i = 0; i < 600; ++i) log.append("line " + std::to_string(i));
  CHECK(log.count() == 602);
  CHECK(log.lines().size() == loaders::MessageLog::kMaxCount);
  const std::string text = log.text();
  CHECK(text.starts_with("There were too many messages to display.\n102 messages have been truncated.\n\nPeLoader> a message\n"));
  CHECK(text.ends_with("line 497\n"));
}

TEST_CASE("a function over a tail call's jumps becomes a thunk of what they reach, as CreateFunctionCmd makes it") {
  const Install* in = install();
  if (in == nullptr) return;
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  // F (0) tail-calls the first of `jumps` jumps, 0x10 apart, each to the next; the last address
  // returns.
  for (const int jumps : {2, 4}) {
    CAPTURE(jumps);
    std::vector<std::byte> code(0x10 * static_cast<std::size_t>(jumps + 2), std::byte{0xcc});
    const auto put = [&](std::size_t at, std::initializer_list<int> bytes) {
      for (const int b : bytes) code[at++] = static_cast<std::byte>(b);
    };
    put(0x00, {0xb8, 0x01, 0x00, 0x00, 0x00, 0xe9, 0x06, 0x00, 0x00, 0x00});  // mov eax, 1; jmp +0x10
    for (int k = 1; k <= jumps; ++k) put(0x10 * static_cast<std::size_t>(k), {0xe9, 0x0b, 0x00, 0x00, 0x00});  // jmp +0x10
    put(0x10 * static_cast<std::size_t>(jumps + 1), {0xc3});  // ret
    const auto raw = loaders::ByteProvider::from_bytes(std::move(code), "tail.bin");
    const loaders::LoadSpec spec{"Raw Binary", 0, "x86:LE:64:default", "gcc", true, true};
    auto language = loaders::Language::open(*in->languages.find(spec.language), spec.compiler_spec);
    REQUIRE(language);
    auto base = importer.trial_base(raw, spec, **language, std::filesystem::temp_directory_path() / "geryon-thunk-chain-test");
    REQUIRE(base);
    program::Address f;
    const auto at = [&](int k) { return program::Address{f.space, f.offset + 0x10 * static_cast<std::uint64_t>(k)}; };
    REQUIRE(importer.trial_edit(
        **base,
        [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
          f = model.memory().first();
          if (auto d = editor.disassemble(f, model); !d) return std::unexpected(d.error());
          return {};
        },
        true));
    // F first, its body running on through the jumps, none of them a function yet.
    REQUIRE(importer.trial_edit(
        **base,
        [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
          if (auto made = editor.create_function_at(f, model); !made) return std::unexpected(made.error());
          return {};
        },
        true));
    // Then the first jump, in one step as CreateFunctionCmd's one transaction: cut out of F, it
    // makes what the jumps reach, and each jump a thunk of the next, its own body overlapping them
    // at first; each level's second try stops at the function after it.
    REQUIRE(importer.trial_edit(
        **base,
        [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
          if (auto made = editor.create_function_at(at(1), model); !made) return std::unexpected(made.error());
          return {};
        },
        true));
    auto check = importer.trial_edit(**base, [&](edit::Editor&, listing::ListingModel& model) -> Result<void> {
      const program::Function* ff = model.function_at(f);
      REQUIRE(ff != nullptr);
      CHECK(ff->body.size() == 1);
      CHECK(ff->body.front().second == program::Address{f.space, f.offset + 9});
      for (int k = 1; k <= jumps + 1; ++k) {
        CAPTURE(k);
        const program::Function* fk = model.function_at(at(k));
        REQUIRE(fk != nullptr);
        if (k <= jumps) {
          const program::Function* next = model.function_at(at(k + 1));
          REQUIRE(next != nullptr);
          CHECK(fk->thunked == std::optional<std::int64_t>(next->symbol->id));
        } else {
          CHECK_FALSE(fk->thunked);
        }
      }
      return {};
    });
    CHECK(check);
  }
}

TEST_CASE("a new function's flow falls into another function past the symbol FollowFlow holds next, as getFunctionBody's does") {
  const Install* in = install();
  if (in == nullptr) return;
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  // E (0x20: jz 0x08) runs on through nops into Y (0x30: nop; nop; ret), where the fall-through
  // stops: the next symbol FollowFlow holds is Y's, and it keeps it (Y's body stops short of its
  // ret, so a flow that ran on would keep that ret). The branch back's nops (0x08) then fall into
  // X (0x10: nop; nop; ret), whose body also stops short of its ret; X isn't the next symbol held,
  // so the flow runs on into it. subtractBodyFromExisting takes X's body out, and the ret past it
  // stays E's.
  std::vector<std::byte> code(0x40, std::byte{0xcc});
  const auto put = [&](std::size_t at, std::initializer_list<int> bytes) {
    for (const int b : bytes) code[at++] = static_cast<std::byte>(b);
  };
  for (std::size_t o = 0x08; o < 0x10; ++o) put(o, {0x90});
  put(0x10, {0x90, 0x90, 0xc3});  // nop; nop; ret
  put(0x20, {0x74, 0xe6});        // jz 0x08
  for (std::size_t o = 0x22; o < 0x30; ++o) put(o, {0x90});
  put(0x30, {0x90, 0x90, 0xc3});  // nop; nop; ret
  const auto raw = loaders::ByteProvider::from_bytes(std::move(code), "back.bin");
  const loaders::LoadSpec spec{"Raw Binary", 0, "x86:LE:64:default", "gcc", true, true};
  auto language = loaders::Language::open(*in->languages.find(spec.language), spec.compiler_spec);
  REQUIRE(language);
  auto base = importer.trial_base(raw, spec, **language, std::filesystem::temp_directory_path() / "geryon-flow-cache-test");
  REQUIRE(base);
  program::Address zero;
  const auto at = [&](std::uint64_t o) { return program::Address{zero.space, zero.offset + o}; };
  REQUIRE(importer.trial_edit(
      **base,
      [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
        zero = model.memory().first();
        if (auto d = editor.disassemble(at(0x20), model); !d) return std::unexpected(d.error());
        return {};
      },
      true));
  REQUIRE(importer.trial_edit(
      **base,
      [&](edit::Editor& editor, listing::ListingModel&) -> Result<void> {
        if (auto x = editor.create_function(at(0x10), {{at(0x10), at(0x11)}}, "", 0, editor.default_source()); !x) return std::unexpected(x.error());
        if (auto y = editor.create_function(at(0x30), {{at(0x30), at(0x31)}}, "", 0, editor.default_source()); !y) return std::unexpected(y.error());
        return {};
      },
      true));
  REQUIRE(importer.trial_edit(
      **base,
      [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
        if (auto made = editor.create_function_at(at(0x20), model); !made) return std::unexpected(made.error());
        return {};
      },
      true));
  auto check = importer.trial_edit(**base, [&](edit::Editor&, listing::ListingModel& model) -> Result<void> {
    const program::Function* x = model.function_at(at(0x10));
    const program::Function* e = model.function_at(at(0x20));
    REQUIRE(x != nullptr);
    REQUIRE(e != nullptr);
    using Range = std::pair<program::Address, program::Address>;
    CHECK(x->body == std::vector<Range>{{at(0x10), at(0x11)}});
    CHECK(e->body == std::vector<Range>{{at(0x08), at(0x0f)}, {at(0x12), at(0x12)}, {at(0x20), at(0x2f)}});
    return {};
  });
  CHECK(check);

  // Without Y, E's own ret (0x22) is the flow taken first, and with no fall-through it lets the
  // next symbol be looked up again: from 0x09 that's X's, so the fall into X stops there.
  std::vector<std::byte> again(0x40, std::byte{0xcc});
  for (std::size_t o = 0x08; o < 0x10; ++o) again[o] = std::byte{0x90};
  for (const auto& [o, b] : std::initializer_list<std::pair<std::size_t, int>>{{0x10, 0x90}, {0x11, 0x90}, {0x12, 0xc3}, {0x20, 0x74}, {0x21, 0xe6}, {0x22, 0xc3}}) {
    again[o] = static_cast<std::byte>(b);
  }
  auto reset = importer.trial_base(loaders::ByteProvider::from_bytes(std::move(again), "reset.bin"), spec, **language,
                                   std::filesystem::temp_directory_path() / "geryon-flow-cache-test");
  REQUIRE(reset);
  REQUIRE(importer.trial_edit(
      **reset,
      [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
        zero = model.memory().first();  // this program's own space
        return editor.disassemble(at(0x20), model).transform([](auto&&) {});
      },
      true));
  REQUIRE(importer.trial_edit(
      **reset,
      [&](edit::Editor& editor, listing::ListingModel&) -> Result<void> {
        return editor.create_function(at(0x10), {{at(0x10), at(0x11)}}, "", 0, editor.default_source()).transform([](auto) {});
      },
      true));
  REQUIRE(importer.trial_edit(
      **reset, [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> { return editor.create_function_at(at(0x20), model).transform([](auto) {}); },
      true));
  auto stopped = importer.trial_edit(**reset, [&](edit::Editor&, listing::ListingModel& model) -> Result<void> {
    const program::Function* e = model.function_at(at(0x20));
    REQUIRE(e != nullptr);
    using Range = std::pair<program::Address, program::Address>;
    CHECK(e->body == std::vector<Range>{{at(0x08), at(0x0f)}, {at(0x20), at(0x22)}});
    return {};
  });
  CHECK(stopped);
}

TEST_CASE("a function made with its body given tries again after an overlap, as CreateFunctionCmd.applyTo does") {
  const Install* in = install();
  if (in == nullptr) return;
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  // E (0) jumps to T (0x10: ret), with a body given from 0 to 0x20. The first try makes T and
  // finds the body overlapping it; the second takes T's body out of the one given and makes E a
  // thunk of T.
  std::vector<std::byte> code(0x30, std::byte{0x90});
  for (const auto& [o, b] : std::initializer_list<std::pair<std::size_t, int>>{{0x00, 0xe9}, {0x01, 0x0b}, {0x02, 0}, {0x03, 0}, {0x04, 0}, {0x10, 0xc3}}) {
    code[o] = static_cast<std::byte>(b);
  }
  const loaders::LoadSpec spec{"Raw Binary", 0, "x86:LE:64:default", "gcc", true, true};
  auto language = loaders::Language::open(*in->languages.find(spec.language), spec.compiler_spec);
  REQUIRE(language);
  auto base = importer.trial_base(loaders::ByteProvider::from_bytes(std::move(code), "given.bin"), spec, **language,
                                  std::filesystem::temp_directory_path() / "geryon-given-body-test");
  REQUIRE(base);
  program::Address zero;
  const auto at = [&](std::uint64_t o) { return program::Address{zero.space, zero.offset + o}; };
  REQUIRE(importer.trial_edit(
      **base,
      [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
        zero = model.memory().first();
        return editor.disassemble(at(0), model).transform([](auto&&) {});
      },
      true));
  REQUIRE(importer.trial_edit(
      **base,
      [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
        program::AddressSet given;
        given.add(at(0), at(0x20));
        auto made = editor.create_function_with_body(at(0), given, model);
        if (!made) return std::unexpected(made.error());
        CHECK(made->has_value());
        return {};
      },
      true));
  auto check = importer.trial_edit(**base, [&](edit::Editor&, listing::ListingModel& model) -> Result<void> {
    const program::Function* e = model.function_at(at(0));
    const program::Function* t = model.function_at(at(0x10));
    REQUIRE(e != nullptr);
    REQUIRE(t != nullptr);
    using Range = std::pair<program::Address, program::Address>;
    CHECK(e->thunked == std::optional<std::int64_t>(t->symbol->id));
    CHECK(e->body == std::vector<Range>{{at(0), at(0x0f)}, {at(0x11), at(0x20)}});
    CHECK(t->body == std::vector<Range>{{at(0x10), at(0x10)}});
    return {};
  });
  CHECK(check);
}

TEST_CASE("DEF and MAP files load into a PE as Add to Program loads them") {
  const Install* in = install();
  if (in == nullptr) return;
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  const auto dll = loaders::ByteProvider::from_bytes(test::minimal_pe_dll(), "base.dll");
  const loaders::Loader* pe = loaders::find_loader("Portable Executable (PE)");
  REQUIRE(pe != nullptr);
  const std::vector<loaders::LoadSpec> specs = pe->find_load_specs(dll, importer.environment());
  REQUIRE_FALSE(specs.empty());
  loaders::LoadSpec spec = specs.front();
  for (const loaders::LoadSpec& s : specs) {
    if (s.preferred) spec = s;
  }
  auto language = loaders::Language::open(*in->languages.find(spec.language), spec.compiler_spec);
  REQUIRE(language);
  auto base = importer.trial_base(dll, spec, **language, std::filesystem::temp_directory_path() / "geryon-defmap-test");
  REQUIRE(base);
  const auto file = [](const std::string& text, const char* name) {
    std::vector<std::byte> bytes(text.size());
    std::memcpy(bytes.data(), text.data(), text.size());
    return loaders::ByteProvider::from_bytes(std::move(bytes), name);
  };
  // Ordinals 3 (the unnamed export) and 9 have no Ordinal_N label to name; a name that's too long
  // is logged as createLabel's InvalidInputException says.
  auto def = importer.trial_load_into(**base, file("EXPORTS\n  third @3\n  none @9\n  " + std::string(2001, 'n') + " @1\n", "x.def"),
                                      "Module Definition (DEF)");
  REQUIRE(def);
  CHECK(def->log_text == "Symbol name exceeds maximum length of 2000, length=2001\n");
  // A line DefExportLine refuses: the file isn't offered to it at all.
  CHECK_FALSE(importer.trial_load_into(**base, file("EXPORTS\n  a = b\n", "y.def"), "Module Definition (DEF)"));
  // A MAP's section: the lines that aren't symbols logged, the rest labels.
  auto map = importer.trial_load_into(**base, file(" Publics by Value\n 0001:0 m_one 10001000 x.obj\n short\n 0001:0 m_bad zz x.obj\n", "z.map"),
                                      "Program Mapfile (MAP)");
  REQUIRE(map);
  CHECK(map->log_text == "Line 3 has less than 3 fields (1)\nLine 4 address 'zz' could not be converted to a number\nAdded 1 symbols.\n");
  // Past the 32-bit space, the whole load fails as Java's AddressOutOfBoundsException ends it.
  auto far = importer.trial_load_into(**base, file("Publics by Value\n 0001:0 far 100000000 x.obj\n", "w.map"), "Program Mapfile (MAP)");
  REQUIRE_FALSE(far);
  CHECK(far.error().message == "Offset must be between 0x0 and 0xffffffff, got 0x100000000 instead!");
}

namespace {

/// A separate debug (.dbg) file for a PE, as tools/corpus/make-dbg.py's "coff" case writes one:
/// IMAGE_SEPARATE_DEBUG_HEADER, the PE's section headers, no exported names, and one COFF debug
/// directory whose symbol table has a function `dbg_fn` 4 bytes into the first section.
std::string dbg_for(const std::vector<std::byte>& pe) {
  const auto u16 = [&](std::size_t at) { return std::to_integer<std::uint32_t>(pe[at]) | std::to_integer<std::uint32_t>(pe[at + 1]) << 8; };
  const auto u32 = [&](std::size_t at) { return u16(at) | u16(at + 2) << 16; };
  const std::size_t nt = u32(0x3C);
  const std::uint32_t machine = u16(nt + 4), sections = u16(nt + 6);
  const std::size_t optional = nt + 24, section_at = optional + u16(nt + 20);
  std::string out;
  const auto put = [&](std::uint64_t v, int n) {
    for (int i = 0; i < n; ++i) out += static_cast<char>(v >> (8 * i));
  };
  put(0x4944, 2), put(0, 2), put(machine, 2), put(0, 2), put(0, 4), put(0, 4);
  put(u32(optional + 28), 4), put(u32(optional + 56), 4), put(sections, 4), put(0, 4), put(28, 4), put(0x1000, 4), put(0, 8);
  for (std::size_t i = 0; i < 40 * sections; ++i) out += static_cast<char>(pe[section_at + i]);
  const std::uint32_t text = u32(section_at + 12);
  // The directory, then its data: DebugCOFFSymbolsHeader, the symbol, an empty string table.
  const std::uint32_t data = static_cast<std::uint32_t>(out.size()) + 28;
  put(0, 4), put(0, 4), put(0, 2), put(0, 2), put(1, 4), put(32 + 18 + 4, 4), put(0, 4), put(data, 4);
  put(1, 4), put(32, 4), put(0, 4), put(32, 4), put(text, 4), put(text + 0x100, 4), put(0, 4), put(0, 4);
  out += std::string("dbg_fn") + std::string(2, '\0');
  put(4, 4), put(1, 2), put(0x20, 2), put(2, 1), put(0, 1);
  put(4, 4);
  return out;
}

}  // namespace

TEST_CASE("a DBG file's symbols load into its PE, read from the PE on disk or its bytes") {
  const Install* in = install();
  if (in == nullptr) return;
  test::TempDir dir;
  const std::vector<std::byte> dll = test::minimal_pe_dll();
  dir.write("base.dll", std::string(reinterpret_cast<const char*>(dll.data()), dll.size()));
  dir.write("base.dbg", dbg_for(dll));
  auto project = project::Project::create({dir.path(), "dbg"});
  REQUIRE(project.has_value());
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  importer::ImportRequest first;
  first.file = dir.path() / "base.dll";
  REQUIRE(importer.import(**project, first).has_value());
  auto files = (*project)->files("/");
  REQUIRE(files.has_value());
  REQUIRE(files->size() == 1);
  auto db = db::Database::open(files->front().item.data_dir);
  REQUIRE(db.has_value());
  auto opened = program::Program::open(std::move(*db), "base.dll", in->languages, *in->profile);
  REQUIRE(opened.has_value());
  program::Program& p = **opened;
  auto editor = edit::Editor::open(p, files->front().item.data_dir);
  REQUIRE(editor.has_value());
  auto model = listing::ListingModel::open(p, listing::ListingModel::default_config(p));
  REQUIRE(model.has_value());
  (*editor)->use_model(model->get());
  const auto label = [&]() -> std::optional<std::uint64_t> {
    for (const program::Symbol& s : (*model)->symbols().all()) {
      if (s.stored_name == "dbg_fn") return s.address.offset;
    }
    return std::nullopt;
  };

  // The loaders that take it, DbgLoader first with its one spec in the program's language.
  const importer::FilePlan plan = importer.plan_into(dir.path() / "base.dbg", p);
  REQUIRE(plan.chosen);
  CHECK(plan.chosen->loader == "Debug Symbols (DBG)");
  CHECK(plan.chosen->compiler_spec == "windows");
  CHECK(plan.chosen->image_base == 0x10000000);
  importer::ImportRequest request;
  request.file = dir.path() / "base.dbg";
  std::string log;
  auto added = importer.import_into(**editor, p, **model, request, nullptr, &log);
  REQUIRE_MESSAGE(added.has_value(), (added ? "" : added.error().to_string()));
  CHECK(added->loader == "Debug Symbols (DBG)");
  // AbstractLibrarySupportLoader.loadProgramInto's header.
  CHECK(log == "Loading " + (dir.path() / "base.dbg").string() + "...\n" + std::string(68, '-') + "\n\n");
  CHECK(label() == std::optional<std::uint64_t>{0x10001004});
  REQUIRE((*editor)->undo().has_value());
  (*model)->apply((*editor)->changes());
  CHECK_FALSE(label());

  // The parent read where the program says it came from: with it gone, the load fails as
  // Java's FileNotFoundException says, unless import.dbg_parent lets the program's bytes stand in.
  std::filesystem::remove(dir.path() / "base.dll");
  auto missing = importer.import_into(**editor, p, **model, request);
  REQUIRE_FALSE(missing.has_value());
  CHECK(missing.error().message.ends_with("base.dll (No such file or directory)"));
  CHECK_FALSE(label());
  request.loader_settings["import.dbg_parent"] = "disk_then_program";
  auto fallback = importer.import_into(**editor, p, **model, request);
  REQUIRE_MESSAGE(fallback.has_value(), (fallback ? "" : fallback.error().to_string()));
  CHECK(label() == std::optional<std::uint64_t>{0x10001004});

  // On its own it isn't a program.
  auto alone = importer.import(**project, request);
  REQUIRE_FALSE(alone.has_value());
  CHECK(alone.error().message == "Loading of DBG file may only be 'added' to existing Portable Executable (PE) Program");
}

TEST_CASE("Go build ids and build info read as GoBuildId and GoBuildInfo read them") {
  const auto bytes = [](const std::string& s) {
    std::vector<std::byte> out(s.size());
    std::memcpy(out.data(), s.data(), s.size());
    return out;
  };
  // GoBuildId: its magic, 83 characters and the trailing magic, or nothing.
  const std::string id = "AAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBB/CCCCCCCCCCCCCCCCCCCC/DDDDDDDDDDDDDDDDDDDD";
  REQUIRE(id.size() == 83);
  const std::vector<std::byte> good = bytes("\xff Go build ID: \"" + id + "\"\n \xff");
  REQUIRE(good.size() == loaders::golang::kBuildIdLength);
  CHECK(loaders::golang::read_build_id(good) == id);
  std::vector<std::byte> bad = good;
  bad.back() = std::byte{0};
  CHECK_FALSE(loaders::golang::read_build_id(bad));
  CHECK_FALSE(loaders::golang::read_build_id(std::span(good).first(100)));

  // findGoBuildInfoOffset: the magic within the first bytes; one whose read runs off the end
  // gives up the search.
  std::vector<std::byte> data(512);
  const std::vector<std::byte> magic = bytes("\xff Go buildinf:");
  std::ranges::copy(magic, data.begin() + 0x40);
  CHECK(loaders::golang::find_build_info(data, 512) == 0x40);
  CHECK(loaders::golang::find_build_info(data, 0x40) == -1);
  std::vector<std::byte> edge(512);
  edge[504] = std::byte{0xff};
  edge[100] = std::byte{0xff};  // a first byte alone, read past
  CHECK(loaders::golang::find_build_info(edge, 512) == -1);

  // Go 1.18's inline strings: the version without "go", then what each line of the module text says.
  const std::string sentinel_start = "\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6";
  const std::string sentinel_end = std::string("\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2", 16);
  const auto inline_info = [&](int flags, const std::string& text) {
    const std::string module = sentinel_start + text + sentinel_end;
    std::string s = "\xff Go buildinf:" + std::string(1, '\x08') + std::string(1, static_cast<char>(flags)) + std::string(16, '\0');
    s += static_cast<char>(8) + std::string("go1.21.5");
    for (std::size_t n = module.size();; n >>= 7) {  // LEB128
      s += static_cast<char>((n & 0x7f) | (n > 0x7f ? 0x80 : 0));
      if (n <= 0x7f) break;
    }
    s += module;
    return loaders::ByteProvider::from_bytes(bytes(s), "info");
  };
  const loaders::golang::Memory none{[](std::uint64_t, std::uint64_t) -> std::vector<std::byte> { throw loaders::IoError("no memory"); },
                                     [](int) { return std::string("qword"); }};
  const auto info = inline_info(2, "path\tex.com/a\nmod\tex.com/a\tv1.0.0\th1:sum=\n=>\t../a\t(devel)\t\ndep\tex.com/b\tv0.1.0\nbuild\tvcs.revision=abc\n");
  loaders::BinaryReader r(info, true);
  const loaders::golang::BuildInfo read = loaders::golang::read_build_info(r, true, none);
  CHECK(read.version == "1.21.5");
  const auto pairs = loaders::golang::program_info(read);
  const std::vector<std::pair<std::string, std::string>> want = {
      {"Golang go version", "1.21.5"}, {"Golang app path", "ex.com/a"}, {"Golang main package path", "ex.com/a"},
      {"Golang main package version", "v1.0.0"}, {"Golang main package sum", "h1:sum="}, {"Golang main package replace", "../a (devel) "},
      {"Golang dep[   0]", "ex.com/b v0.1.0 "}, {"Golang build[vcs_revision]", "abc"}};
  CHECK(pairs == want);
  // A big-endian flag a little-endian program reads anyway; a little one a big-endian program can't.
  const auto big = inline_info(3, "path\tex.com/a\n");
  loaders::BinaryReader rb(big, true);
  CHECK(loaders::golang::read_build_info(rb, true, none).path == std::optional<std::string>("ex.com/a"));
  loaders::BinaryReader rl(info, false);
  CHECK_THROWS_AS((void)loaders::golang::read_build_info(rl, false, none), loaders::IoError);
  // A line with no tab is Java's ArrayIndexOutOfBoundsException, which ends the load.
  const auto broken = inline_info(2, "path\n");
  loaders::BinaryReader rx(broken, true);
  CHECK_THROWS_AS((void)loaders::golang::read_build_info(rx, true, none), loaders::golang::Failure);
}

TEST_CASE("a data create clears what's in its way before finding it has no room, as checkEnoughSpace does") {
  const Install* in = install();
  if (in == nullptr) return;
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  const auto raw = loaders::ByteProvider::from_bytes(std::vector<std::byte>(0x100), "room.bin");
  const loaders::LoadSpec spec{"Raw Binary", 0, "x86:LE:64:default", "gcc", true, true};
  auto language = loaders::Language::open(*in->languages.find(spec.language), spec.compiler_spec);
  REQUIRE(language);
  auto base = importer.trial_base(raw, spec, **language, std::filesystem::temp_directory_path() / "geryon-data-room-test");
  REQUIRE(base);
  program::Address start;
  const auto at = [&](std::uint64_t offset) { return program::Address{start.space, start.offset + offset}; };
  REQUIRE(importer.trial_edit(
      **base,
      [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
        start = model.memory().first();
        auto byte = editor.builtin_type("byte");
        if (!byte) return std::unexpected(byte.error());
        for (const std::uint64_t o : {0x0, 0x10, 0x20, 0xf0}) {
          if (auto made = editor.create_data(at(o), *byte, model); !made) return made;
        }
        return {};
      },
      true));
  // The Rust String Analyzer's string up to a far reference (a long subtraction cut to an int):
  // 2 GB in a block of 0x100 bytes. Java clears from 0x10 to where it would end, then fails, and
  // the clear of a range that size costs only what's in it.
  REQUIRE(importer.trial_edit(
      **base,
      [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
        auto string = editor.builtin_type("string");
        if (!string) return std::unexpected(string.error());
        CHECK_FALSE(editor.apply_data(at(0x10), *string, model, edit::ClearData::All, 0x7f8068c8));
        return {};
      },
      true));
  REQUIRE(importer.trial_edit(**base, [&](edit::Editor&, listing::ListingModel& model) -> Result<void> {
    CHECK(model.defined_unit(at(0x0)).has_value());
    for (const std::uint64_t o : {0x10, 0x20, 0xf0}) {
      CAPTURE(o);
      CHECK_FALSE(model.defined_unit(at(o)).has_value());
    }
    return {};
  }));
}

TEST_CASE("data with no EOL comment of its own reads its component's, as DataComponent.getComment does") {
  const Install* in = install();
  if (in == nullptr) return;
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  const auto raw = loaders::ByteProvider::from_bytes(std::vector<std::byte>(0x100), "note.bin");
  const loaders::LoadSpec spec{"Raw Binary", 0, "x86:LE:64:default", "gcc", true, true};
  auto language = loaders::Language::open(*in->languages.find(spec.language), spec.compiler_spec);
  REQUIRE(language);
  auto base = importer.trial_base(raw, spec, **language, std::filesystem::temp_directory_path() / "geryon-component-comment-test");
  REQUIRE(base);
  program::Address start;
  const auto at = [&](std::uint64_t offset) { return program::Address{start.space, start.offset + offset}; };
  using Kind = edit::CommentKind;
  const auto unit = [&](edit::Editor& editor, const listing::ListingModel& model, std::uint64_t offset, Kind kind) {
    auto comment = editor.unit_comment(at(offset), kind, model);
    REQUIRE(comment);
    return *comment;
  };
  // An ELF note's shape at 0x10 (a structure whose fields have comments), one inside another at
  // 0x40, and a union of them at 0x80.
  REQUIRE(importer.trial_edit(
      **base,
      [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
        start = model.memory().first();
        auto dword = editor.builtin_type("dword");
        if (!dword) return std::unexpected(dword.error());
        const auto member = [](edit::TypeSpec type, std::string name, std::string comment) {
          return edit::TypeMember{std::move(type), 0, std::nullopt, std::move(name), std::move(comment), std::nullopt};
        };
        edit::TypeDefinition note;
        note.name = "Note";
        note.members = {member(*dword, "namesz", "Length of name field"), member(*dword, "descsz", ""), member(*dword, "type", "Vendor specific type")};
        auto inner = editor.define_type(note);
        if (!inner) return std::unexpected(inner.error());
        edit::TypeDefinition holder;
        holder.name = "Holder";
        holder.members = {member(edit::TypeSpec::stored(*inner), "note", "The note"), member(*dword, "after", "")};
        auto outer = editor.define_type(holder);
        if (!outer) return std::unexpected(outer.error());
        edit::TypeDefinition either;
        either.what = edit::DefinedType::What::Union;
        either.name = "Either";
        either.members = {member(*dword, "word", "One way to read it"), member(edit::TypeSpec::stored(*inner), "note", "")};
        auto both = editor.define_type(either);
        if (!both) return std::unexpected(both.error());
        if (auto made = editor.create_data(at(0x10), edit::TypeSpec::stored(*inner), model); !made) return made;
        if (auto made = editor.create_data(at(0x40), edit::TypeSpec::stored(*outer), model); !made) return made;
        return editor.create_data(at(0x80), edit::TypeSpec::stored(*both), model);
      },
      true));
  REQUIRE(importer.trial_edit(**base, [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
    // Asked at the data's start: its first component's, whichever primitive holds the address.
    CHECK(unit(editor, model, 0x10, Kind::Eol) == std::optional<std::string>("Length of name field"));
    // Asked inside: the primitive's there, which may have none.
    CHECK(unit(editor, model, 0x12, Kind::Eol) == std::optional<std::string>("Length of name field"));
    CHECK(unit(editor, model, 0x14, Kind::Eol) == std::optional<std::string>());
    CHECK(unit(editor, model, 0x18, Kind::Eol) == std::optional<std::string>("Vendor specific type"));
    // The deepest component at offset 0 that has one answers for the data.
    CHECK(unit(editor, model, 0x40, Kind::Eol) == std::optional<std::string>("Length of name field"));
    CHECK(unit(editor, model, 0x44, Kind::Eol) == std::optional<std::string>());
    CHECK(unit(editor, model, 0x4c, Kind::Eol) == std::optional<std::string>());
    // A union has no component containing an offset, and only EOL comments fall back.
    CHECK(unit(editor, model, 0x80, Kind::Eol) == std::optional<std::string>());
    CHECK(unit(editor, model, 0x10, Kind::Pre) == std::optional<std::string>());
    CHECK(unit(editor, model, 0x10, Kind::Plate) == std::optional<std::string>());
    CHECK(model.component_comment_at(at(0x10)) == std::optional<std::string>("Length of name field"));
    CHECK(model.component_comment_at(at(0x0)) == std::optional<std::string>());
    return {};
  }));
  // Its own comment comes first.
  REQUIRE(importer.trial_edit(**base, [&](edit::Editor& editor, listing::ListingModel&) { return editor.set_comment(at(0x10), Kind::Eol, "its own"); }, true));
  REQUIRE(importer.trial_edit(**base, [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
    CHECK(unit(editor, model, 0x10, Kind::Eol) == std::optional<std::string>("its own"));
    CHECK(unit(editor, model, 0x18, Kind::Eol) == std::optional<std::string>("Vendor specific type"));
    return {};
  }));
}

TEST_CASE("a char array in uninitialized memory is still a string to its labels, and a wide char has a value") {
  const Install* in = install();
  if (in == nullptr) return;
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  std::vector<std::byte> bytes(0x100);
  bytes[0x20] = std::byte{'A'};  // a wchar_t, four bytes with gcc
  bytes[0x30] = std::byte{0xe9};
  const auto raw = loaders::ByteProvider::from_bytes(std::move(bytes), "bss.bin");
  const loaders::LoadSpec spec{"Raw Binary", 0, "x86:LE:64:default", "gcc", true, true};
  auto language = loaders::Language::open(*in->languages.find(spec.language), spec.compiler_spec);
  REQUIRE(language);
  auto base = importer.trial_base(raw, spec, **language, std::filesystem::temp_directory_path() / "geryon-bss-string-test");
  REQUIRE(base);
  program::Address start;
  const auto at = [&](std::uint64_t offset) { return program::Address{start.space, start.offset + offset}; };
  REQUIRE(importer.trial_edit(
      **base,
      [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
        start = model.memory().first();
        if (auto block = editor.create_block(".bss", at(0x1000), 0x100, std::nullopt); !block) return block;
        return {};
      },
      true));
  REQUIRE(importer.trial_edit(
      **base,
      [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
        auto chars = editor.parse_type("char[64]");
        if (!chars) return std::unexpected(chars.error());
        auto wide = editor.builtin_type("wchar_t");
        if (!wide) return std::unexpected(wide.error());
        if (auto made = editor.create_data(at(0x1000), *chars, model); !made) return made;
        if (auto label = editor.create_label(at(0x1000), "hostbuf", 0, model.symbols().analysis_source); !label) return std::unexpected(label.error());
        for (const std::uint64_t o : {0x20, 0x30, 0x1080}) {
          if (auto made = editor.create_data(at(o), *wide, model); !made) return made;
        }
        return {};
      },
      true));
  REQUIRE(importer.trial_edit(**base, [&](edit::Editor&, listing::ListingModel& model) -> Result<void> {
    // Data.hasStringValue is by the type alone, so an address inside is the label and an offset
    // (libresolv's hostbuf), not an element of the array.
    CHECK(model.dynamic_name(at(0x1020)) == "hostbuf+0x20");
    // WideCharDataType.getRepresentation: the char in UTF-32, or what memory without bytes gives.
    CHECK(model.code_unit_text(at(0x20)) == "wchar_t U'A'");
    CHECK(model.code_unit_text(at(0x30)) == "wchar_t U'é'");
    CHECK(model.code_unit_text(at(0x1080)) == "wchar_t ??");
    // Their labels have the value: its ASCII char, or in hex.
    CHECK(model.dynamic_name(at(0x20)) == "WCHAR_A_00000020");
    CHECK(model.dynamic_name(at(0x30)) == "WCHAR_e9h_00000030");
    CHECK(model.dynamic_name(at(0x1080)) == "WCHAR_??_00001080");
    return {};
  }));
}

TEST_CASE("a debug file search looks beside a program in the container it came from, not in the host's folder of its name") {
  // The files the search asks for, written to a folder on disk; others, and those elsewhere in
  // the container, not.
  settings::Registry registry;
  REQUIRE(importer::register_settings(registry));
  const settings::Store store(registry);
  importer::setup_containers(store);
  const test::TempDir d;
  const auto tar = [](const std::vector<std::pair<std::string, std::string>>& files) {
    std::vector<char> out(1 << 20);
    std::size_t used = 0;
    archive* a = archive_write_new();
    archive_write_set_format_pax_restricted(a);
    archive_write_add_filter_gzip(a);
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
    return std::string(out.data(), used);
  };
  const std::string fw = tar({{"bin/app", "program"}, {"bin/app.debug", "the debug file"}, {"bin/APP.PDB", "a pdb"}, {"bin/other", "x"},
                              {"lib/app.debug", "elsewhere"}, {"top", "at the root"}, {"top.debug", "the root's"}});
  d.write("fw.tgz", fw);
  const std::string outer = "file://" + (d.path() / "fw.tgz").string() + "?MD5=" + md5_hex(std::as_bytes(std::span(fw.data(), fw.size())));
  const auto md5_of = [](std::string_view text) { return md5_hex(std::as_bytes(std::span(text.data(), text.size()))); };
  const auto text_at = [](const std::filesystem::path& file) {
    std::ifstream in(file, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  };
  auto dir = analysis::beside_in_container(outer + "|tar:///bin/app?MD5=" + md5_of("program"), {"app.debug", "app.pdb", "missing.debug"});
  REQUIRE(dir);
  CHECK(text_at(*dir / "app.debug") == "the debug file");
  CHECK(text_at(*dir / "app.pdb") == "a pdb");  // a PDB's name asked for as its debug directory has it
  CHECK_FALSE(std::filesystem::exists(*dir / "other"));
  CHECK_FALSE(std::filesystem::exists(*dir / "missing.debug"));
  // At the container's root.
  auto root = analysis::beside_in_container(outer + "|tar:///top?MD5=" + md5_of("at the root"), {"top.debug"});
  REQUIRE(root);
  CHECK(text_at(*root / "top.debug") == "the root's");
  CHECK(*root != *dir);
  // A program not from a container is the caller's own folder's; a container changed since, none.
  CHECK_FALSE(analysis::beside_in_container("file:///bin/ls?MD5=00", {"ls.debug"}));
  d.write("fw.tgz", tar({{"bin/app", "changed"}}));
  CHECK_FALSE(analysis::beside_in_container(outer + "|tar:///bin/app", {"app.debug"}));
  analysis::set_beside_in_container({});
}

TEST_CASE("Basic Constant Reference leaves the processors their own constant analyzers claim, PIC-16 among them (handledProcessors)") {
  const Install* in = install();
  if (in == nullptr) return;
  const importer::Importer importer(in->languages, in->opinions, *in->profile);
  std::unique_ptr<analysis::Analyzer> basic;
  for (auto& a : analysis::native_analyzers()) {
    if (a->name() == "Basic Constant Reference Analyzer") basic = std::move(a);
  }
  REQUIRE(basic != nullptr);
  const auto runs_on = [&](const char* language_id, const char* compiler) {
    const loaders::LoadSpec spec{"Raw Binary", 0, language_id, compiler, true, true};
    const lang::LanguageDescription* description = in->languages.find(spec.language);
    REQUIRE(description != nullptr);
    auto language = loaders::Language::open(*description, spec.compiler_spec);
    REQUIRE(language);
    auto base = importer.trial_base(loaders::ByteProvider::from_bytes(std::vector<std::byte>(16), "x.bin"), spec, **language,
                                    std::filesystem::temp_directory_path() / "geryon-basic-claim-test");
    REQUIRE(base);
    bool runs = false;
    REQUIRE(importer.trial_edit(**base, [&](edit::Editor&, listing::ListingModel& model) -> Result<void> {
      runs = basic->can_analyze(model.program());
      return {};
    }));
    return runs;
  };
  // Pic16Analyzer and X86Analyzer claim theirs; PIC-18 has no constant analyzer of its own.
  CHECK_FALSE(runs_on("PIC-16:LE:16:PIC-16F", "default"));
  CHECK_FALSE(runs_on("x86:LE:64:default", "gcc"));
  CHECK(runs_on("PIC-18:LE:24:PIC-18", "default"));
}

namespace {

/// A file from the corpus as bytes, or none where the corpus hasn't got it.
std::optional<std::vector<std::byte>> corpus_bytes(const std::string& relative) {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path file = corpus / "bin" / relative;
  if (!std::filesystem::exists(file)) return std::nullopt;
  const std::string text = slurp(file);
  std::vector<std::byte> bytes(text.size());
  std::memcpy(bytes.data(), text.data(), text.size());
  return bytes;
}

/// Auto-analysis with only `names` on, as `analyze --only` runs it, after code at `starts` (a trial
/// program has none of the importer's processor labels and entry points).
void analyze_only(analysis::Manager& manager, const std::vector<std::string>& names, const program::AddressSet& starts = {}) {
  for (auto& a : analysis::native_analyzers()) manager.add(std::move(a));
  for (const std::string& name : names) REQUIRE(manager.analyzer(name) != nullptr);
  for (auto& a : analysis::native_analyzers()) manager.set_enabled(a->name(), std::ranges::find(names, a->name()) != names.end());
  manager.re_analyze_all();
  if (!starts.empty()) analysis::schedule_disassembly(manager, starts);
  analysis::Monitor monitor;
  REQUIRE(manager.run(monitor).has_value());
}

/// The references from `at`: "op type to" each, by ";".
std::string refs_from(const listing::ListingModel& model, program::Address at) {
  std::vector<std::string> out;
  const auto& from = model.references().from();
  if (const auto it = from.find(at); it != from.end()) {
    for (const program::Reference& r : it->second) out.push_back(std::to_string(r.op) + " " + model.ref_type_name(r.type) + " " + program::ghidra_address_string(r.to));
  }
  std::ranges::sort(out);
  std::string joined;
  for (const std::string& r : out) joined += (joined.empty() ? "" : ";") + r;
  return joined;
}

}  // namespace

TEST_CASE("PIC-16 Constant Reference follows a GOTO through PCLATH: a small constant isn't near the constant space's end") {
  // The constant space is Ghidra's 64-bit space of signed offsets, its last address Long.MAX_VALUE:
  // GOTO 0x8 (word 8) at the reset vector is a reference, as the speculative check lets 8 through.
  auto bytes = corpus_bytes("embedded/pic16/hex/pic16.hex");
  if (!bytes) return;
  auto trial = test::TrialProgram::load(std::move(*bytes), "pic16.hex", "Intel Hex", std::pair<std::string, std::string>{"PIC-16:LE:16:PIC-16", "default"});
  if (trial == nullptr) return;
  trial->analyze([&](analysis::Manager& manager) {
    const program::AddressSpace* code = manager.program().addresses().find("CODE");
    REQUIRE(code != nullptr);
    program::AddressSet reset;
    reset.add(program::Address{code, 0}, program::Address{code, 0});
    analyze_only(manager, {"PIC-16 Constant Reference Analyzer"}, reset);
    const listing::ListingModel& model = manager.model();
    CHECK(refs_from(model, program::Address{code, 0}) == "0 COMPUTED_JUMP CODE:0008");
  });
}

TEST_CASE("a CALL_RETURN override leaves a jump's reference that its p-code gives as a word-addressed constant (getMemRefType)") {
  // PIC-16F's GOTO main at 0x3a: the operand's constant is the word offset 6 of CODE:c, so its
  // default reference type is DATA, no flow, and the COMPUTED_JUMP reference stays as it is.
  auto bytes = corpus_bytes("embedded/pic16f/hex/pic16f.hex");
  if (!bytes) return;
  auto trial = test::TrialProgram::load(std::move(*bytes), "pic16f.hex", "Intel Hex", std::pair<std::string, std::string>{"PIC-16:LE:16:PIC-16F", "default"});
  if (trial == nullptr) return;
  trial->analyze([&](analysis::Manager& manager) {
    const program::AddressSpace* code = manager.program().addresses().find("CODE");
    REQUIRE(code != nullptr);
    // The reset vector, and the BRW's first case (the switch analysis's, here).
    program::AddressSet starts;
    starts.add(program::Address{code, 0}, program::Address{code, 0});
    starts.add(program::Address{code, 0x38}, program::Address{code, 0x38});
    analyze_only(manager, {"PIC-16 Constant Reference Analyzer"}, starts);
    listing::ListingModel& model = manager.model();
    const program::Address at{code, 0x3a};
    REQUIRE(refs_from(model, at) == "0 COMPUTED_JUMP CODE:0006");
    constexpr int kCallReturn = 3;
    REQUIRE(manager.step("Set Flow Override", [&]() -> Result<void> { return manager.editor().set_flow_override(at, kCallReturn, model); }).has_value());
    CHECK(refs_from(model, at) == "0 COMPUTED_JUMP CODE:0006");
  });
}

TEST_CASE("Create PIC Switch refers to and disassembles the cases after an ADDWF PCL, and says why where it can't (CreatePICSwitch)") {
  auto bytes = corpus_bytes("embedded/pic16/hex/pic16.hex");
  if (!bytes) return;
  auto trial = test::TrialProgram::load(std::move(*bytes), "pic16.hex", "Intel Hex", std::pair<std::string, std::string>{"PIC-16:LE:16:PIC-16", "default"});
  if (trial == nullptr) return;
  trial->analyze([&](analysis::Manager& manager) {
    const program::AddressSpace* code = manager.program().addresses().find("CODE");
    REQUIRE(code != nullptr);
    program::AddressSet reset;
    reset.add(program::Address{code, 0}, program::Address{code, 0});
    analyze_only(manager, {"PIC-16 Constant Reference Analyzer"}, reset);
    listing::ListingModel& model = manager.model();
    // The ADDWF PCL,F jumps, PIC Switch Tables off: lookup's (RETLW cases), then dispatch's (GOTOs).
    std::vector<program::Address> jumps;
    for (const auto& [at, stored] : model.instruction_reader().all()) {
      auto in = model.instruction_reader().get(stored);
      if (in && in->mnemonic == "ADDWF" && program::flow_type_info(in->flow_type()).computed) jumps.push_back(at);
    }
    REQUIRE(jumps.size() == 2);
    std::string error;
    CHECK_FALSE(analysis::add_pic_switch(manager, program::Address{code, 0}, error));
    CHECK(error.starts_with("Switch may only be created when current instruction modifies register PC/PCL"));
    error.clear();
    REQUIRE(analysis::add_pic_switch(manager, jumps[1], error));
    analysis::Monitor monitor;
    REQUIRE(manager.run(monitor).has_value());
    const std::string refs = refs_from(model, jumps[1]);
    CHECK(std::ranges::count(refs, ';') == 3);  // four cases
    CHECK(refs.find("-1 COMPUTED_JUMP") != std::string::npos);
    const program::Address first_case{code, jumps[1].offset + 2};
    CHECK(model.is_instruction(first_case));
  });
}

TEST_CASE("DWARF gives a Go function Go's register ABI: its results one return, its registers spilled, an assembly one skipped (GolangDWARFFunctionFixup)") {
  auto bytes = corpus_bytes("golang/linux-arm64/dwarf/dwarfdemo");
  if (!bytes) return;
  auto trial = test::TrialProgram::load(std::move(*bytes), "dwarfdemo", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  trial->analyze([&](analysis::Manager& manager) {
    analyze_only(manager, {"DWARF"});
    const listing::ListingModel& model = manager.model();
    const auto function_named = [&](std::string_view name) -> const program::Function* {
      for (const auto& [at, symbols] : model.symbols_by_address()) {
        for (const program::Symbol* s : symbols) {
          if (model.symbols().name(*s) == name) return model.function_at(at);
        }
      }
      return nullptr;
    };
    // func divmod(a, b int) (q, r int): abi-internal, a and b in registers, spilled.
    const program::Function* divmod = function_named("main.divmod");
    REQUIRE(divmod != nullptr);
    const program::PrototypeModel* convention = model.functions().convention(*divmod);
    REQUIRE(convention != nullptr);
    CHECK(convention->name() == "abi-internal");
    CHECK(divmod->custom_storage());
    REQUIRE(divmod->params.size() == 2);
    CHECK(divmod->params[0].name == "a");
    std::vector<std::string> locals;
    for (const program::Variable& v : divmod->locals) locals.push_back(v.name);
    CHECK(std::ranges::find(locals, "a_spill") != locals.end());
    CHECK(std::ranges::find(locals, "b_spill") != locals.end());
    // runtime.goexit is assembly (its pclntab flags): its signature is left as it was.
    const program::Function* goexit = function_named("runtime.goexit");
    REQUIRE(goexit != nullptr);
    CHECK(goexit->signature_source() == model.symbols().default_source);
  });
}

TEST_CASE("Go's DWARF and Golang Symbols store what Ghidra's do: an abi0 wrapper's convention, a packed structure as DWARF laid it out, no unused recovered types") {
  auto bytes = corpus_bytes("golang/linux-arm64/dwarf/dwarfdemo");
  if (!bytes) return;
  auto trial = test::TrialProgram::load(std::move(*bytes), "dwarfdemo", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  trial->analyze([&](analysis::Manager& manager) {
    analyze_only(manager, {"DWARF", "Golang Symbols"});
    const listing::ListingModel& model = manager.model();
    const program::DataTypeManager& types = model.types();
    // runtime.osinit's ABI0 wrapper: the loader names its function "runtime.osinit.abi0", which
    // DWARF's SetLabelPrimaryCmd makes a label in the step its fixup runs in (isGolangAbi0Func).
    // Golang Symbols then finds the storage the same and leaves the convention as DWARF set it.
    const program::Function* wrapper = model.function_at(program::Address{model.program().addresses().default_space(), 0x8c150});
    REQUIRE(wrapper != nullptr);
    const program::PrototypeModel* convention = model.functions().convention(*wrapper);
    REQUIRE(convention != nullptr);
    CHECK(convention->name() == "abi0");
    // sync.poolChainElt holds atomic.Pointer[sync.poolChainElt], which was being stored when it was
    // reached: StructureDB.doCopy takes DWARF's layout (next at 32, 8 long), no packing again.
    const program::DataTypeRecord* elt = nullptr;
    for (const program::DataTypeRecord* t : types.structures_named("sync.poolChainElt")) {
      if (types.path(t->id) == "/DWARF/_UNCATEGORIZED_/sync.poolChainElt") elt = t;
    }
    REQUIRE(elt != nullptr);
    CHECK(types.length(elt->id) == 48);
    std::string laid;
    for (const program::TypeComponent& c : elt->components) laid += c.name.value_or("") + "@" + std::to_string(c.offset) + ":" + std::to_string(c.length) + " ";
    CHECK(laid == "poolDequeue@0:32 next@32:8 prev@40:8 ");
    // runtime.modf keeps DWARF's multireturn (the recovered signature's storage is the same), so the
    // recovered one isn't stored: Java's ParameterImpl clones its type, only updateFunction resolves.
    CHECK(types.listed_named("/golang-recovered/multireturn{float64;float64}") == nullptr);
    CHECK(types.listed_named("/golang/multireturn{float64;float64}") != nullptr);
  });
}

TEST_CASE("an FDT's structure block ends at a token the markup doesn't know, where Ghidra's never ends") {
  // Version 17: the root node, a property "model" = "x", then a word that's no token (as the
  // padding before version 16 is), then FDT_END.
  const auto be32 = [](std::vector<std::uint8_t>& out, std::uint32_t v) {
    for (int i = 3; i >= 0; --i) out.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
  };
  std::vector<std::uint8_t> structure;
  be32(structure, 1);
  be32(structure, 0);  // "" and its padding
  be32(structure, 3);
  be32(structure, 2);
  be32(structure, 0);
  structure.insert(structure.end(), {'x', 0, 0, 0});
  be32(structure, 0);  // no token
  be32(structure, 9);
  const std::vector<std::uint8_t> strings = {'m', 'o', 'd', 'e', 'l', 0, 0, 0};
  const std::uint32_t header = 40, rsvmap = header, structure_at = rsvmap + 16, strings_at = structure_at + static_cast<std::uint32_t>(structure.size());
  std::vector<std::uint8_t> fdt;
  for (const std::uint32_t v : {0xd00dfeedU, strings_at + static_cast<std::uint32_t>(strings.size()), structure_at, strings_at, rsvmap, 17U, 16U, 0U,
                                static_cast<std::uint32_t>(strings.size()), static_cast<std::uint32_t>(structure.size())}) {
    be32(fdt, v);
  }
  fdt.resize(structure_at, 0);  // an empty memory reservation map
  fdt.insert(fdt.end(), structure.begin(), structure.end());
  fdt.insert(fdt.end(), strings.begin(), strings.end());
  std::vector<std::byte> bytes(fdt.size());
  std::memcpy(bytes.data(), fdt.data(), fdt.size());
  auto trial = test::TrialProgram::load(std::move(bytes), "unknown-token.dtb", "Raw Binary", std::pair<std::string, std::string>{"DATA:BE:64:default", "pointer64"});
  if (trial == nullptr) return;
  trial->analyze([&](analysis::Manager& manager) {
    analyze_only(manager, {"Flattened Device Tree (FDT/DTB/DTBO) Analyzer"});
    const listing::ListingModel& model = manager.model();
    const program::AddressSpace* ram = model.program().addresses().default_space();
    const auto type_at = [&](std::uint32_t offset) { return model.data_type_path_at(program::Address{ram, offset}).value_or("-"); };
    CHECK(type_at(0) == "/fdt_header");
    CHECK(type_at(structure_at) == "/fdt_node_header_0");
    CHECK(type_at(structure_at + 8) == "/fdt_property_4_s");
    CHECK(type_at(structure_at + 24) == "-");  // the word that's no token, and nothing after it
    CHECK(type_at(structure_at + 28) == "-");
    CHECK(type_at(strings_at) == "/string");
  });
}

TEST_CASE("a program saved with an older minor version of its language is upgraded natively, its code disassembled again as it was") {
  const Install* in = install();
  if (in == nullptr) return;
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  const std::string stem = "programs-x86_64-linux-gnu-96217183";
  if (!std::filesystem::exists(projects / (stem + ".gpr"))) return;
  test::TempDir d;
  std::filesystem::copy(projects / (stem + ".gpr"), d.path() / (stem + ".gpr"));
  std::filesystem::copy(projects / (stem + ".rep"), d.path() / (stem + ".rep"), std::filesystem::copy_options::recursive);
  auto locator = project::Locator::from_path(d.path() / (stem + ".gpr"));
  REQUIRE(locator);
  auto project = project::Project::open_for_write(*locator);
  REQUIRE(project);
  auto files = (*project)->files("/" + stem + "/O2g");
  REQUIRE(files);
  const auto hello = std::ranges::find_if(*files, [](const project::FileEntry& f) { return f.name == "hello"; });
  REQUIRE(hello != files->end());
  const std::filesystem::path item = hello->item.data_dir;
  // Each instruction as it is: where, how long, its flags.
  const auto code = [&] {
    auto db = db::Database::open(item);
    REQUIRE(db);
    auto program = program::Program::open(std::move(*db), "hello", in->languages, *in->profile);
    REQUIRE(program);
    auto model = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
    REQUIRE(model);
    std::vector<std::tuple<std::string, int, int>> out;
    const program::InstructionReader& reader = (*model)->instruction_reader();
    for (const auto& [at, stored] : reader.all()) out.emplace_back(at.str(), reader.length(stored), stored.flags);
    return std::pair{out, (*program)->language_version()};
  };
  // A conditional jump given a RETURN flow override first: disassembled again, it keeps it, and its
  // flow is the mnemonic's INVALID one, as Ghidra's InstructionDB.getDefaultFlows has none under a
  // RETURN override.
  std::optional<program::Address> jump;
  std::string jump_space;
  {
    auto db = db::Database::open(item);
    REQUIRE(db);
    auto program = program::Program::open(std::move(*db), "hello", in->languages, *in->profile);
    REQUIRE(program);
    auto model = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
    REQUIRE(model);
    for (const auto& [at, stored] : (*model)->instruction_reader().all()) {
      auto instruction = (*model)->instruction_reader().get(stored);
      if (instruction && instruction->mnemonic.size() > 1 && instruction->mnemonic[0] == 'J' && instruction->mnemonic != "JMP") {
        jump = at;
        break;
      }
    }
    REQUIRE(jump);
    jump_space = jump->space->name;  // the address is the program's own, which goes
    auto editor = edit::Editor::open(**program, item);
    REQUIRE(editor);
    (*editor)->use_model(model->get());
    REQUIRE((*editor)->step("Override", [&]() -> Result<void> { return (*editor)->set_flow_override(*jump, 4, **model); }));
    REQUIRE((*editor)->save({}));
  }
  const auto [before, installed] = code();
  REQUIRE_FALSE(before.empty());
  // Its Language Version made an older minor one, as the previous release's programs have it.
  const std::size_t dot = installed.find('.');
  REQUIRE(dot != std::string::npos);
  const int minor = std::stoi(installed.substr(dot + 1));
  REQUIRE(minor > 0);
  const std::string older = installed.substr(0, dot + 1) + std::to_string(minor - 1);
  {
    auto db = db::Database::open(item);
    REQUIRE(db);
    auto program = program::Program::open(std::move(*db), "hello", in->languages, *in->profile);
    REQUIRE(program);
    auto editor = edit::Editor::open(**program, item);
    REQUIRE(editor);
    REQUIRE((*editor)->step("Older", [&]() -> Result<void> {
      db::Record r;
      r.key.kind = db::FieldKind::String;
      r.key.bytes = "Language Version";
      db::Value v;
      v.kind = db::FieldKind::String;
      v.bytes = older;
      r.values.push_back(v);
      return (*editor)->writer().put("Program", r);
    }));
    REQUIRE((*editor)->save({}));
  }
  {
    auto db = db::Database::open(item);
    REQUIRE(db);
    CHECK(program::write_gate(**db, *in->profile, in->languages).verdict == db::WriteGate::Verdict::NeedsUpgrade);
  }
  importer::SetLanguageRequest request;
  request.item_dir = item;
  request.name = "hello";
  request.language = "x86:LE:64:default";
  auto done = importer::set_language(in->languages, *in->profile, request);
  REQUIRE_MESSAGE(done, (done ? "" : done.error().to_string()));
  CHECK(done->instructions == before.size());
  const auto [after, version] = code();
  CHECK(version == installed);
  CHECK(after == before);
  {
    auto db = db::Database::open(item);
    REQUIRE(db);
    auto program = program::Program::open(std::move(*db), "hello", in->languages, *in->profile);
    REQUIRE(program);
    auto model = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
    REQUIRE(model);
    const program::Address at{(*program)->addresses().find(jump_space), jump->offset};
    const auto refs = (*model)->references().from().find(at);
    REQUIRE(refs != (*model)->references().from().end());
    std::vector<std::pair<int, std::string>> seen;
    for (const program::Reference& r : refs->second) seen.emplace_back(r.op, (*model)->ref_type_name(r.type));
    std::ranges::sort(seen);
    std::string shown;
    for (const auto& [op, type] : seen) shown += std::to_string(op) + ":" + type + " ";
    INFO(shown);
    // The operand's READ doesn't take over its old flow reference (combineReferenceType keeps a flow).
    CHECK(seen == std::vector<std::pair<int, std::string>>{{-1, "INVALID"}, {0, "CONDITIONAL_JUMP"}});
  }
  auto db = db::Database::open(item);
  REQUIRE(db);
  CHECK(program::write_gate(**db, *in->profile, in->languages).verdict == db::WriteGate::Verdict::Writable);
}

#include <unistd.h>

#include "geryon/analysis/fid.hh"
#include "geryon/formats/fid/fid_writer.hh"
#include "geryon/importer/fid_populate.hh"

TEST_CASE("Function ID's populate takes files in the order Ghidra's project lists them") {
  // FidFilter's spec and source lists: split at spaces and commas, sorted, once each.
  CHECK(analysis::fid_id_list("windows, gcc,,gcc  clang") == "clang,gcc,windows");
  CHECK(analysis::fid_id_list(" ") == "");
  // A folder's files by HashMap bucket (String.hashCode spread, a table of 16), then name; its
  // subfolders after, by name, in folders named for them.
  const std::filesystem::path dir = std::filesystem::temp_directory_path() / ("geryon-fid-sources-" + std::to_string(::getpid()));
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir / "objs" / "sub");
  for (const char* name : {"alpha.o", "beta.o", "gamma.o", "delta.o", "zeta.o", ".hidden.o"}) std::ofstream(dir / "objs" / name) << "x";
  std::ofstream(dir / "objs" / "sub" / "inner.o") << "x";
  std::vector<std::string> problems;
  const std::vector<importer::FidSource> sources = importer::fid_sources({dir / "objs"}, problems);
  std::vector<std::string> paths;
  for (const importer::FidSource& s : sources) paths.push_back(s.domain_path);
  CHECK(paths == std::vector<std::string>{"/objs/beta.o", "/objs/gamma.o", "/objs/delta.o", "/objs/alpha.o", "/objs/zeta.o", "/objs/sub/inner.o"});
  CHECK(problems.empty());
  std::filesystem::remove_all(dir);
}

TEST_CASE("Function ID populates a library from a static library's members, analyzed in memory, and explains a program's match") {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path library = corpus / "bin/archive/x86_64-w64-mingw32/O2g/libcorpus.a";
  const auto& ghidra = test::real_ghidra();
  if (!std::filesystem::exists(library) || !ghidra || ghidra->profile == nullptr) return;
  auto languages = lang::LanguageRegistry::scan(ghidra->root / "Ghidra" / "Processors");
  auto opinions = lang::read_opinions(ghidra->root / "Ghidra");
  REQUIRE(languages);
  REQUIRE(opinions);
  const lang::OpinionService service = lang::OpinionService::build(*opinions, *languages);
  const importer::Importer importer(*languages, service, *ghidra->profile, db::StoreOptions{}, ghidra->root);

  auto writer = formats::fid::Writer::create();
  REQUIRE(writer);
  // IngestTask.checkArgumentValidity's refusals.
  CHECK_FALSE(analysis::FidIngest::create(*writer, {"", "1", "O2g", "x86:LE:64:default", "", "", "12.2"}, {}, {}));
  CHECK_FALSE(analysis::FidIngest::create(*writer, {"corpus", "1", "O2g", "", "", "", "12.2"}, {}, {}));
  auto ingest = analysis::FidIngest::create(*writer, {"corpus", "1", "O2g", "x86:LE:64:default", "", "", "12.2"}, {}, {"corpus_main"});
  REQUIRE(ingest);
  std::vector<std::string> problems;
  const std::vector<importer::FidSource> sources = importer::fid_sources({library}, problems);
  REQUIRE(sources.size() == 5);
  CHECK(sources.front().domain_path.starts_with("/libcorpus.a/"));
  importer::FidAnalysis prep;
  prep.install = ghidra->root;
  prep.off = {"Function ID", "Library Identification", "Demangler Microsoft", "Demangler GNU"};
  prep.on = {"Scalar Operand References"};
  analysis::Monitor monitor;
  auto run = importer::fid_populate_files(importer, **ingest, sources, prep, monitor);
  REQUIRE(run);
  CHECK(run->skipped.empty());
  auto result = (*ingest)->finish();
  REQUIRE(result);
  REQUIRE(result->library);
  CHECK(result->library->str() == "corpus 1 O2g");
  CHECK(result->library->language_id == "x86:LE:64:default");
  CHECK(result->programs == 5);
  CHECK(result->count(analysis::FidDisposition::Included) > 10);
  // corpus_main is in every member: a common symbol, counted and marked so.
  const auto common = std::ranges::find_if(result->most_called, [](const auto& c) { return c.name == "corpus_main"; });
  if (common != result->most_called.end()) CHECK(common->very_common);
  auto classify = writer->functions_by_library_and_name(*result->library, "classify");
  REQUIRE(classify);
  REQUIRE(classify->size() == 1);
  CHECK(classify->front().has_terminator());
  CHECK(*writer->string(classify->front().domain_path_id) == std::optional<std::string>("/libcorpus.a/control_flow.o"));
  // finish is once.
  CHECK_FALSE((*ingest)->finish());

  // The database saved and named for explanations: control_flow.exe's classify is found in it.
  const std::filesystem::path file = std::filesystem::temp_directory_path() / ("geryon-fid-corpus-" + std::to_string(::getpid()) + ".fidb");
  REQUIRE(writer->save_packed(file));
  const auto bytes = corpus_bytes("programs/x86_64-w64-mingw32/O2g/control_flow.exe");
  if (bytes) {
    auto trial = test::TrialProgram::load(*bytes, "control_flow.exe", "Portable Executable (PE)");
    REQUIRE(trial != nullptr);
    trial->analyze([&](analysis::Manager& manager) {
      for (auto& a : analysis::native_analyzers()) manager.add(std::move(a));
      manager.set_enabled("Function ID", false);
      manager.re_analyze_all();
      analysis::Monitor m;
      REQUIRE(manager.run(m).has_value());
      std::vector<std::string> installed;
      for (const analysis::FidFileInfo& i : analysis::fid_files(ghidra->root, {}, {})) {
        if (i.installed) installed.push_back(i.file);
      }
      // As the application and gy explain: a Manager that only reads, with no editor.
      analysis::Manager reader(manager.model(), ghidra->root);
      reader.set_function_id_files({file.string()}, installed);
      const program::Function* f = nullptr;
      for (const auto& [entry, fn] : manager.model().functions().entries()) {
        if (fn->symbol != nullptr && manager.model().symbols().name(*fn->symbol) == "classify") f = fn;
      }
      REQUIRE(f != nullptr);
      auto explained = analysis::explain_function_id(reader, *f);
      REQUIRE(explained);
      CHECK(explained->problem.empty());
      REQUIRE(explained->hash.has_value());
      REQUIRE_FALSE(explained->candidates.empty());
      CHECK(explained->candidates.front().name == "classify");
      CHECK(explained->candidates.front().verdict == "a best match");
      CHECK(explained->candidates.front().library == "corpus 1 O2g");
      // The program's own name stands: the analyzer leaves it.
      CHECK(explained->outcome.find("imported or user-defined") != std::string::npos);
    });
  }
  std::filesystem::remove(file);
}

#include "geryon/edit/c_header.hh"

TEST_CASE("Export Data Types (ISF): a program's types and symbols as IsfDataTypeWriter writes them") {
  const auto bytes = corpus_bytes("dwarf-variants/x86_64-linux-gnu/dwarf4/structs");
  if (!bytes) return;
  auto trial = test::TrialProgram::load(*bytes, "structs", "Executable and Linking Format (ELF)");
  REQUIRE(trial != nullptr);
  trial->analyze([&](analysis::Manager& manager) {
    analyze_only(manager, {"DWARF"});
    edit::IsfOptions options;
    options.datetime = "2026-12-04 00:00:00.000000";
    auto text = edit::write_isf(manager.editor(), {}, options);
    REQUIRE(text);
    // The sections in Ghidra's order, the two singletons first among the base types.
    // Top-level keys: indented two spaces ("symbols" is also a key of the metadata's OS).
    const auto top = [&](const char* key) { return text->find(std::string("\n  \"") + key + "\": "); };
    const std::size_t metadata = top("metadata"), base = top("base_types"), user = top("user_types"), enums = top("enums"), symbols = top("symbols");
    REQUIRE(metadata != std::string::npos);
    CHECK(metadata < base);
    CHECK(base < user);
    CHECK(user < enums);
    CHECK(enums < symbols);
    CHECK(text->find("\"format\": \"6.2.0\"") != std::string::npos);
    CHECK(text->find("\"linux\"") != std::string::npos);  // an ELF's OS
    CHECK(text->find("\"pointer\": {\n      \"size\": -1,\n      \"kind\": \"typedef\"") != std::string::npos);
    // A structure: its fields at their offsets, a pointer to it as Ghidra writes one.
    CHECK(text->find("\"/DWARF/structs.c/node\"") != std::string::npos);
    CHECK(text->find("\"kind\": \"pointer\",\n            \"subtype\": {\n              \"kind\": \"struct\"") != std::string::npos);
    CHECK(text->find("\"main\": {") != std::string::npos);
    // Only those asked for, and no symbols.
    options.symbols = false;
    std::map<std::int64_t, edit::DataTypePtr> made;
    auto one = edit::write_isf(manager.editor(), [&]() -> Result<std::vector<edit::DataTypePtr>> {
      const program::DataTypeRecord* r = manager.editor().types().listed_named("/DWARF/structs.c/node");
      REQUIRE(r != nullptr);
      auto t = edit::archive_type(manager.editor().types(), r->id, made);
      if (!t) return std::unexpected(t.error());
      return std::vector<edit::DataTypePtr>{*t};
    }, options);
    edit::release_archive_types(made);
    REQUIRE(one);
    CHECK(one->find("\"/DWARF/structs.c/node\"") != std::string::npos);
    CHECK(one->find("\"/DWARF/structs.c/big\"") == std::string::npos);
    CHECK(one->find("\"main\"") == std::string::npos);
  });
}

namespace {

std::filesystem::path jni_corpus() {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  return corpus / "bin" / "jni";
}

std::string file_text(const std::filesystem::path& file) {
  std::ifstream in(file, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

}  // namespace

TEST_CASE("the JNI helper reads native methods from DEX and class files, those of the container a library came from") {
  const std::filesystem::path dex = jni_corpus() / "dex/hand/natives.dex", jar = jni_corpus() / "jar/O2s/natives.jar";
  if (!std::filesystem::exists(dex) || !std::filesystem::exists(jar)) return;
  const auto key = [](const analysis::jni::Declared& d) { return d.class_name + "." + d.method + d.descriptor + (d.is_static ? " static" : ""); };
  const std::set<std::string> expected = {"corpus.Natives.add(II)I",
                                          "corpus.Natives.greet(Ljava/lang/String;)Ljava/lang/String; static",
                                          "corpus.Natives.scale(J)J",
                                          "corpus.Natives.scale(D[I)D",
                                          "corpus.Natives.digest([B)[B",
                                          "corpus.Natives.under_score(I)I",
                                          "corpus.Natives.registered(Ljava/lang/Object;Ljava/lang/String;)Z static",
                                          "corpus.Natives.reset()V",
                                          "corpus.Natives$Inner.value()I"};
  const std::string dex_text = file_text(dex);
  auto from_dex = analysis::jni::dex_natives(std::as_bytes(std::span(dex_text.data(), dex_text.size())));
  REQUIRE(from_dex);
  std::set<std::string> found;
  for (const auto& d : *from_dex) found.insert(key(d));
  CHECK(found == expected);
  CHECK_FALSE(analysis::jni::dex_natives(std::as_bytes(std::span(dex_text.data(), 0x80))));  // cut short
  CHECK_FALSE(analysis::jni::class_natives(std::as_bytes(std::span(dex_text.data(), dex_text.size()))));

  // The jar's classes, through the hook the importer sets: the library's FSRL names the jar.
  settings::Registry registry;
  REQUIRE(importer::register_settings(registry));
  const settings::Store store(registry);
  importer::setup_containers(store);
  const std::string jar_text = file_text(jar);
  const std::string fsrl = "file://" + jar.string() + "?MD5=" + md5_hex(std::as_bytes(std::span(jar_text.data(), jar_text.size()))) +
                           "|zip:///com/sun/jna/linux-x86-64/libnatives.so";
  found.clear();
  std::vector<std::string> paths;
  CHECK(analysis::container_files(
      fsrl, [](std::string_view path) { return path.ends_with(".class"); },
      [&](std::string_view path, std::span<const std::byte> bytes) {
        paths.emplace_back(path);
        auto natives = analysis::jni::class_natives(bytes);
        REQUIRE(natives);
        for (const auto& d : *natives) found.insert(key(d));
      }));
  CHECK(paths == std::vector<std::string>{"/corpus/Natives$Inner.class", "/corpus/Natives.class"});
  CHECK(found == expected);
  CHECK_FALSE(analysis::container_files("file://" + jar.string(), [](std::string_view) { return true; }, [](std::string_view, std::span<const std::byte>) {}));
}

TEST_CASE("the JNI helper types a library's natives: Java_ functions, JNI_OnLoad and what a RegisterNatives table names") {
  // Stripped: the table's functions have default names, and are no functions until the helper
  // makes them; on i686 Windows, Decompiler Parameter ID runs on them after that.
  for (const char* sample : {"i686-w64-mingw32/O2s/natives.dll", "x86_64-linux-gnu/O2s/libnatives.so"}) {
    const std::string name(sample);
    CAPTURE(name);
    const std::filesystem::path file = jni_corpus() / sample;
    if (!std::filesystem::exists(file)) return;
    const std::string text = file_text(file);
    std::vector<std::byte> bytes(text.size());
    std::memcpy(bytes.data(), text.data(), text.size());
    const bool pe = std::string_view(sample).ends_with(".dll");
    auto trial = test::TrialProgram::load(std::move(bytes), file.filename().string(), pe ? "Portable Executable (PE)" : "Executable and Linking Format (ELF)");
    if (trial == nullptr) return;
    trial->analyze([&](analysis::Manager& manager) {
      for (auto& a : analysis::native_analyzers()) manager.add(std::move(a));
      REQUIRE(manager.analyzer("JNI Natives") != nullptr);
      // The decompiler, for Decompiler Parameter ID and what the helper asks of it.
      if (const auto& ghidra = test::real_ghidra()) {
        decomp::DecompilerPool::Options options;
        for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
          if (tool.name == "decompile") options.binary = ghidra_env::find_native(*ghidra, tool).path.value_or(std::filesystem::path());
        }
        manager.set_decompiler(std::move(options));
      }
      manager.re_analyze_all();
      analysis::Monitor monitor;
      REQUIRE(manager.run(monitor).has_value());
      const listing::ListingModel& model = manager.model();
      // Signatures without their conventions, by name ("Java_…@16" by its undecorated name).
      std::map<std::string, std::string> signatures;
      std::map<std::string, program::Address> entries;
      for (const auto& [entry, f] : model.functions().entries()) {
        if (f->symbol == nullptr) continue;
        std::string name = model.symbols().name(*f->symbol);
        if (const std::size_t at = name.find('@'); at != std::string::npos) name.erase(at);
        std::string sig = model.signature(*f);
        for (const char* convention : {" __stdcall", " __cdecl", " __fastcall"}) {
          if (const std::size_t at = sig.find(convention); at != std::string::npos) sig.erase(at, std::strlen(convention));
        }
        signatures[name] = sig;
        entries[name] = entry;
      }
      CHECK(signatures["registered"] == "jboolean registered(JNIEnv * env, jobject thiz_or_clazz, jobject arg1, jstring arg2)");
      CHECK(signatures["reset"] == "void reset(JNIEnv * env, jobject thiz_or_clazz)");
      CHECK(signatures["Java_corpus_Natives_scale__D_3I"] ==
            "undefined Java_corpus_Natives_scale__D_3I(JNIEnv * env, jobject thiz_or_clazz, jdouble arg1, jintArray arg2)");
      CHECK(signatures["JNI_OnLoad"] == "jint JNI_OnLoad(JavaVM * vm, void * reserved)");
      CHECK(signatures["JNI_OnUnload"] == "void JNI_OnUnload(JavaVM * vm, void * reserved)");
      // Arguments not known: env and the receiver over what the decompiler found.
      CHECK(signatures["Java_corpus_Natives_under_1score"].find("(JNIEnv * env, jobject thiz_or_clazz, int param_3)") != std::string::npos);
      const auto plate = model.comment_at(entries["registered"], 3);
      REQUIRE(plate);
      CHECK(plate->starts_with("JNI native method registered(java.lang.Object, java.lang.String)\nDescriptor (Ljava/lang/Object;Ljava/lang/String;)Z\n"
                               "Registered by the RegisterNatives table at "));
      // After the demangler's, on i686 Windows.
      const auto inner = model.comment_at(entries["Java_corpus_Natives_00024Inner_value"], 3);
      REQUIRE(inner);
      CHECK(inner->ends_with("JNI native method corpus.Natives$Inner.value(…)"));
      int tables = 0;
      for (const auto& [at, d] : model.defined_data()) tables += model.data_type_path_at(at) == "/jni/JNINativeMethod[2]" ? 1 : 0;
      CHECK(tables == 1);
      // The interface as the specification has it, once however often the helper runs.
      manager.re_analyze_all();
      REQUIRE(manager.run(monitor).has_value());
      edit::TypeMaker maker(manager.editor());
      auto env = maker.find({"jni"}, "JNINativeInterface_");
      REQUIRE(env);
      REQUIRE(*env != nullptr);
      REQUIRE((*env)->components.size() == 235);
      CHECK((*env)->components[6].name == "FindClass");
      CHECK((*env)->components[215].name == "RegisterNatives");
      CHECK((*env)->components[234].name == "IsVirtualThread");
      CHECK((*env)->components[6].offset == 6 * model.program().pointer_size());
      auto twice = maker.find({"jni"}, "JNINativeInterface_.conflict");
      REQUIRE(twice);
      CHECK(*twice == nullptr);
      const auto again = model.comment_at(entries["Java_corpus_Natives_00024Inner_value"], 3);
      REQUIRE(again);
      CHECK(*again == *inner);
    });
  }
}
