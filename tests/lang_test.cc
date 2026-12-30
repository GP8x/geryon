#include <doctest/doctest.h>

#include <fstream>
#include <algorithm>
#include <set>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/compat/compat.hh"
#include "geryon/lang/language.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address.hh"
#include "geryon/program/prototype.hh"
#include "geryon/program/registers.hh"
#include "ghidra_fixture.hh"

using namespace geryon;
using namespace geryon::lang;

namespace {

const LanguageRegistry& registry() {
  static const LanguageRegistry reg = [] {
    auto r = LanguageRegistry::scan(ghidra_env::processors_dir(*test::real_ghidra()));
    REQUIRE(r);
    return std::move(*r);
  }();
  return reg;
}

std::vector<std::string> disassemble(const char* language, std::vector<unsigned char> bytes,
                                     std::uint64_t address, ContextOverrides ctx = {}) {
  const LanguageDescription* d = registry().find(language);
  REQUIRE_MESSAGE(d != nullptr, language);
  auto dis = SleighDisassembler::open(*d, ctx);
  REQUIRE_MESSAGE(dis, (dis ? "" : dis.error().to_string()));
  auto insns = (*dis)->disassemble(std::as_bytes(std::span(bytes)), address, 64);
  REQUIRE(insns);
  std::vector<std::string> out;
  std::uint64_t expect_at = address;
  for (const Instruction& i : *insns) {
    CHECK(i.address == expect_at);
    expect_at += i.length;
    out.push_back(i.text());
  }
  return out;
}

#define NEEDS_GHIDRA()                                                         \
  if (!test::real_ghidra()) {                                                  \
    MESSAGE("skipped: no Ghidra install (set GHIDRA_INSTALL_DIR)");            \
    return;                                                                    \
  }

}  // namespace

TEST_CASE("languages: the registry matches the release's profile") {
  NEEDS_GHIDRA();
  CHECK(registry().problems().empty());
  std::set<std::string> found;
  for (const auto& l : registry().all()) found.insert(l.id);
  const compat::Profile& p = *test::real_ghidra()->profile;
  const std::set<std::string> expected(p.languages.begin(), p.languages.end());
  CHECK(found == expected);
  const LanguageDescription* x64 = registry().find("x86:LE:64:default");
  REQUIRE(x64 != nullptr);
  CHECK(x64->endian == "little");
  CHECK(x64->size == 64);
  CHECK_FALSE(x64->compiler_specs.empty());
}

TEST_CASE("language versions: a stored version is read as ProgramDB reads it") {
  CHECK(stored_language_version("4.6") == LanguageVersion{4, 6});
  CHECK(stored_language_version("") == LanguageVersion{1, 0});
  CHECK(stored_language_version("4") == LanguageVersion{4, 0});
  CHECK(stored_language_version("4.") == LanguageVersion{4, 0});
  CHECK(stored_language_version(".5") == LanguageVersion{1, 0});
  CHECK(stored_language_version("4.6.1") == LanguageVersion{4, 6});
  CHECK(stored_language_version("+4.-1") == LanguageVersion{4, -1});
  CHECK(stored_language_version("4.x") == LanguageVersion{4, 0});
  CHECK(stored_language_version("+-4.2") == LanguageVersion{1, 0});
  CHECK(language_version("1") == LanguageVersion{1, 0});
  CHECK_FALSE(language_version("1.x"));
}

TEST_CASE("language versions: what Ghidra upgrades, translates and refuses, from the install's old descriptions and translations") {
  NEEDS_GHIDRA();
  // OldLanguageFactory and LanguageTranslatorFactory's files: 22 of each in 12.2.
  CHECK(registry().old_languages().size() == 22);
  CHECK(registry().translations().size() == 22);
  using Verdict = LanguageVersionCheck::Verdict;
  const auto check = [](std::string_view id, std::string_view stored) { return check_language_version(registry(), id, stored, "Ghidra 12.2"); };
  REQUIRE(registry().find("x86:LE:64:default")->version == "4.9");
  CHECK(check("x86:LE:64:default", "4.9").verdict == Verdict::Current);
  CHECK(check("x86:LE:64:default", "4.8").verdict == Verdict::Upgrade);
  // x86_64bit_v3.lang and x86_64bit_v3.trans: translated.
  const LanguageVersionCheck three = check("x86:LE:64:default", "3.2");
  CHECK(three.verdict == Verdict::Upgrade);
  CHECK(three.reason == "it was saved with version 3.2 of x86:LE:64:default, and Ghidra 12.2 has 4.9: Ghidra translates it as it upgrades it");
  // Version 1 was x64:LE:64:default's: no description of x86's.
  CHECK(check("x86:LE:64:default", "1.0").verdict == Verdict::Refused);
  CHECK(check("x86:LE:64:default", "5.0").verdict == Verdict::Refused);
  CHECK(check("x86:LE:64:default", "4.10").verdict == Verdict::Refused);
  // A renamed language (x86_64bit_v1.trans), its translation run on through x86's versions.
  const LanguageVersionCheck renamed = check("x64:LE:64:default", "1.0");
  CHECK(renamed.verdict == Verdict::Upgrade);
  CHECK(renamed.becomes == "x86:LE:64:default");
  CHECK(check("x64:LE:64:default", "2.0").verdict == Verdict::Refused);
  CHECK(check("nothing:LE:8:default", "1.0").verdict == Verdict::Refused);
  // An older major version of a language with no old descriptions.
  CHECK(check("AARCH64:LE:64:v8A", "0.9").verdict == Verdict::Refused);
}

TEST_CASE("registers: every language builds Ghidra's register model, and its context settings resolve") {
  NEEDS_GHIDRA();
  int languages = 0, uncompiled = 0;
  for (const LanguageDescription& d : registry().all()) {
    CAPTURE(d.id);
    auto dis = SleighDisassembler::open(d);
    if (!dis && dis.error().code == Errc::NotFound) {
      ++uncompiled;  // deprecated languages ship without a .sla; Ghidra compiles them on use
      continue;
    }
    REQUIRE_MESSAGE(dis, (dis ? "" : dis.error().to_string()));
    auto pspec = read_processor_spec(d.processor_spec);
    REQUIRE_MESSAGE(pspec, (pspec ? "" : pspec.error().to_string()));
    auto factory = program::AddressFactory::build((*dis)->spaces(), (*dis)->default_space(),
                                                  pspec->segmented ? std::string_view(pspec->segmented->space) : std::string_view{},
                                                  d.truncated_spaces);
    REQUIRE(factory);
    auto regs = program::RegisterModel::build((*dis)->registers(), *pspec, **factory);
    REQUIRE_MESSAGE(regs, (regs ? "" : regs.error().to_string()));
    CHECK_FALSE(regs->all().empty());
    // SleighLanguage and BasicCompilerSpec refuse a language whose settings name an unknown
    // register, so every one must resolve.
    std::vector<ContextSetting> settings = pspec->context;
    for (const auto& cs : d.compiler_specs) {
      auto spec = read_compiler_spec(cs.spec_file);
      REQUIRE(spec);
      settings.insert(settings.end(), spec->context.begin(), spec->context.end());
    }
    auto defaults = program::resolve_context_defaults(*regs, **factory, settings);
    REQUIRE(defaults);
    CHECK(defaults->size() == settings.size());
    // Flattened, an address gets what going through the settings in order gives it.
    const auto flat = program::flatten_context_defaults(*defaults);
    for (const program::ContextDefault& d : *defaults) {
      for (const std::uint64_t offset : {d.first, d.last}) {
        std::optional<program::RegisterValue> slow;
        for (const program::ContextDefault& e : *defaults) {
          if (e.reg->base != d.reg->base || e.space != d.space || offset < e.first || offset > e.last) continue;
          slow = slow ? slow->combine(e.value) : e.value;
        }
        const auto found = std::ranges::partition_point(
            flat, [&](const program::ContextDefault& f) { return program::context_default_below(f, d.reg->base, d.space, offset); });
        REQUIRE(found != flat.end());
        CHECK(found->first <= offset);
        CHECK(found->reg->base == d.reg->base);
        CHECK(found->space == d.space);
        CHECK(found->value.bytes() == slow->bytes());
      }
    }
    ++languages;
  }
  MESSAGE(languages << " languages, " << uncompiled << " without a compiled .sla");
  CHECK(languages + uncompiled == static_cast<int>(registry().all().size()));
  CHECK(languages > 150);
}

TEST_CASE("opinions: Geryon's loader opinion database equals Java's") {
  NEEDS_GHIDRA();
  const auto& install = *test::real_ghidra();
  auto opinions = read_opinions(install.root / "Ghidra");
  REQUIRE_MESSAGE(opinions, (opinions ? "" : opinions.error().to_string()));
  CHECK(opinions->size() > 100);
  const OpinionService service = OpinionService::build(*opinions, registry());
  // compat/ghidra-<version>/opinions.json: QueryOpinionService's database as Java built it.
  std::ifstream in(std::filesystem::path(GERYON_COMPAT_DIR) / ("ghidra-" + install.version) / "opinions.json");
  REQUIRE(in);
  const nlohmann::json java = nlohmann::json::parse(in);
  const auto key = [](const OpinionService::Key& k) { return k ? *k : std::string("<null>"); };
  nlohmann::json mine = nlohmann::json::object();
  for (const auto& [loader, primaries] : service.database()) {
    for (const auto& [primary, secondaries] : primaries) {
      for (const auto& [secondary, results] : secondaries) {
        std::vector<std::string> list;
        for (const auto& r : results) list.push_back(r.language + "|" + r.compiler_spec + "|" + (r.preferred ? "true" : "false"));
        std::ranges::sort(list);
        mine[key(loader)][key(primary)][key(secondary)] = list;
      }
    }
  }
  // Report the first few differing keys rather than both databases.
  int differences = 0;
  for (const auto& [loader, primaries] : java.items()) {
    for (const auto& [primary, secondaries] : primaries.items()) {
      for (const auto& [secondary, results] : secondaries.items()) {
        const auto* got = mine.contains(loader) && mine[loader].contains(primary) && mine[loader][primary].contains(secondary)
                              ? &mine[loader][primary][secondary] : nullptr;
        if (got == nullptr || *got != results) {
          if (++differences <= 5) {
            MESSAGE(loader << " / " << primary << " / " << secondary << ": java " << results.size() << " results, geryon "
                           << (got ? got->size() : 0) << std::string(got ? "" : " (missing)") << "; java first "
                           << (results.empty() ? "" : results[0].get<std::string>()));
          }
        }
      }
    }
  }
  CHECK(differences == 0);
  CHECK(mine.size() == java.size());
  // A query: a 64-bit PE for x86 prefers the windows compiler spec.
  const auto pe = service.query("Portable Executable (PE)", "34404", "0");
  REQUIRE_FALSE(pe.empty());
  CHECK(std::ranges::any_of(pe, [](const OpinionResult& r) {
    return r.language == "x86:LE:64:default" && r.compiler_spec == "windows" && r.preferred;
  }));
  // In the order Java's HashSet iterates in: windows and clangwindows share a bucket, and
  // windows came first, as x86.ldefs lists it (Ghidra's DbgLoader offers them so).
  std::vector<std::string> order;
  for (const OpinionResult& r : service.query("Debug Symbols (DBG)", "34404", "")) order.push_back(r.compiler_spec);
  CHECK(order == std::vector<std::string>{"windows", "clangwindows", "golang", "gcc"});
}

TEST_CASE("prototypes: every compiler spec's calling conventions load") {
  NEEDS_GHIDRA();
  int specs = 0;
  for (const LanguageDescription& d : registry().all()) {
    CAPTURE(d.id);
    auto dis = SleighDisassembler::open(d);
    if (!dis && dis.error().code == Errc::NotFound) continue;
    REQUIRE(dis);
    auto pspec = read_processor_spec(d.processor_spec);
    REQUIRE(pspec);
    auto factory = program::AddressFactory::build((*dis)->spaces(), (*dis)->default_space(),
                                                  pspec->segmented ? std::string_view(pspec->segmented->space) : std::string_view{},
                                                  d.truncated_spaces);
    REQUIRE(factory);
    auto regs = program::RegisterModel::build((*dis)->registers(), *pspec, **factory);
    REQUIRE(regs);
    for (const auto& cs : d.compiler_specs) {
      CAPTURE(cs.id);
      auto spec = read_compiler_spec(cs.spec_file);
      REQUIRE(spec);
      // Ghidra refuses a compiler spec whose prototypes don't parse, so every one must.
      auto models = program::CallingConventions::load(*spec, *regs, **factory, d.endian == "big", nullptr);
      REQUIRE_MESSAGE(models, (models ? "" : models.error().to_string()));
      REQUIRE(models->default_model() != nullptr);
      CHECK(models->find("default") == models->default_model());
      const program::PrototypeModel* thiscall = models->find("__thiscall");
      REQUIRE(thiscall != nullptr);  // added as an alias of the default when a spec has none
      CHECK(thiscall->has_this());
      CHECK(models->find("unknown") == nullptr);
      ++specs;
    }
  }
  MESSAGE(specs << " compiler specs");
  CHECK(specs > 150);
}

TEST_CASE("registers: sub-registers and context fields sit where Ghidra puts them") {
  NEEDS_GHIDRA();
  auto model = [](const char* id) {
    const LanguageDescription* d = registry().find(id);
    REQUIRE(d != nullptr);
    auto dis = SleighDisassembler::open(*d);
    REQUIRE(dis);
    auto pspec = read_processor_spec(d->processor_spec);
    REQUIRE(pspec);
    auto factory = program::AddressFactory::build((*dis)->spaces(), (*dis)->default_space());
    REQUIRE(factory);
    auto regs = program::RegisterModel::build((*dis)->registers(), *pspec, **factory);
    REQUIRE(regs);
    return std::pair(std::move(*factory), std::move(*regs));
  };
  {
    auto [factory, regs] = model("x86:LE:64:default");
    const program::Register* bh = regs.find("BH");
    REQUIRE(bh != nullptr);
    CHECK(regs.base(*bh).name == "RBX");
    CHECK(bh->lsb_in_base == 8);
    CHECK(bh->bit_length == 8);
    REQUIRE(regs.find("ebx") != nullptr);  // lower-case forms resolve too
    CHECK(regs.find("ebx")->name == "EBX");
  }
  {
    auto [factory, regs] = model("ARM:LE:32:v8");
    const program::Register* tmode = regs.find("TMode");
    REQUIRE(tmode != nullptr);
    const program::Register& base = regs.base(*tmode);
    CHECK(base.name == "contextreg");
    CHECK(base.context);
    // Context bit 0 is the most significant bit of the context register.
    CHECK(tmode->lsb_in_base == base.bit_length - 1);
    std::vector<std::uint8_t> one = {1};
    auto v = program::RegisterValue::of(*tmode, base, one);
    CHECK(v.has_value());
    CHECK(v.as(base).unsigned_hex() == "8" + std::string(static_cast<std::size_t>(base.bit_length / 4 - 1), '0'));
  }
}

TEST_CASE("sla: the vendored libsla reads the install's format") {
  NEEDS_GHIDRA();
  const LanguageDescription* x64 = registry().find("x86:LE:64:default");
  REQUIRE(x64 != nullptr);
  CHECK(*read_sla_format_version(x64->sla_file) == sla_format_version());
  CHECK(sla_format_version() == test::real_ghidra()->profile->sla_format_version);
}

// Smoke tests: libsla disassembles AARCH64, x86-64, ARM/Thumb and MIPS from the installed .sla
// files. Expected text is libsla's; Ghidra listing parity is the oracle's layout_parity test.

TEST_CASE("smoke: x86-64") {
  NEEDS_GHIDRA();
  CHECK(disassemble("x86:LE:64:default", {0x55, 0x48, 0x89, 0xe5, 0xc3}, 0x401000) ==
        std::vector<std::string>{"PUSH RBP", "MOV RBP,RSP", "RET"});
}

TEST_CASE("smoke: AARCH64") {
  NEEDS_GHIDRA();
  CHECK(disassemble("AARCH64:LE:64:v8A",
                    {0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6}, 0x10000) ==
        std::vector<std::string>{"stp x29, x30, [sp, #-0x10]!", "mov x29, sp", "ret"});
}

TEST_CASE("smoke: ARM and Thumb") {
  NEEDS_GHIDRA();
  CHECK(disassemble("ARM:LE:32:v8", {0x04, 0xe0, 0x2d, 0xe5, 0x1e, 0xff, 0x2f, 0xe1}, 0x8000) ==
        std::vector<std::string>{"str lr,[sp,#-0x4]!", "bx lr"});
  CHECK(disassemble("ARM:LE:32:v8T", {0x80, 0xb5, 0x00, 0xaf, 0x70, 0x47}, 0x8000, {{"TMode", 1}}) ==
        std::vector<std::string>{"push {r7,lr}", "add r7,sp,#0x0", "bx lr"});
}

TEST_CASE("smoke: MIPS big-endian") {
  NEEDS_GHIDRA();
  CHECK(disassemble("MIPS:BE:32:default",
                    {0x27, 0xbd, 0xff, 0xe0, 0x03, 0xe0, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00}, 0x400000) ==
        std::vector<std::string>{"addiu sp, sp, -0x20", "jr ra", "nop"});
}

TEST_CASE("disassembly stops at a truncated instruction") {
  NEEDS_GHIDRA();
  CHECK(disassemble("x86:LE:64:default", {0x55, 0x48, 0x89}, 0x401000) ==
        std::vector<std::string>{"PUSH RBP"});
  CHECK(disassemble("x86:LE:64:default", {}, 0x401000).empty());
}

TEST_CASE("an instruction's pattern is only what picks its constructors") {
  NEEDS_GHIDRA();
  const LanguageDescription* d = registry().find("x86:LE:64:default");
  REQUIRE(d != nullptr);
  auto dis = SleighDisassembler::open(*d, {});
  REQUIRE(dis);
  // MOV EAX,0x44332211: what's moved says nothing about which instruction this is, and two
  // instructions sharing a prototype must each keep their own.
  const std::vector<unsigned char> bytes = {0xb8, 0x11, 0x22, 0x33, 0x44};
  auto masks = (*dis)->masks(std::as_bytes(std::span(bytes)), 0x401000, {});
  REQUIRE(masks);
  REQUIRE(masks->pattern.size() == bytes.size());
  CHECK(masks->pattern[0] != 0);
  for (std::size_t i = 1; i < bytes.size(); ++i) CHECK(masks->pattern[i] == 0);
}

TEST_CASE("missing .sla is reported, not fatal") {
  LanguageDescription fake;
  fake.id = "FAKE:LE:32:none";
  fake.sla_file = "/nonexistent/fake.sla";
  auto dis = SleighDisassembler::open(fake);
  REQUIRE_FALSE(dis);
  CHECK(dis.error().code == Errc::NotFound);
}

TEST_CASE("a p-code snippet's temporaries are where Java's PcodeParser puts them, one every MAX_UNIQUE_SIZE bytes") {
  if (!test::real_ghidra()) return;
  const LanguageDescription* d = registry().find("x86:LE:64:default");
  REQUIRE(d != nullptr);
  auto dis = SleighDisassembler::open(*d);
  REQUIRE(dis);
  const std::uint64_t base = (*dis)->unique_base() + 0x200;
  std::uint64_t unique = base;
  // Two locals, as PowerPC64's uponreturn injection has one and an expression another.
  auto snippet = (*dis)->compile_snippet("local a = RSP + 0x28; local b = a + 8; *:8 b = RAX;", {}, unique);
  REQUIRE(snippet);
  CHECK(unique > base);
  CHECK((unique - base) % 256 == 0);
  SnippetSite site;
  site.space = "ram";
  site.base = 0x1000;
  site.next = 0x1004;
  auto ops = (*dis)->snippet_pcode(*snippet, site);
  REQUIRE(ops);
  std::set<std::uint64_t> temporaries;
  for (const PcodeOpData& op : *ops) {
    if (op.output && op.output->space == "unique") temporaries.insert(op.output->offset);
  }
  REQUIRE(temporaries.size() >= 2);
  for (const std::uint64_t t : temporaries) CHECK((t - base) % 256 == 0);
  // The next payload starts past them.
  CHECK(unique > *temporaries.rbegin());
}
