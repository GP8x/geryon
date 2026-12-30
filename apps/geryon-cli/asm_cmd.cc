#include "asm_cmd.hh"

#include <algorithm>
#include <cstdio>
#include <fstream>

#include "geryon/asm/assembler.hh"
#include "geryon/asm/grammar.hh"
#include "geryon/asm/model.hh"
#include "geryon/asm/oracle.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.message.c_str());
  return 1;
}

int write(const AsmArgs& args, const std::string& text) {
  if (args.output.empty()) {
    std::fwrite(text.data(), 1, text.size(), stdout);
    return 0;
  }
  std::ofstream out(args.output, std::ios::binary);
  out << text;
  return out ? 0 : report(Error{Errc::Io, "Can't write " + args.output});
}

}  // namespace

int run_asm(const settings::Store& store, const AsmArgs& args) {
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  const lang::LanguageDescription* description = languages->find(args.language);
  if (description == nullptr) return report(Error{Errc::NotFound, "No language " + args.language});
  auto opened = assembler::Language::open(*description);
  if (!opened) return report(opened.error());
  std::shared_ptr<const assembler::Language> shared(std::move(*opened));
  const auto* language = &shared;
  if (args.action == "line" && args.wild) {
    // Each encoding the wildcard assembler gives: its bits, and where each wildcard's are.
    auto built = assembler::Assembler::build(shared, true);
    if (!built) return report(built.error());
    const std::uint64_t at = std::stoull(args.at, nullptr, 0);
    const assembler::NumericSymbols symbols(*shared);
    auto results = (*built)->resolve_wild(at, args.line, std::nullopt, symbols);
    if (!results) {
      std::fprintf(stderr, "%s\n", results.error().kind.c_str());
      for (const std::string& e : results.error().errors) std::fprintf(stderr, "  %s\n", e.c_str());
      return 1;
    }
    int shown = 0;
    for (const assembler::Res& r : *results) {
      if (!r->is_patterns()) continue;
      ++shown;
      std::printf("ins %s ctx %s\n", r->ins.str().c_str(), r->ctx.str().c_str());
      for (const assembler::WildInfo& i : r->op_info) {
        std::string choice;
        if (i.choice) choice = std::holds_alternative<std::int64_t>(*i.choice) ? " = " + std::to_string(std::get<std::int64_t>(*i.choice)) : " = " + std::get<std::string>(*i.choice);
        std::printf("  %s%s in %s: %s\n", i.wildcard.c_str(), choice.c_str(), i.location.str().c_str(), i.expression != nullptr ? i.expression->str().c_str() : "-");
      }
    }
    if (shown == 0) {
      std::fprintf(stderr, "no encoding\n");
      for (const assembler::Res& r : *results) {
        if (r->is_error()) std::fprintf(stderr, "  %s\n", r->error.c_str());
      }
      return 1;
    }
    return 0;
  }
  if (args.action == "line") {
    auto built = assembler::Assembler::build(shared);
    if (!built) return report(built.error());
    const assembler::Assembler& a = **built;
    const std::uint64_t at = std::stoull(args.at, nullptr, 0);
    const std::optional<assembler::PatternBlock> ctx = a.default_context(at);
    if (!ctx) return report(Error{Errc::Unsupported, "The language's default context is ambiguous there"});
    const assembler::NumericSymbols symbols(*shared);
    auto results = a.resolve(at, args.line, *ctx, symbols);
    if (!results) {
      std::fprintf(stderr, "%s\n", results.error().kind.c_str());
      for (const std::string& e : results.error().errors) std::fprintf(stderr, "  %s\n", e.c_str());
      return 1;
    }
    std::vector<std::string> seen;
    for (const assembler::Res& r : assembler::Assembler::choices(*results)) {
      const assembler::PatternBlock ins = r->ins.fill_mask();
      if (!ins.is_full_mask() || !r->ctx.combine(*ctx)) continue;
      std::string hex;
      char buf[4];
      for (const std::int8_t b : ins.vals()) {
        std::snprintf(buf, sizeof buf, "%02x ", static_cast<unsigned>(static_cast<std::uint8_t>(b)));
        hex += buf;
      }
      if (!hex.empty()) hex.pop_back();
      if (std::ranges::find(seen, hex) != seen.end()) continue;
      seen.push_back(hex);
      std::printf("%s\n", hex.c_str());
    }
    if (seen.empty()) {
      std::fprintf(stderr, "no encoding\n");
      for (const assembler::Res& r : *results) {
        if (r->is_error()) std::fprintf(stderr, "  %s\n", r->error.c_str());
      }
      return 1;
    }
    return 0;
  }
  if (args.action == "model") return write(args, "language " + args.language + "\n" + (*language)->dump());
  if (args.action == "grammar") {
    auto grammar = assembler::Grammar::build(**language, args.wild);
    if (!grammar) return report(grammar.error());
    return write(args, "language " + args.language + "\n" + (*grammar)->dump());
  }
  if (args.action == "assemble") {
    std::ifstream in(args.cases);
    if (!in) return report(Error{Errc::NotFound, "Can't read " + args.cases});
    auto text = assembler::answer_assemble_cases(shared, in);
    if (!text) return report(text.error());
    return write(args, *text);
  }
  if (args.action == "resolve") {
    std::ifstream in(args.cases);
    if (!in) return report(Error{Errc::NotFound, "Can't read " + args.cases});
    auto text = assembler::answer_resolve_cases(**language, in);
    if (!text) return report(text.error());
    return write(args, *text);
  }
  if (args.action == "parse") {
    std::ifstream in(args.cases);
    if (!in) return report(Error{Errc::NotFound, "Can't read " + args.cases});
    auto text = assembler::answer_parse_cases(**language, in, args.wild);
    if (!text) return report(text.error());
    return write(args, *text);
  }
  if (args.action == "wild") {
    std::ifstream in(args.cases);
    if (!in) return report(Error{Errc::NotFound, "Can't read " + args.cases});
    auto text = assembler::answer_wild_cases(shared, in);
    if (!text) return report(text.error());
    return write(args, *text);
  }
  if (args.action == "solve") {
    std::ifstream in(args.cases);
    if (!in) return report(Error{Errc::NotFound, "Can't read " + args.cases});
    return write(args, assembler::answer_solve_cases(**language, in));
  }
  return report(Error{Errc::InvalidArgument, "No asm action " + args.action});
}

}  // namespace geryon::cli
