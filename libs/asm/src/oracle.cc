#include "geryon/asm/oracle.hh"

#include <sstream>
#include <vector>

#include "geryon/asm/assembler.hh"
#include "geryon/asm/context_graph.hh"
#include "geryon/asm/grammar.hh"
#include "geryon/asm/parser.hh"
#include "geryon/asm/records.hh"
#include "geryon/asm/resolver.hh"
#include "geryon/asm/solver.hh"

namespace geryon::assembler {

namespace {

std::vector<std::int8_t> bytes_of(const std::string& s) {
  std::vector<std::int8_t> out;
  if (s == "-") return out;
  for (std::size_t i = 0; i + 1 < s.size(); i += 2) out.push_back(static_cast<std::int8_t>(std::stoul(s.substr(i, 2), nullptr, 16)));
  return out;
}

std::string escaped(const std::string& s) {
  std::string out;
  for (const char c : s) {
    if (c == '\\') {
      out += "\\\\";
    } else if (c == '\n') {
      out += "\\n";
    } else {
      out += c;
    }
  }
  return out;
}

}  // namespace

std::string answer_solve_cases(const Language& language, std::istream& cases) {
  std::ostringstream out;
  for (std::string line; std::getline(cases, line);) {
    const std::size_t eq = line.find(" = ");
    if (!line.starts_with("S ") || eq == std::string::npos) {
      out << line << "\n";  // the language line
      continue;
    }
    const std::string head = line.substr(0, eq);
    std::istringstream in(head);
    std::string tag, table, site, msk, val, ins, ctx;
    int cons = 0, next = 0;
    in >> tag >> table >> cons >> site >> msk >> val >> ins >> ctx >> next;
    std::string result;
    const Table* t = language.table(table);
    const Expr* exp = nullptr;
    if (t != nullptr && cons >= 0 && static_cast<std::size_t>(cons) < t->constructors.size()) {
      const Constructor& c = *t->constructors[static_cast<std::size_t>(cons)];
      const auto index = static_cast<std::size_t>(std::stoi(site.substr(1)));
      if (site[0] == 'o' && index < c.operands.size()) {
        const Operand& op = c.operands[index];
        exp = op.expression;
        if (exp == nullptr && op.defining != nullptr && op.defining->kind != Symbol::Kind::Subtable) exp = op.defining->pattern;
      } else if (site[0] == 'c' && index < c.changes.size()) {
        exp = c.changes[index].expression;
      }
    }
    if (exp == nullptr) {
      result = "? no such site";
    } else {
      const MaskedLong goal{static_cast<std::int64_t>(std::stoull(msk, nullptr, 16)), static_cast<std::int64_t>(std::stoull(val, nullptr, 16))};
      Vals vals{{"inst_start", 0x1000}};
      if (next != 0) {
        vals["inst_next"] = 0x1004;
        vals["inst_next2"] = 0x1008;
      }
      Res cur;
      if (ins != "-" || ctx != "-") {
        auto r = std::make_shared<Resolution>();
        r->ins = PatternBlock::from_bytes(0, bytes_of(ins));
        r->ctx = PatternBlock::from_bytes(0, bytes_of(ctx));
        r->description = "cur";
        cur = r;
      }
      try {
        result = "R " + escaped(solve(exp, goal, vals, cur, 0, "S")->str());
      } catch (const JavaThrowable& t2) {
        result = "E " + t2.java_class;
      }
    }
    out << head << " = " << result << "\n";
  }
  return out.str();
}

namespace {

std::string unescaped(const std::string& s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      out += s[i + 1] == 'n' ? '\n' : s[i + 1];
      ++i;
    } else {
      out += s[i];
    }
  }
  return out;
}

}  // namespace

Result<std::string> answer_parse_cases(const Language& language, std::istream& cases, bool wild) {
  auto grammar = Grammar::build(language, wild);
  if (!grammar) return std::unexpected(grammar.error());
  auto parser = Parser::build(**grammar);
  if (!parser) return std::unexpected(parser.error());
  const NumericSymbols symbols(language);
  std::ostringstream out;
  std::string first;
  std::getline(cases, first);
  out << first << "\n" << (*parser)->dump();
  for (std::string line; std::getline(cases, line);) {
    if (!line.starts_with("P ")) continue;
    out << line << "\n";
    const std::u16string text = utf16(unescaped(line.substr(2)));
    auto results = (*parser)->parse(text, symbols);
    if (!results) {
      out << "  ! " << results.error().message << "\n";
      continue;
    }
    for (const ParseResult& r : *results) {
      if (r.accepted) {
        std::string tree;
        r.tree->print(**grammar, tree);
        out << "  A " << escaped(tree) << "\n";
      } else {
        out << "  E " << escaped(r.describe()) << "\n";
      }
    }
  }
  return out.str();
}

Result<std::string> answer_resolve_cases(const Language& language, std::istream& cases) {
  auto grammar = Grammar::build(language);
  if (!grammar) return std::unexpected(grammar.error());
  auto parser = Parser::build(**grammar);
  if (!parser) return std::unexpected(parser.error());
  const NumericSymbols symbols(language);
  const ContextGraph graph(language, **grammar);
  std::ostringstream out;
  std::string first;
  std::getline(cases, first);
  out << first << "\n";
  for (std::string line; std::getline(cases, line);) {
    if (!line.starts_with("R ")) continue;
    out << line << "\n";
    const std::size_t sp = line.find(' ', 2);
    const std::uint64_t at = std::stoull(line.substr(2, sp - 2), nullptr, 16);
    const std::u16string text = utf16(unescaped(line.substr(sp + 1)));
    ResolveSetup setup;
    setup.language = &language;
    setup.grammar = grammar->get();
    setup.at = at;
    setup.graph = &graph;
    const std::optional<PatternBlock> ctx = language.default_context(language.default_space(), at);
    if (!ctx) {
      out << "  ! NullPointerException\n";
      continue;
    }
    setup.context = ctx->fill_mask();
    try {
      for (const Res& r : resolve_line(setup, **parser, symbols, text)) out << "  " << escaped(r->str()) << "\n";
    } catch (const JavaThrowable& t) {
      out << "  ! " << t.java_class << "\n";
    }
  }
  return out.str();
}

Result<std::string> answer_wild_cases(std::shared_ptr<const Language> language, std::istream& cases) {
  auto built = Assembler::build(language, true);
  if (!built) return std::unexpected(built.error());
  const Assembler& a = **built;
  const NumericSymbols symbols(*language);
  std::ostringstream out;
  std::string first;
  std::getline(cases, first);
  out << first << "\n";
  for (std::string line; std::getline(cases, line);) {
    if (!line.starts_with("W ")) continue;
    out << line << "\n";
    const std::size_t sp = line.find(' ', 2);
    const std::uint64_t at = std::stoull(line.substr(2, sp - 2), nullptr, 16);
    auto results = a.resolve_wild(at, unescaped(line.substr(sp + 1)), std::nullopt, symbols);
    if (!results) {
      out << "  ! " << results.error().kind << "\n";
      continue;
    }
    for (const Res& r : *results) out << "  " << escaped(r->str()) << "\n";
  }
  return out.str();
}

Result<std::string> answer_assemble_cases(std::shared_ptr<const Language> language, std::istream& cases) {
  auto built = Assembler::build(language);
  if (!built) return std::unexpected(built.error());
  const Assembler& a = **built;
  const NumericSymbols symbols(*language);
  std::ostringstream out;
  std::string first;
  std::getline(cases, first);
  out << first << "\n";
  for (std::string line; std::getline(cases, line);) {
    if (!line.starts_with("A ")) continue;
    out << line << "\n";
    const std::size_t sp = line.find(' ', 2);
    const std::uint64_t at = std::stoull(line.substr(2, sp - 2), nullptr, 16);
    const std::optional<PatternBlock> ctx = a.default_context(at);
    if (!ctx) {
      out << "  ! NullPointerException\n";
      continue;
    }
    auto e = a.assemble(at, unescaped(line.substr(sp + 1)), *ctx, symbols);
    if (!e) {
      out << "  ! " << e.error().kind << "\n";
      continue;
    }
    std::string hex;
    char buf[3];
    for (const std::uint8_t b : e->bytes) {
      std::snprintf(buf, sizeof buf, "%02x", b);
      hex += buf;
    }
    out << "  " << (hex.empty() ? "-" : hex) << "\n";
  }
  return out.str();
}

}  // namespace geryon::assembler
