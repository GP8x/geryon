#include "geryon/asm/assembler.hh"

#include <algorithm>
#include <chrono>
#include <future>
#include <map>
#include <set>

#include "geryon/lang/language.hh"
#include "geryon/program/address.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/registers.hh"

namespace geryon::assembler {

namespace {

struct JavaLess {
  bool operator()(const std::string& a, const std::string& b) const { return java_compare(std::string_view(a), std::string_view(b)) < 0; }
};

Failure failure(std::string kind, std::string message) { return Failure{std::move(kind), std::move(message), {}}; }

std::string joined(const std::vector<std::string>& errors) {
  std::string s;
  for (std::size_t i = 0; i < errors.size(); ++i) s += (i != 0 ? "\n" : "") + errors[i];
  return s;
}

}  // namespace

namespace {

/// InputContextScraper.scrapeInputContexts.
std::vector<PatternBlock> scrape_input_contexts(const Language& language) {
  // The default context's mask (its values dropped), and every bit a constructor commits: what
  // isn't input context is the rest.
  PatternBlock defaults = language.default_context().value_or(PatternBlock::from_length(language.context_bytes()));
  PatternBlock mask(defaults.offset(), defaults.mask(), std::vector<std::int8_t>(defaults.vals().size(), 0));
  const auto each_pair = [&](const auto& visit) {
    for (const Symbol* sym : language.symbols()) {
      if (sym->kind != Symbol::Kind::Subtable || sym->table == nullptr) continue;
      for (const Table::Pair& pair : sym->table->traversal) visit(pair);
    }
  };
  each_pair([&](const Table::Pair& pair) {
    for (const ContextChange& c : pair.constructor->changes) {
      if (!c.op) mask = mask.write_context_commit_mask(c.place.word, c.place.mask);
    }
  });
  const PatternBlock non_input = mask.invert_mask();
  const PatternBlock blank = PatternBlock::from_length(language.context_bytes());
  std::vector<PatternBlock> found;
  each_pair([&](const Table::Pair& pair) {
    const PatternBlock::Sla* block = pair.pattern.block(true);
    const int len = block != nullptr ? block->offset + block->nonzero : 0;
    const std::optional<PatternBlock> constraint = PatternBlock::from_pattern(block, len);
    if (!constraint || constraint->mask().empty()) return;
    const std::optional<PatternBlock> combined = blank.combine(*constraint);
    if (!combined) return;
    const PatternBlock input = combined->mask_out(non_input);
    if (input.specificity() > 0) found.push_back(input);
  });
  struct Hash {
    std::int32_t operator()(const PatternBlock& b) const { return b.hash(); }
  };
  struct Equal {
    bool operator()(const PatternBlock& a, const PatternBlock& b) const { return a.equals(b); }
  };
  return java_hash_set(found, Hash{}, Equal{});
}

}  // namespace

Result<std::unique_ptr<Assembler>> Assembler::build(std::shared_ptr<const Language> language, bool wild) {
  if (language == nullptr) return fail(Errc::InvalidArgument, "No language");
  auto a = std::make_unique<Assembler>();
  a->language_ = std::move(language);
  if (wild) a->input_contexts_ = scrape_input_contexts(*a->language_);
  auto grammar = Grammar::build(*a->language_, wild);
  if (!grammar) return std::unexpected(grammar.error());
  a->grammar_ = std::move(*grammar);
  // The context graph reads the grammar as built; the parser then adds $S to it.
  try {
    a->graph_ = std::make_unique<ContextGraph>(*a->language_, *a->grammar_);
  } catch (const JavaThrowable& t) {
    return fail(Errc::Unsupported, "The assembler can't use this language: " + t.java_class + ": " + t.what());
  }
  auto parser = Parser::build(*a->grammar_);
  if (!parser) return std::unexpected(parser.error());
  a->parser_ = std::move(*parser);
  return a;
}

namespace {

using Built = Result<std::shared_ptr<const Assembler>>;

std::shared_future<Built> future_for(const lang::LanguageDescription& language, bool wild) {
  static std::mutex mutex;
  static std::map<std::string, std::shared_future<Built>> futures;
  std::scoped_lock lock(mutex);
  // The wild assembler has a language of its own: each checks encodings with its language's
  // disassembler, under its own lock.
  const std::string key = language.id + (wild ? "|wild" : "");
  auto it = futures.find(key);
  if (it != futures.end()) return it->second;
  const lang::LanguageDescription copy = language;
  std::shared_future<Built> f = std::async(std::launch::async, [copy, wild]() -> Built {
                                  auto opened = Language::open(copy);
                                  if (!opened) return std::unexpected(opened.error());
                                  std::shared_ptr<const Language> shared(std::move(*opened));
                                  auto built = Assembler::build(shared, wild);
                                  if (!built) return std::unexpected(built.error());
                                  return std::shared_ptr<const Assembler>(std::move(*built));
                                }).share();
  futures.emplace(key, f);
  return f;
}

}  // namespace

Result<std::shared_ptr<const Assembler>> Assembler::for_language(const lang::LanguageDescription& language, bool wild) { return future_for(language, wild).get(); }

std::optional<Result<std::shared_ptr<const Assembler>>> Assembler::try_for_language(const lang::LanguageDescription& language, bool wild) {
  std::shared_future<Built> f = future_for(language, wild);
  if (f.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return std::nullopt;
  return f.get();
}

ProgramSetting program_setting(const Assembler& assembler, const program::Program& program, const program::SymbolTable& symbols, const program::ProgramContext& context,
                               std::uint64_t at_offset, const program::AddressSpace* space) {
  ProgramSetting out;
  auto equates = program.equates();
  out.symbols = NumericSymbols::from_program(assembler.language(), symbols, equates ? *equates : std::vector<program::Equate>{});
  out.context = program_context(assembler, program, context, at_offset, space);
  return out;
}

std::optional<PatternBlock> program_context(const Assembler& assembler, const program::Program& program, const program::ProgramContext& context,
                                            std::uint64_t at_offset, const program::AddressSpace* space) {
  // getDisassemblyContext: the base context register's value there.
  const program::RegisterModel& registers = program.registers();
  for (const program::Register& r : registers.all()) {
    if (!r.context || !registers.is_base(r)) continue;
    if (const std::optional<program::RegisterValue> v = context.value(r, program::Address{space, at_offset})) {
      const std::vector<std::uint8_t>& b = v->bytes();
      const std::size_t half = b.size() / 2;
      return PatternBlock::from_mask_and_vals(std::vector<std::int8_t>(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(half)),
                                              std::vector<std::int8_t>(b.begin() + static_cast<std::ptrdiff_t>(half), b.end()))
          .fill_mask();
    }
    break;
  }
  return assembler.default_context(at_offset);
}

std::vector<WildEncoding> wild_encodings(const Results& results) {
  std::vector<WildEncoding> out;
  for (const Res& r : results) {
    if (!r->is_patterns()) continue;
    WildEncoding e;
    const int n = r->ins.length();
    e.value.assign(static_cast<std::size_t>(n), 0);
    e.mask.assign(static_cast<std::size_t>(n), 0);
    for (std::size_t i = 0; i < r->ins.mask().size(); ++i) {
      const std::size_t at = static_cast<std::size_t>(r->ins.offset()) + i;
      e.mask[at] = static_cast<std::uint8_t>(r->ins.mask()[i]);
      e.value[at] = static_cast<std::uint8_t>(r->ins.vals()[i]) & e.mask[at];
    }
    e.context = r->ctx;
    const auto same = [&](const WildEncoding& o) { return o.value == e.value && o.mask == e.mask && o.context.equals(e.context); };
    if (std::ranges::any_of(out, same)) continue;
    for (const WildInfo& i : r->op_info) {
      if (!i.choice) continue;
      const std::string v = std::holds_alternative<std::int64_t>(*i.choice) ? std::to_string(std::get<std::int64_t>(*i.choice)) : std::get<std::string>(*i.choice);
      if (std::ranges::none_of(e.choices, [&](const auto& c) { return c.first == i.wildcard; })) e.choices.emplace_back(i.wildcard, v);
    }
    out.push_back(std::move(e));
  }
  return out;
}

std::optional<PatternBlock> Assembler::default_context(std::uint64_t at) const {
  const std::optional<PatternBlock> ctx = language_->default_context(language_->default_space(), at);
  if (!ctx) return std::nullopt;
  return ctx->fill_mask();
}

std::expected<std::vector<ParseResult>, Failure> Assembler::parse(std::string_view line, const NumericSymbols& symbols) const {
  auto parsed = parser_->parse(utf16(line), symbols);
  if (!parsed) return std::unexpected(failure("LimitExceeded", parsed.error().message));
  return std::move(*parsed);
}

std::expected<Results, Failure> Assembler::resolve(std::uint64_t at, std::string_view line, const PatternBlock& context, const NumericSymbols& symbols) const {
  if (!context.is_full_mask() || (language_->context_bytes() != 0 && context.length() < language_->context_bytes())) {
    return std::unexpected(failure("AssemblyError", "Context must be fully-specified (full length, no shift, no unknowns)"));
  }
  auto parsed = parser_->parse(utf16(line), symbols);
  if (!parsed) return std::unexpected(failure("LimitExceeded", parsed.error().message));
  // filterParse: no accepted parse is a syntax error, with each error once, sorted.
  if (std::ranges::none_of(*parsed, [](const ParseResult& p) { return p.accepted; })) {
    std::set<std::string, JavaLess> errors;
    for (const ParseResult& p : *parsed) errors.insert(p.describe());
    Failure f = failure("AssemblySyntaxException", "");
    f.errors.assign(errors.begin(), errors.end());
    f.message = joined(f.errors);
    return std::unexpected(std::move(f));
  }
  ResolveSetup setup;
  setup.language = language_.get();
  setup.grammar = grammar_.get();
  setup.at = at;
  setup.context = context;
  setup.graph = graph_.get();
  std::scoped_lock lock(mutex_);
  try {
    Results results;
    for (const ParseResult& p : *parsed) {
      if (!p.accepted) {
        results.add(rec::error(p.describe(), "Parsing"));
        continue;
      }
      results.absorb(resolve_tree(setup, p.tree));
    }
    return results;
  } catch (const JavaThrowable& t) {
    return std::unexpected(failure(t.java_class, t.what()));
  }
}

std::expected<Results, Failure> Assembler::resolve_wild(std::uint64_t at, std::string_view line, std::optional<PatternBlock> context, const NumericSymbols& symbols,
                                                       const std::atomic<bool>* stop) const {
  if (!wild()) return std::unexpected(failure("AssemblyError", "Not the wildcard assembler"));
  PatternBlock ctx = context ? *context : language_->default_context(language_->default_space(), at).value_or(PatternBlock::from_length(language_->context_bytes()));
  std::vector<ParseResult> parsed;
  try {
    auto got = parser_->parse(utf16(line), symbols);
    if (!got) return std::unexpected(failure("LimitExceeded", got.error().message));
    parsed = std::move(*got);
  } catch (const JavaThrowable& t) {
    return std::unexpected(failure(t.java_class, t.what()));  // a wildcard Java can't read
  }
  if (std::ranges::none_of(parsed, [](const ParseResult& p) { return p.accepted; })) {
    std::set<std::string, JavaLess> errors;
    for (const ParseResult& p : parsed) errors.insert(p.describe());
    Failure f = failure("AssemblySyntaxException", "");
    f.errors.assign(errors.begin(), errors.end());
    f.message = joined(f.errors);
    return std::unexpected(std::move(f));
  }
  ResolveSetup setup;
  setup.language = language_.get();
  setup.grammar = grammar_.get();
  setup.at = at;
  setup.graph = graph_.get();
  setup.stop = stop;
  std::scoped_lock lock(mutex_);
  try {
    Results all;
    const auto absorb = [&](const Results& results, const PatternBlock& with) {
      // absorbWithContext: the context bits assembly left unspecified given back.
      for (const Res& r : results) all.add(r->is_patterns() ? rec::with_context(r, with) : r);
    };
    for (const ParseResult& p : parsed) {
      if (!p.accepted) continue;
      if (input_contexts_.empty()) {
        setup.context = ctx;
        absorb(resolve_tree(setup, p.tree), ctx);
        continue;
      }
      for (const PatternBlock& input : input_contexts_) {
        setup.context = input.assign(ctx);
        const PatternBlock with = setup.context;
        absorb(resolve_tree(setup, p.tree), with);
      }
    }
    return all;
  } catch (const JavaThrowable& t) {
    return std::unexpected(failure(t.java_class, t.what()));
  }
}

std::vector<Res> Assembler::choices(const Results& results) {
  std::vector<Res> sorted;
  for (const Res& r : results) {
    if (r->is_patterns()) sorted.push_back(r);
  }
  std::ranges::stable_sort(sorted, [](const Res& a, const Res& b) {
    if (a->instruction_length() != b->instruction_length()) return a->instruction_length() < b->instruction_length();
    return compare_arrays(a->ins.vals(), b->ins.vals()) < 0;
  });
  return sorted;
}

std::expected<Assembler::Encoding, Failure> Assembler::assemble(std::uint64_t at, std::string_view line, const PatternBlock& context, const NumericSymbols& symbols) const {
  auto results = resolve(at, line, context, symbols);
  if (!results) return std::unexpected(std::move(results.error()));
  const std::vector<Res> sorted = choices(*results);
  if (sorted.empty()) {
    // AssemblySemanticException: each error record once, sorted by its text.
    std::set<std::string, JavaLess> errors;
    for (const Res& r : *results) {
      if (r->is_error()) errors.insert(r->str());
    }
    Failure f = failure("AssemblySemanticException", "");
    f.errors.assign(errors.begin(), errors.end());
    f.message = joined(f.errors);
    return std::unexpected(std::move(f));
  }
  const Res& best = sorted.front();
  const PatternBlock ins = best->ins.fill_mask();
  if (!ins.is_full_mask()) return std::unexpected(failure("AssemblySelectionError", "Selected instruction must have a full mask."));
  if (!best->ctx.combine(context)) return std::unexpected(failure("AssemblySelectionError", "Selected instruction must have compatible context"));
  Encoding e;
  for (const std::int8_t b : ins.vals()) e.bytes.push_back(static_cast<std::uint8_t>(b));
  e.context = best->ctx;
  e.record = best;
  return e;
}

std::vector<std::string> Assembler::suggestions(std::string_view partial, const NumericSymbols& symbols) const {
  const std::u16string line = utf16(partial);
  auto parsed = parser_->parse(line, symbols);
  if (!parsed) return {};
  // Where a parse stopped, the suggestions that extend what's left of the line, each put in its
  // place (as Ghidra's AssemblyDualTextField completes them).
  std::set<std::string, JavaLess> out;
  for (const ParseResult& p : *parsed) {
    if (p.accepted) continue;
    const std::string got = utf8(p.got);
    const std::string before = utf8(std::u16string_view(line).substr(0, line.size() - p.got.size()));
    for (const std::string& s : p.suggestions) {
      if (s.starts_with(got)) out.insert(before + s);
    }
  }
  return {out.begin(), out.end()};
}

}  // namespace geryon::assembler
