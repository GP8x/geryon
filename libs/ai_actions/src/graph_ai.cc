#include "geryon/ai/graph_ai.hh"
#include "geryon/ai/triage.hh"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <set>

#include "geryon/ai/ai_settings.hh"
#include "geryon/analysis/calls.hh"
#include "geryon/base/file.hh"
#include "geryon/base/hash.hh"
#include "geryon/base/json_field.hh"
#include "geryon/base/log.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/high_text.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::ai {

namespace {

using json = nlohmann::json;
using program::Address;

std::string shown(Address a) { return program::ghidra_address_string(a); }

std::string name_of(const listing::ListingModel& model, const program::Function& f) {
  return f.symbol != nullptr ? model.symbols().name(*f.symbol) : shown(f.entry);
}

bool in_body(const program::Function& f, Address a) {
  return std::ranges::any_of(f.body, [&](const auto& r) { return r.first.space == a.space && r.first <= a && a <= r.second; });
}

bool in_spans(const std::vector<BlockSpan>& spans, Address a) {
  return std::ranges::any_of(spans, [&](const BlockSpan& s) { return s.first.space == a.space && s.first <= a && a <= s.last; });
}

/// A line of C's place: the lowest address of the function's among its tokens' (a token's own,
/// or its op's), as the function graph's C view places a line in a block.
std::optional<Address> line_place(const decomp::DecodedFunction& c, const decomp::CLine& line, const program::Function& f) {
  std::optional<Address> at;
  for (const decomp::CToken& t : line.tokens) {
    std::optional<Address> a = t.address;
    if (!a && c.tree && t.op >= 0) {
      const int op = c.tree->op(static_cast<std::uint32_t>(t.op));
      if (op >= 0) a = c.tree->ops[static_cast<std::size_t>(op)].address;
    }
    if (a && in_body(f, *a) && (!at || *a < *at)) at = a;
  }
  return at;
}

std::string line_text(const decomp::CLine& line) {
  std::string text = decomp::c_text({line});
  while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
  return text;
}

/// Lines of C, as they are and after each one's address: `keep` picks those wanted; "…" where
/// lines are skipped between them; at most `most`.
struct CText {
  std::string plain, addressed;
  bool cut = false;
};

template <class Keep>
CText c_lines(const decomp::DecodedFunction* c, const program::Function& f, int most, Keep&& keep) {
  CText out;
  if (c == nullptr || c->lines.empty()) return out;
  struct Row {
    std::string where, text;
    bool gap = false;  ///< lines left out between
  };
  std::vector<Row> rows;
  // What comes before any line has an address (the declaration, the locals) is the entry's.
  std::optional<Address> last = f.entry;
  bool gap = false;
  int taken = 0;
  for (std::size_t i = 0; i < c->lines.size(); ++i) {
    const decomp::CLine& line = c->lines[i];
    std::optional<Address> at = line_place(*c, line, f);
    if (at) last = at;
    // A line with no address of its own goes with the one before it.
    if (!keep(*last)) {
      gap = !rows.empty();
      continue;
    }
    if (taken >= most) {
      out.cut = true;
      break;
    }
    if (gap) rows.push_back({{}, {}, true});
    gap = false;
    // The declaration's address is the entry's, as a function's context writes it.
    if (!at && i < 4 && std::ranges::any_of(line.tokens, [](const decomp::CToken& t) { return t.kind == decomp::CToken::Kind::FunctionName; })) at = f.entry;
    rows.push_back({at ? shown(*at) : std::string(), line_text(line), false});
    ++taken;
  }
  std::size_t width = 0;
  for (const Row& r : rows) width = std::max(width, r.where.size());
  for (const Row& r : rows) {
    if (r.gap) {
      out.plain += "  …\n";
      out.addressed += std::string(width + 2, ' ') + "…\n";
      continue;
    }
    out.plain += r.text + "\n";
    out.addressed += r.where + std::string(width - r.where.size() + 2, ' ') + r.text + "\n";
  }
  if (!out.plain.empty()) out.plain.pop_back();
  if (!out.addressed.empty()) out.addressed.pop_back();
  return out;
}

/// A span's instructions, "address  text" a line, at most `most` (`left` counts down).
std::string disassembly(listing::ListingModel& model, const BlockSpan& span, int& left, bool& cut) {
  std::string out;
  std::optional<Address> a = model.is_instruction(span.first) ? std::optional(span.first) : model.next_instruction(span.first);
  while (a && a->space == span.last.space && *a <= span.last) {
    if (left <= 0) {
      cut = true;
      break;
    }
    out += shown(*a) + "  " + model.code_unit_text(*a) + "\n";
    --left;
    a = model.next_instruction(*a);
  }
  if (!out.empty()) out.pop_back();
  return out;
}

std::string what_of(const std::string& kind) {
  if (kind == "loop") return "loop";
  if (kind == "if") return "if/else";
  if (kind == "switch") return "switch";
  if (kind == "region") return "single-entry, single-exit region";
  if (kind == "group") return "group of blocks";
  return "blocks";
}

std::string ranges_text(const std::vector<BlockSpan>& spans) {
  std::string out;
  for (const BlockSpan& s : spans) out += (out.empty() ? "" : ", ") + (s.first == s.last ? shown(s.first) : shown(s.first) + "-" + shown(s.last));
  return out;
}

json function_head(const listing::ListingModel& model, const program::Function& f) {
  return {{"name", name_of(model, f)}, {"entry", shown(f.entry)}, {"signature", model.signature(f)}};
}

/// Each function's disassembly, where it has no C, up to `most` lines.
std::string function_disassembly(listing::ListingModel& model, const program::Function& f, int most, bool& cut) {
  std::string out;
  int n = 0;
  for (const auto& [first, last] : f.body) {
    std::optional<Address> a = model.is_instruction(first) ? std::optional(first) : model.next_instruction(first);
    while (a && *a <= last) {
      if (n >= most) {
        cut = true;
        break;
      }
      out += shown(*a) + "  " + model.code_unit_text(*a) + "\n";
      ++n;
      a = model.next_instruction(*a);
    }
    if (cut) break;
  }
  if (!out.empty()) out.pop_back();
  return out;
}

std::size_t count_lines(const std::string& s) { return s.empty() ? 0 : static_cast<std::size_t>(std::ranges::count(s, '\n')) + 1; }

std::string first_lines(const std::string& text, std::size_t n) {
  std::size_t at = 0;
  for (std::size_t i = 0; i < n; ++i) {
    at = text.find('\n', i == 0 ? 0 : at + 1);
    if (at == std::string::npos) return text;
  }
  return text.substr(0, at);
}

/// The first `keep` lines of a text and a line saying the rest is left out.
std::string cut_to(const std::string& text, std::size_t keep) { return first_lines(text, keep) + "\n  /* … the rest is left out to fit */"; }

void note(json& context, const std::string& what) {
  if (!context["truncated"].is_array()) context["truncated"] = json::array();
  for (const json& t : context["truncated"]) {
    if (t == what) return;
  }
  context["truncated"].push_back(what);
}

/// The number of characters (code points) of UTF-8 text.
std::size_t characters(std::string_view s) {
  std::size_t n = 0;
  for (const char c : s) n += (static_cast<unsigned char>(c) & 0xc0) != 0x80 ? 1 : 0;
  return n;
}

/// The byte where the `n`th character starts (or the end).
std::size_t byte_of(std::string_view s, std::size_t n) {
  std::size_t seen = 0;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if ((static_cast<unsigned char>(s[i]) & 0xc0) == 0x80) continue;
    if (seen == n) return i;
    ++seen;
  }
  return s.size();
}

std::string trimmed(std::string_view s) {
  std::size_t a = 0, b = s.size();
  while (a < b && std::isspace(static_cast<unsigned char>(s[a])) != 0) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1])) != 0) --b;
  return std::string(s.substr(a, b - a));
}

}  // namespace

const std::vector<ActionSpec>& graph_actions() {
  using A = ActionSpec::Answer;
  static const std::vector<ActionSpec> all = {
      {"graph.blocks", "Summarize", "graph_blocks", A::Text, true, false, nullptr, true},
      {"graph.block_lines", "Block Summaries", "graph_block_lines", A::Text, true, false, nullptr, true},
      {"graph.block_path", "Explain Path", "graph_block_path", A::Text, true, false, nullptr, true},
      {"graph.call_path", "Explain Call Path", "graph_call_path", A::Text, true, false, nullptr, true},
      {"graph.card", "Card Summary", "graph_card", A::Text, false, false, nullptr, false},
      {"compare.explain", "Explain the Change", "compare_explain", A::Text, false, false, nullptr, true},
  };
  return all;
}

const ActionSpec* find_graph_action(std::string_view id) {
  for (const ActionSpec& a : graph_actions()) {
    if (a.id == id) return &a;
  }
  if (id == triage_action().id) return &triage_action();
  return nullptr;
}

GraphContextOptions GraphContextOptions::from(const settings::Store& store, const settings::Context& context) {
  GraphContextOptions o;
  o.lines = static_cast<int>(std::max<std::int64_t>(1, store.get(keys::graph_context_lines, context)));
  o.card_length = static_cast<int>(std::max<std::int64_t>(8, store.get(keys::graph_card_length, context)));
  return o;
}

json blocks_context(listing::ListingModel& model, const program::Function& f, const decomp::DecodedFunction* c, const std::vector<BlockSpan>& given, const std::string& kind,
                    const std::string& label, const GraphContextOptions& options) {
  std::vector<BlockSpan> spans = given;
  std::ranges::sort(spans, [](const BlockSpan& a, const BlockSpan& b) { return a.first < b.first; });
  json list = json::array();
  int left = std::max(1, options.lines);
  bool cut = false;
  for (const BlockSpan& s : spans) {
    json next = json::array();
    for (const auto& [to, how] : s.next) next.push_back({{"to", shown(to)}, {"how", how}});
    list.push_back({{"start", shown(s.first)}, {"end", shown(s.last)}, {"next", std::move(next)}, {"disassembly", disassembly(model, s, left, cut)}});
  }
  const CText text = c_lines(c, f, std::max(1, options.lines), [&](Address a) { return in_spans(spans, a); });
  json truncated = json::array();
  if (cut) truncated.push_back("the rest of the disassembly");
  if (text.cut) truncated.push_back("the rest of the C");
  json blocks = {{"kind", kind},
                 {"what", what_of(kind)},
                 {"label", label},
                 {"text", ranges_text(spans)},
                 {"first", spans.empty() ? std::string() : shown(spans.front().first)},
                 {"count", spans.size()},
                 {"list", std::move(list)},
                 {"c", text.plain},
                 {"c_with_addresses", text.addressed}};
  return {{"program", program_context(model)}, {"function", function_head(model, f)}, {"blocks", std::move(blocks)}, {"truncated", std::move(truncated)}, {"with_addresses", false}};
}

json block_path_context(listing::ListingModel& model, const program::Function& f, const decomp::DecodedFunction* c, const std::vector<BlockSpan>& blocks, Address from, Address to,
                        const GraphContextOptions& options) {
  json out = blocks_context(model, f, c, blocks, "path", {}, options);
  out["path"] = {{"from", shown(from)}, {"to", shown(to)}};
  return out;
}

json call_path_context(listing::ListingModel& model, const std::vector<PathStep>& path, const GraphContextOptions& options) {
  const analysis::calls::ListingReader reader(model);
  json functions = json::array();
  json truncated = json::array();
  std::string text;
  for (std::size_t i = 0; i < path.size(); ++i) {
    const program::Function* f = path[i].function;
    if (f == nullptr) continue;
    json fn = function_head(model, *f);
    text += (text.empty() ? "" : " → ") + fn["name"].get<std::string>();
    const CText c = c_lines(path[i].decompiled, *f, std::max(1, options.lines), [](Address) { return true; });
    fn["c"] = c.plain;
    fn["c_with_addresses"] = c.addressed;
    if (c.cut) truncated.push_back("the rest of " + fn["name"].get<std::string>() + "'s C");
    bool cut = false;
    fn["disassembly"] = c.plain.empty() && !f->external ? function_disassembly(model, *f, std::max(1, options.lines), cut) : std::string();
    if (cut) truncated.push_back("the rest of " + fn["name"].get<std::string>() + "'s disassembly");
    // Where it calls the next on the path, as every view counts calls.
    if (i + 1 < path.size() && path[i + 1].function != nullptr) {
      const program::Function& next = *path[i + 1].function;
      std::string sites;
      for (const analysis::calls::Call& call : analysis::calls::callees(reader, *f)) {
        if (call.callee == nullptr || (call.callee != &next && &analysis::calls::resolved(reader, *call.callee) != &analysis::calls::resolved(reader, next))) continue;
        for (const analysis::calls::Site& s : call.sites) sites += (sites.empty() ? "" : ", ") + shown(s.from);
      }
      fn["calls"] = {{"name", name_of(model, next)}, {"sites", sites}};
    }
    functions.push_back(std::move(fn));
  }
  json p = {{"text", text}, {"count", functions.size()}, {"functions", std::move(functions)}};
  return {{"program", program_context(model)}, {"path", std::move(p)}, {"truncated", std::move(truncated)}, {"with_addresses", false}};
}

json card_context(listing::ListingModel& model, const program::Function& f, const decomp::DecodedFunction* c, const ContextOptions& options, const GraphContextOptions& graph) {
  json out = function_context(model, f, c, options);
  out["length"] = graph.card_length;
  return out;
}

std::string card_line(std::string_view answer, int length) {
  std::string line;
  std::size_t at = 0;
  bool fenced = false;
  while (at <= answer.size()) {
    const std::size_t end = std::min(answer.find('\n', at), answer.size());
    std::string piece = trimmed(answer.substr(at, end - at));
    at = end + 1;
    // A fenced block's lines aren't the summary.
    if (piece.starts_with("```")) {
      fenced = !fenced;
      continue;
    }
    if (fenced) continue;
    // Markdown's marks: a heading's, a quote's, a list's, emphasis, code.
    for (bool again = true; again && !piece.empty();) {
      again = false;
      const char c = piece.front();
      const bool list = (c == '-' || c == '+') && piece.size() > 1 && piece[1] == ' ';
      if (c == '#' || c == '>' || c == '*' || c == '`' || list) {
        piece = trimmed(piece.substr(1));
        again = true;
      }
    }
    while (!piece.empty() && (piece.back() == '*' || piece.back() == '`')) piece = trimmed(piece.substr(0, piece.size() - 1));
    if (piece.size() >= 2 && ((piece.front() == '"' && piece.back() == '"') || (piece.front() == '\'' && piece.back() == '\''))) piece = trimmed(piece.substr(1, piece.size() - 2));
    if (piece.empty()) continue;
    line = std::move(piece);
    break;
  }
  std::string out;
  for (const char ch : line) {
    if (ch == '*' || ch == '`') continue;  // emphasis and code inside
    out += ch == '\t' ? ' ' : ch;
  }
  const auto most = static_cast<std::size_t>(std::max(2, length));
  if (characters(out) > most) {
    std::size_t end = byte_of(out, most - 1);
    // On a word's end, where one is near.
    const std::size_t space = out.rfind(' ', end);
    if (space != std::string::npos && space > end / 2) end = space;
    out = trimmed(out.substr(0, end));
    while (!out.empty() && (out.back() == ',' || out.back() == ';' || out.back() == ':' || out.back() == '.')) out.pop_back();
    out += "…";
  }
  return out;
}

json compare_context(const CompareSide& a, const CompareSide& b, const CompareCounts& counts, const GraphContextOptions& options) {
  const int most = std::max(1, options.lines);
  json truncated = json::array();
  const auto side = [&](const CompareSide& s, const char* name) {
    json out = {{"program", s.model != nullptr ? program_context(*s.model) : json::object()}};
    if (s.model == nullptr || s.function == nullptr) return out;
    out["function"] = function_head(*s.model, *s.function);
    const CText text = c_lines(s.decompiled, *s.function, most, [](Address) { return true; });
    out["c"] = text.plain;
    out["lines"] = count_lines(text.plain);
    if (text.cut) truncated.push_back(std::string("the end of ") + name + "'s C");
    return out;
  };
  json ja = side(a, "A"), jb = side(b, "B");
  // The C's lines, each without its indent's differences, as a unified diff.
  const auto lines_of = [](const json& s) {
    std::vector<std::string> out;
    std::string c = json_field(s, "c", "");
    std::size_t at = 0;
    while (at <= c.size() && !c.empty()) {
      const std::size_t end = c.find('\n', at);
      std::string line = c.substr(at, end == std::string::npos ? std::string::npos : end - at);
      const std::size_t first = line.find_first_not_of(" \t");
      out.push_back(first == std::string::npos ? std::string() : line.substr(first));
      if (end == std::string::npos) break;
      at = end + 1;
    }
    return out;
  };
  std::string diff, changed_lines;
  int changed = 0;
  for (const decomp::DiffLine& d : decomp::diff_lines(lines_of(ja), lines_of(jb))) {
    const char mark = d.kind == decomp::DiffLine::Kind::Same ? ' ' : d.kind == decomp::DiffLine::Kind::Removed ? '-' : '+';
    diff += std::string(1, mark) + " " + d.text + "\n";
    if (mark != ' ') {
      changed_lines += std::string(1, mark) + " " + d.text + "\n";
      ++changed;
    }
  }
  if (!diff.empty()) diff.pop_back();
  if (!changed_lines.empty()) changed_lines.pop_back();
  json compare = {{"a", std::move(ja)},
                  {"b", std::move(jb)},
                  {"c_diff", diff},
                  {"c_changed", changed_lines},
                  {"c_changed_count", changed},
                  {"instructions",
                   {{"same", counts.same}, {"changed", counts.changed}, {"only_a", counts.only_a}, {"only_b", counts.only_b}, {"similarity", static_cast<int>(counts.similarity * 100 + 0.5)}}}};
  if (counts.blocks) {
    compare["blocks"] = {{"identical", counts.blocks->identical}, {"changed", counts.blocks->changed}, {"only_a", counts.blocks->only_a}, {"only_b", counts.blocks->only_b}};
  }
  return {{"compare", std::move(compare)}, {"truncated", std::move(truncated)}, {"with_addresses", false}};
}

Result<json> fit_graph_context(json context, int budget, const std::function<Result<int>(const json&)>& measure) {
  const auto over = [&]() -> Result<bool> {
    auto n = measure(context);
    if (!n) return std::unexpected(n.error());
    return *n > budget;
  };
  auto first = over();
  if (!first) return std::unexpected(first.error());
  if (!*first) return context;
  if (context.contains("blocks") && context["blocks"].is_object()) {
    json& blocks = context["blocks"];
    // The disassembly first: the C says it more shortly.
    bool had = false;
    if (blocks["list"].is_array()) {
      for (json& b : blocks["list"]) {
        if (b.is_object() && b["disassembly"].is_string() && !b["disassembly"].get<std::string>().empty()) {
          b["disassembly"] = "";
          had = true;
        }
      }
    }
    if (had) {
      note(context, "the disassembly");
      auto still = over();
      if (!still) return std::unexpected(still.error());
      if (!*still) return context;
    }
    // Then the C from its end, a quarter of what's left at a time, both ways of writing it.
    for (int round = 0; round < 64; ++round) {
      const std::string c = json_field(blocks, "c", "");
      const std::string addressed = json_field(blocks, "c_with_addresses", "");
      const std::size_t lines = count_lines(c);
      if (lines <= 4) break;
      const std::size_t keep = lines - std::max<std::size_t>(1, lines / 4);
      blocks["c"] = cut_to(c, keep);
      blocks["c_with_addresses"] = cut_to(addressed, keep);
      note(context, "the end of the C");
      auto still = over();
      if (!still) return std::unexpected(still.error());
      if (!*still) return context;
    }
    return fail(Errc::InvalidArgument, "the blocks' context doesn't fit the prompt's budget of " + std::to_string(budget) + " tokens, even cut down");
  }
  if (context.contains("path") && context["path"].is_object() && context["path"]["functions"].is_array()) {
    json& functions = context["path"]["functions"];
    // The longest function's C (or disassembly) a quarter shorter at a time.
    for (int round = 0; round < 512; ++round) {
      json* longest = nullptr;
      std::string field;
      std::size_t most = 4;
      for (json& fn : functions) {
        for (const char* key : {"c", "disassembly"}) {
          const std::size_t n = count_lines(json_field(fn, key, ""));
          if (n > most) {
            most = n;
            longest = &fn;
            field = key;
          }
        }
      }
      if (longest == nullptr) break;
      const std::size_t keep = most - std::max<std::size_t>(1, most / 4);
      (*longest)[field] = cut_to(json_field(*longest, field, ""), keep);
      if (field == "c") (*longest)["c_with_addresses"] = cut_to(json_field(*longest, "c_with_addresses", ""), keep);
      note(context, "the end of some functions' code");
      auto still = over();
      if (!still) return std::unexpected(still.error());
      if (!*still) return context;
    }
    return fail(Errc::InvalidArgument, "the call path's context doesn't fit the prompt's budget of " + std::to_string(budget) + " tokens, even cut down");
  }
  if (context.contains("compare") && context["compare"].is_object()) {
    json& compare = context["compare"];
    // Each side's whole C, the longer a quarter shorter at a time: the diff says what changed.
    for (int round = 0; round < 512; ++round) {
      json* longest = nullptr;
      std::size_t most = 4;
      for (const char* key : {"a", "b"}) {
        const std::size_t n = count_lines(json_field(compare[key], "c", ""));
        if (n > most) {
          most = n;
          longest = &compare[key];
        }
      }
      if (longest == nullptr) break;
      (*longest)["c"] = cut_to(json_field(*longest, "c", ""), most - std::max<std::size_t>(1, most / 4));
      note(context, "the end of the functions' C");
      auto still = over();
      if (!still) return std::unexpected(still.error());
      if (!*still) return context;
    }
    // Then the diff from its end; what changed stays whole as long as it can.
    for (const char* key : {"c_diff", "c_changed"}) {
      for (int round = 0; round < 64; ++round) {
        const std::string text = json_field(compare, key, "");
        const std::size_t lines = count_lines(text);
        if (lines <= 4) break;
        compare[key] = cut_to(text, lines - std::max<std::size_t>(1, lines / 4));
        note(context, std::string(key) == "c_diff" ? "the end of the C's diff" : "the end of the changed lines");
        auto still = over();
        if (!still) return std::unexpected(still.error());
        if (!*still) return context;
      }
    }
    return fail(Errc::InvalidArgument, "the comparison's context doesn't fit the prompt's budget of " + std::to_string(budget) + " tokens, even cut down");
  }
  return fail(Errc::InvalidArgument, "a graph's context has no blocks, no path and no comparison to cut down");
}

std::string cache_key(std::string_view ask, const json& code, std::string_view profile, std::string_view model) {
  // An object's keys are dumped in order: the same question about the same code is the same text.
  const json whole = {{"ask", ask}, {"code", code}, {"profile", profile}, {"model", model}};
  return sha256_hex(whole.dump(-1, ' ', false, json::error_handler_t::replace));
}

std::filesystem::path answers_file(const std::filesystem::path& sidecar) { return sidecar.empty() ? std::filesystem::path() : sidecar / "ai" / "answers.json"; }

AnswerCache::AnswerCache(std::filesystem::path file, std::size_t limit) : file_(std::move(file)), limit_(std::max<std::size_t>(1, limit)) {
  if (file_.empty()) return;
  auto text = read_text_file(file_);
  if (!text) return;
  const json j = json::parse(*text, nullptr, false);
  for (const json& a : json_array(j, "answers")) {
    if (!a.is_object()) continue;
    CachedAnswer c;
    c.key = json_field(a, "key", "");
    c.ask = json_field(a, "ask", "");
    c.program = json_field(a, "program", "");
    c.subject = json_field(a, "subject", "");
    c.title = json_field(a, "title", "");
    c.text = json_field(a, "text", "");
    c.model = json_field(a, "model", "");
    c.profile = json_field(a, "profile", "");
    c.run = json_field(a, "run", "");
    c.time = json_field(a, "time", "");
    const json usage = json_object(a, "usage");
    c.usage.prompt_tokens = json_field(usage, "prompt_tokens", 0);
    c.usage.completion_tokens = json_field(usage, "completion_tokens", 0);
    c.usage.cached_tokens = json_field(usage, "cached_tokens", 0);
    if (c.key.empty()) continue;
    std::erase_if(answers_, [&](const CachedAnswer& kept) { return kept.key == c.key; });
    answers_.push_back(std::move(c));
  }
  trim();
}

const CachedAnswer* AnswerCache::find(std::string_view key) const {
  const auto it = by_key_.find(std::string(key));
  return it == by_key_.end() ? nullptr : &answers_[it->second];
}

const CachedAnswer* AnswerCache::latest(std::string_view program, std::string_view subject) const {
  const auto it = by_subject_.find({std::string(program), std::string(subject)});
  return it == by_subject_.end() ? nullptr : &answers_[it->second];
}

void AnswerCache::put(CachedAnswer answer) {
  if (answer.key.empty()) return;
  std::erase_if(answers_, [&](const CachedAnswer& kept) { return kept.key == answer.key; });
  answers_.push_back(std::move(answer));
  trim();
  write();
}

void AnswerCache::set_limit(std::size_t limit) {
  limit_ = std::max<std::size_t>(1, limit);
  if (answers_.size() > limit_) {
    trim();
    write();
  }
}

void AnswerCache::trim() {
  if (answers_.size() > limit_) answers_.erase(answers_.begin(), answers_.begin() + static_cast<std::ptrdiff_t>(answers_.size() - limit_));
  index();
}

void AnswerCache::index() {
  by_key_.clear();
  by_subject_.clear();
  for (std::size_t i = 0; i < answers_.size(); ++i) {
    by_key_[answers_[i].key] = i;
    by_subject_[{answers_[i].program, answers_[i].subject}] = i;  // the newest last
  }
}

void AnswerCache::write() const {
  if (file_.empty()) return;
  json answers = json::array();
  for (const CachedAnswer& c : answers_) {
    answers.push_back({{"key", c.key},
                       {"ask", c.ask},
                       {"program", c.program},
                       {"subject", c.subject},
                       {"title", c.title},
                       {"text", c.text},
                       {"model", c.model},
                       {"profile", c.profile},
                       {"run", c.run},
                       {"time", c.time},
                       {"usage", {{"prompt_tokens", c.usage.prompt_tokens}, {"completion_tokens", c.usage.completion_tokens}, {"cached_tokens", c.usage.cached_tokens}}}});
  }
  const json whole = {{"version", 1}, {"answers", std::move(answers)}};
  if (auto r = write_file_atomic(file_, whole.dump(1, ' ', false, json::error_handler_t::replace)); !r) log_warn("ai", "the graphs' answers aren't kept: {}", r.error().message);
}

}  // namespace geryon::ai
