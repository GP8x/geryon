#include "geryon/ai/context.hh"

#include <algorithm>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

#include "geryon/ai/ai_settings.hh"
#include "geryon/analysis/calls.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/high_text.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/store.hh"

namespace geryon::ai {

namespace {

using json = nlohmann::json;

/// An address as the listing shows it (00101190).
std::string shown(program::Address a) { return program::ghidra_address_string(a); }

/// The address a line of C comes from: its first token's that has one.
std::optional<program::Address> line_address(const decomp::DecodedFunction& c, const decomp::CLine& line) {
  for (const decomp::CToken& t : line.tokens) {
    if (t.address) return t.address;
    if (!c.tree || t.op < 0) continue;
    const int op = c.tree->op(static_cast<std::uint32_t>(t.op));
    if (op >= 0) return c.tree->ops[static_cast<std::size_t>(op)].address;
  }
  return std::nullopt;
}

/// Each instruction of a function's body, in order, up to `most`.
template <class F>
void each_instruction(const listing::ListingModel& model, const program::Function& f, std::size_t most, F&& visit) {
  std::size_t n = 0;
  for (const auto& [first, last] : f.body) {
    std::optional<program::Address> a = model.is_instruction(first) ? std::optional(first) : model.next_instruction(first);
    while (a && *a <= last && n < most) {
      visit(*a);
      ++n;
      a = model.next_instruction(*a);
    }
    if (n >= most) return;
  }
}

std::string cut(std::string text, int length) {
  if (length > 0 && static_cast<int>(text.size()) > length) {
    std::size_t at = static_cast<std::size_t>(length);
    while (at > 0 && (static_cast<unsigned char>(text[at]) & 0xc0) == 0x80) --at;  // not inside a character
    text.resize(at);
    text += "…";
  }
  return text;
}

}  // namespace

std::string_view form_name(FunctionForm form) {
  switch (form) {
    case FunctionForm::Listing: return "listing";
    case FunctionForm::Decompilation: return "decompilation";
    case FunctionForm::Both: break;
  }
  return "both";
}

FunctionForm form_named(std::string_view name) {
  return name == "listing" ? FunctionForm::Listing : name == "decompilation" ? FunctionForm::Decompilation : FunctionForm::Both;
}

ContextOptions ContextOptions::in_form(FunctionForm form) const {
  ContextOptions o = *this;
  o.c = form != FunctionForm::Listing;
  o.disassembly = form != FunctionForm::Decompilation;
  return o;
}

ContextOptions ContextOptions::from(const settings::Store& store, const settings::Context& context) {
  ContextOptions o;
  o.callers = static_cast<int>(store.get(keys::context_callers, context));
  o.callees = static_cast<int>(store.get(keys::context_callees, context));
  o.strings = static_cast<int>(store.get(keys::context_strings, context));
  o.string_length = static_cast<int>(store.get(keys::context_string_length, context));
  o.disassembly = store.get(keys::context_disassembly, context);
  o.disassembly_lines = static_cast<int>(store.get(keys::context_disassembly_lines, context));
  o.max_tokens = static_cast<int>(store.get(keys::context_max_tokens, context));
  o.answer_tokens = static_cast<int>(store.get(keys::context_answer_tokens, context));
  o.type_lines_around = static_cast<int>(store.get(keys::context_type_lines_around, context));
  o.type_functions = static_cast<int>(store.get(keys::context_type_functions, context));
  return o;
}

int answer_budget(int answer_tokens, int context_window) {
  if (context_window <= 0) return answer_tokens;
  return std::max(1, std::min(answer_tokens, context_window / 2));
}

json program_context(const listing::ListingModel& model) {
  const program::Program& program = model.program();
  json p = {{"name", program.name()}, {"language", program.language_id()}, {"compiler", program.compiler_spec_id()}};
  if (auto format = program.option("Program Information", "Executable Format"); format && !format->empty()) p["format"] = *format;
  if (program.image_base().valid()) p["image_base"] = shown(program.image_base());
  return p;
}

std::string selection_text(const program::AddressSet& selection) {
  std::string out;
  for (const program::AddressSet::Range& r : selection.ranges()) {
    if (!out.empty()) out += ", ";
    out += r.first == r.last ? shown(r.first) : shown(r.first) + "-" + shown(r.last);
  }
  return out;
}

json selection_context(listing::ListingModel& model, const program::AddressSet& selection, const ContextOptions& options) {
  json ranges = json::array();
  std::string listing;
  std::vector<std::string> functions;
  std::vector<std::string> truncated;
  int lines = 0;
  const int most = std::max(1, options.disassembly_lines);
  bool more = false;
  const auto line = [&](program::Address a, const std::string& text) {
    if (lines >= most) {
      more = true;
      return false;
    }
    listing += shown(a) + "  " + text + "\n";
    ++lines;
    if (const program::Function* f = model.function_containing(a)) {
      const std::string name = f->symbol != nullptr ? model.symbols().name(*f->symbol) : shown(f->entry);
      if (std::ranges::find(functions, name) == functions.end()) functions.push_back(name);
    }
    return true;
  };
  for (const program::AddressSet::Range& r : selection.ranges()) {
    const std::uint64_t length = r.last.offset - r.first.offset + 1;
    ranges.push_back({{"start", shown(r.first)}, {"end", shown(r.last)}, {"length", length}});
    if (more) continue;
    // Its code units in address order: instructions and defined data, the bytes between them as
    // hex, 16 to a line. One the selection starts inside is shown whole.
    program::Address a = r.first;
    while (!more) {
      program::Address end = a;
      const program::DefinedData* d = model.defined_data_containing(a);
      if (const auto start = model.instruction_over(a)) {
        if (!line(*start, model.code_unit_text(*start))) break;
        end = model.unit_end(a);
      } else if (d != nullptr) {
        if (!line(d->address, model.code_unit_text(d->address))) break;
        end = model.unit_end(a);
      } else {
        std::uint64_t count = 1;
        while (count < 16 && a.offset + count <= r.last.offset) {
          program::Address b = a;
          b.offset += count;
          if (model.instruction_over(b) || model.defined_data_containing(b) != nullptr) break;
          ++count;
        }
        const std::vector<std::uint8_t> bytes = model.bytes(a, static_cast<int>(count));
        std::string hex;
        static constexpr char kHex[] = "0123456789abcdef";
        for (const std::uint8_t b : bytes) {
          if (!hex.empty()) hex += ' ';
          hex += kHex[b >> 4];
          hex += kHex[b & 0xf];
        }
        if (!line(a, bytes.empty() ? std::string("?? (uninitialized)") : "db " + hex)) break;
        end.offset = a.offset + count - 1;
      }
      if (end.space != r.last.space || end.offset >= r.last.offset) break;
      a.offset = end.offset + 1;
    }
  }
  if (!listing.empty()) listing.pop_back();
  if (more) truncated.push_back("the rest of the selection");
  std::string names;
  for (const std::string& n : functions) names += (names.empty() ? "" : ", ") + n;
  return {{"ranges", std::move(ranges)}, {"text", selection_text(selection)}, {"listing", listing}, {"functions", names}, {"truncated", truncated}};
}

json function_context(listing::ListingModel& model, const program::Function& f, const decomp::DecodedFunction* c, const ContextOptions& options) {
  const program::Program& program = model.program();
  json p = program_context(model);

  json fn = json::object();
  fn["name"] = f.symbol != nullptr ? model.symbols().name(*f.symbol) : shown(f.entry);
  fn["entry"] = shown(f.entry);
  fn["signature"] = model.signature(f);
  fn["comment"] = model.comment_at(f.entry, 3).value_or("");
  // Its tags, and those of the program, which Suggest Tags draws from first.
  fn["tags"] = f.tags;
  json program_tags = json::array();
  if (auto all = program.function_tags()) {
    for (const program::FunctionTag& t : *all) program_tags.push_back(t.comment.empty() ? t.name : t.name + " (" + t.comment + ")");
  }
  fn["program_tags"] = std::move(program_tags);

  // The C, as it is and line by line after each line's address.
  const bool has_c = options.c && c != nullptr && !c->lines.empty();
  fn["c"] = has_c ? decomp::c_text(c->lines) : std::string();
  std::string addressed;
  if (has_c) {
    std::vector<std::pair<std::string, std::string>> rows;
    std::size_t width = 0;
    for (const decomp::CLine& line : c->lines) {
      std::string text = decomp::c_text({line});
      if (!text.empty() && text.back() == '\n') text.pop_back();
      // The declaration's is the entry's.
      std::optional<program::Address> a = line_address(*c, line);
      if (!a && std::ranges::any_of(line.tokens, [](const decomp::CToken& t) { return t.kind == decomp::CToken::Kind::FunctionName; }) && rows.size() < 4) a = f.entry;
      rows.emplace_back(a ? shown(*a) : std::string(), std::move(text));
      width = std::max(width, rows.back().first.size());
    }
    for (const auto& [where, text] : rows) {
      addressed += where;
      addressed.append(width - where.size() + 2, ' ');
      addressed += text;
      addressed += '\n';
    }
    if (!addressed.empty()) addressed.pop_back();
  }
  fn["c_with_addresses"] = addressed;
  if (!fn["c"].get<std::string>().empty() && fn["c"].get<std::string>().back() == '\n') {
    std::string text = fn["c"];
    text.pop_back();
    fn["c"] = text;
  }

  // Its variables, as the decompile has them, or as stored.
  json params = json::array(), locals = json::array();
  const program::RegisterModel& registers = program.registers();
  if (has_c) {
    for (const decomp::HighSymbol& s : c->locals.symbols) {
      if (s.is_hidden || s.category == 1) continue;
      json v = {{"name", s.name}, {"type", decomp::high_type_name(s.type)}, {"storage", program::storage_string(s.storage, registers)}};
      (s.is_parameter() ? params : locals).push_back(std::move(v));
    }
  } else {
    for (const program::Variable& v : f.params) params.push_back({{"name", v.name}, {"type", program::var_type_name(model.types(), v.type)}, {"storage", program::storage_string(v.storage, registers)}});
    for (const program::Variable& v : f.locals) locals.push_back({{"name", v.name}, {"type", program::var_type_name(model.types(), v.type)}, {"storage", program::storage_string(v.storage, registers)}});
  }
  fn["parameters"] = std::move(params);
  fn["locals"] = std::move(locals);

  const auto describe = [&](const program::Function& other) {
    return json{{"name", other.symbol != nullptr ? model.symbols().name(*other.symbol) : shown(other.entry)}, {"entry", shown(other.entry)}, {"signature", model.signature(other)}};
  };

  // Who calls it and what it calls, as every view counts calls: a call to a thunk is a
  // call to its function, calls through pointers count, each function once by its first call.
  const analysis::calls::ListingReader reader(model);
  json callers = json::array();
  int more_callers = 0;
  for (const analysis::calls::Call& call : analysis::calls::callers(reader, f)) {
    if (call.caller == nullptr) continue;
    if (static_cast<int>(callers.size()) >= options.callers) {
      ++more_callers;
      continue;
    }
    callers.push_back(describe(*call.caller));
  }
  fn["callers"] = std::move(callers);
  json callees = json::array();
  int more_callees = 0;
  for (const analysis::calls::Call& call : analysis::calls::callees(reader, f)) {
    if (static_cast<int>(callees.size()) >= options.callees) {
      ++more_callees;
      continue;
    }
    callees.push_back(describe(*call.callee));
  }
  fn["callees"] = std::move(callees);

  // The strings it refers to, in the order it first does.
  std::unordered_map<std::string, std::string> string_at;
  for (const listing::ListingModel::Place& place : model.places()) {
    if (place.kind == listing::ListingModel::Place::Kind::String) string_at.emplace(shown(place.address), place.name);
  }
  json strings = json::array();
  int more_strings = 0;
  for (const analysis::calls::DataUse& use : analysis::calls::data_uses(reader, f)) {
    const std::string where = shown(use.address);
    const auto found = string_at.find(where);
    if (found == string_at.end()) continue;
    if (static_cast<int>(strings.size()) >= options.strings) {
      ++more_strings;
      continue;
    }
    strings.push_back({{"address", where}, {"value", cut(found->second, options.string_length)}});
  }
  fn["strings"] = std::move(strings);

  json truncated = json::array();
  if (more_callers > 0) truncated.push_back(std::to_string(more_callers) + " more callers");
  if (more_callees > 0) truncated.push_back(std::to_string(more_callees) + " more callees");
  if (more_strings > 0) truncated.push_back(std::to_string(more_strings) + " more strings");

  std::string disassembly;
  if (options.disassembly) {
    int lines = 0;
    bool more = false;
    each_instruction(model, f, static_cast<std::size_t>(options.disassembly_lines) + 1, [&](program::Address a) {
      if (lines >= options.disassembly_lines) {
        more = true;
        return;
      }
      disassembly += shown(a) + "  " + model.code_unit_text(a) + "\n";
      ++lines;
    });
    if (!disassembly.empty()) disassembly.pop_back();
    if (more) truncated.push_back("the rest of the disassembly");
  }
  fn["disassembly"] = disassembly;
  fn["truncated"] = std::move(truncated);
  return json{{"program", std::move(p)}, {"function", std::move(fn)}, {"with_addresses", false}};
}

Result<json> fit_context(json context, int budget, const std::function<Result<int>(const json&)>& measure) {
  const auto over = [&]() -> Result<bool> {
    auto n = measure(context);
    if (!n) return std::unexpected(n.error());
    return *n > budget;
  };
  auto first = over();
  if (!first) return std::unexpected(first.error());
  if (!*first) return context;
  json& fn = context["function"];
  if (!fn["truncated"].is_array()) fn["truncated"] = json::array();
  const auto drop = [&](const char* key, const char* what, bool list) -> Result<bool> {
    const bool there = list ? (fn[key].is_array() && !fn[key].empty()) : (fn[key].is_string() && !fn[key].get<std::string>().empty());
    if (!there) return false;
    fn[key] = list ? json::array() : json("");
    fn["truncated"].push_back(what);
    return over().transform([](bool still) { return !still; });
  };
  // Sent as its listing alone, the listing is what's kept longest.
  const auto text_at = [&](const char* key) { return fn[key].is_string() ? fn[key].get<std::string>() : std::string(); };
  const bool listing_only = text_at("c").empty() && !text_at("disassembly").empty();
  for (const auto& [key, what, list] : std::vector<std::tuple<const char*, const char*, bool>>{{"disassembly", "the disassembly", false},
                                                                                              {"callers", "its callers", true},
                                                                                              {"callees", "the functions it calls", true},
                                                                                              {"strings", "the strings it refers to", true},
                                                                                              {"locals", "its locals' list", true}}) {
    if (listing_only && std::string_view(key) == "disassembly") continue;
    auto fits = drop(key, what, list);
    if (!fits) return std::unexpected(fits.error());
    if (*fits) return context;
  }
  const auto first_lines = [](const std::string& text, std::size_t n) {
    std::size_t at = 0;
    for (std::size_t i = 0; i < n && at != std::string::npos; ++i) at = text.find('\n', at + (i == 0 ? 0 : 1));
    return at == std::string::npos ? text : text.substr(0, at);
  };
  for (int round = 0; listing_only && round < 64; ++round) {
    const std::string listing = text_at("disassembly");
    const auto lines = static_cast<std::size_t>(std::ranges::count(listing, '\n')) + 1;
    if (lines <= 4) break;
    fn["disassembly"] = first_lines(listing, lines - std::max<std::size_t>(1, lines / 4));
    if (round == 0) fn["truncated"].push_back("the end of the listing");
    auto still = over();
    if (!still) return std::unexpected(still.error());
    if (!*still) return context;
  }
  // Then the C from its end, a quarter of what's left at a time, both ways of writing it.
  for (int round = 0; round < 64; ++round) {
    std::string c = fn["c"];
    std::string addressed = fn["c_with_addresses"];
    const auto lines = static_cast<std::size_t>(std::ranges::count(c, '\n')) + 1;
    if (lines <= 4) break;
    const std::size_t keep = lines - std::max<std::size_t>(1, lines / 4);
    fn["c"] = first_lines(c, keep) + "\n  /* … the rest is left out to fit */";
    fn["c_with_addresses"] = first_lines(addressed, keep) + "\n  /* … the rest is left out to fit */";
    if (round == 0) fn["truncated"].push_back("the end of the C");
    auto still = over();
    if (!still) return std::unexpected(still.error());
    if (!*still) return context;
  }
  return fail(Errc::InvalidArgument, "the function's context doesn't fit the prompt's budget of " + std::to_string(budget) + " tokens, even cut down");
}

Reads what_it_reads(const std::vector<std::string>& imports) {
  static const std::unordered_set<std::string_view> network{"recv",    "recvfrom",    "recvmsg",          "recvmmsg",        "accept",   "accept4",
                                                           "WSARecv", "WSARecvFrom", "InternetReadFile", "WinHttpReadData", "SSL_read", "SSL_read_ex"};
  static const std::unordered_set<std::string_view> files{"fopen",       "fopen64",   "fdopen",     "freopen",    "wfopen",   "fread",       "fread_unlocked",
                                                         "fread_chk",   "fgets",     "fgetc",      "getc",       "fscanf",   "isoc99_fscanf", "getline",
                                                         "getdelim",    "open",      "open64",     "openat",     "read",     "read_chk",    "pread",
                                                         "pread64",     "CreateFileA", "CreateFileW", "ReadFile", "ReadFileEx"};
  bool reads_files = false;
  for (const std::string& name : imports) {
    std::string_view n = name;
    while (n.starts_with('_')) n.remove_prefix(1);
    if (const auto at = n.find('@'); at != std::string_view::npos) n = n.substr(0, at);
    if (network.contains(n)) return Reads::Network;
    if (files.contains(n)) reads_files = true;
  }
  return reads_files ? Reads::Files : Reads::Neither;
}

}  // namespace geryon::ai
