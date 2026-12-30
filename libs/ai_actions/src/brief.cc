#include "geryon/ai/brief.hh"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <map>

#include "action_util.hh"
#include "geryon/ai/context.hh"
#include "geryon/base/file.hh"
#include "geryon/base/json_field.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"

namespace geryon::ai {

using nlohmann::json;

namespace {

std::string shown(program::Address a) { return program::ghidra_address_string(a); }

std::string name_of(const listing::ListingModel& model, const program::Function& f) { return f.symbol != nullptr ? model.symbols().name(*f.symbol) : shown(f.entry); }

bool counts(const program::Function& f) { return !f.external && !f.thunked; }

/// A file's name for a program's path in the project: what a path can't hold, as _.
std::string file_name(std::string program) {
  for (char& c : program) {
    if (!std::isalnum(static_cast<unsigned char>(c)) && c != '.' && c != '-' && c != '_') c = '_';
  }
  while (!program.empty() && program.front() == '_') program.erase(program.begin());
  return program + ".json";
}

json authors_json(const std::vector<SectionAuthor>& authors) {
  json out = json::array();
  for (const SectionAuthor& a : authors) out.push_back({{"hash", a.hash}, {"author", a.author}, {"model", a.model}, {"date", a.date}});
  return out;
}

/// Who wrote each of `text`'s sections, of the authors kept in `from`: a section is known by its
/// hash (the file may have been edited outside), one that isn't has none.
std::vector<SectionAuthor> authors_of(std::string_view text, const json& from) {
  std::vector<SectionAuthor> kept;
  if (from.is_object() && from.contains("authors") && from["authors"].is_array()) {
    for (const json& a : from["authors"]) {
      if (a.is_object()) kept.push_back({json_field(a, "hash", ""), json_field(a, "author", ""), json_field(a, "model", ""), json_field(a, "date", "")});
    }
  }
  std::vector<SectionAuthor> out;
  for (const std::string& section : document_sections(text)) {
    const std::string h = section_hash(section);
    const auto it = std::ranges::find(kept, h, &SectionAuthor::hash);
    out.push_back(it != kept.end() ? *it : SectionAuthor{h, {}, {}, {}});
  }
  return out;
}

}  // namespace

std::vector<program::Address> triage_functions(const listing::ListingModel& model, std::size_t most) {
  std::vector<program::Address> out;
  const auto take = [&](program::Address a) {
    if (out.size() < most && std::ranges::find(out, a) == out.end()) out.push_back(a);
  };
  // main, wherever it is; then the entry points' functions.
  for (const program::Function& f : model.functions().all()) {
    if (counts(f) && name_of(model, f) == "main") take(f.entry);
  }
  for (program::Address a : model.entry_points()) {
    if (const program::Function* f = model.function_at(a); f != nullptr && counts(*f)) take(f->entry);
  }
  // Then those called from most places, then the largest.
  std::vector<const program::Function*> all;
  for (const program::Function& f : model.functions().all()) {
    if (counts(f)) all.push_back(&f);
  }
  std::vector<const program::Function*> called = all;
  std::ranges::stable_sort(called, std::greater<>{}, [&](const program::Function* f) { return model.reference_count(f->entry); });
  for (std::size_t i = 0; i < called.size() && out.size() < most / 2 + 1; ++i) take(called[i]->entry);
  std::ranges::stable_sort(all, std::greater<>{}, [](const program::Function* f) { return listing::ListingModel::body_size(*f); });
  for (const program::Function* f : all) take(f->entry);
  return out;
}

json program_overview(const listing::ListingModel& model, const std::vector<std::pair<const program::Function*, const decomp::DecodedFunction*>>& code) {
  json out;
  out["program"] = program_context(model);
  json entries = json::array();
  for (program::Address a : model.entry_points()) {
    const program::Function* f = model.function_at(a);
    entries.push_back({{"name", f != nullptr ? name_of(model, *f) : shown(a)}, {"address", shown(a)}});
  }
  out["entry_points"] = std::move(entries);
  // Imports, by library.
  std::map<std::string, std::vector<std::string>> by_library;
  for (const auto& [at, f] : model.functions().external_entries()) {
    const auto target = model.external_target(at);
    by_library[target && !target->library.empty() ? target->library : std::string("(unknown)")].push_back(name_of(model, *f));
  }
  json imports = json::array();
  int import_count = 0;
  for (auto& [library, names] : by_library) {
    std::ranges::sort(names);
    std::string joined;
    for (const std::string& n : names) joined += (joined.empty() ? "" : ", ") + n;
    imports.push_back({{"library", library}, {"names", joined}, {"count", names.size()}});
    import_count += static_cast<int>(names.size());
  }
  out["imports"] = std::move(imports);
  // The strings used most.
  struct Used {
    program::Address at;
    std::string value;
    int uses;
  };
  std::vector<Used> strings;
  for (const listing::ListingModel::Place& place : model.places()) {
    if (place.kind == listing::ListingModel::Place::Kind::String) strings.push_back({place.address, place.name, model.reference_count(place.address)});
  }
  std::ranges::stable_sort(strings, std::greater<>{}, &Used::uses);
  json said = json::array();
  for (std::size_t i = 0; i < strings.size() && i < 40; ++i) {
    std::string value = strings[i].value;
    if (value.size() > 120) value = value.substr(0, 120) + "…";
    said.push_back({{"address", shown(strings[i].at)}, {"value", value}, {"uses", strings[i].uses}});
  }
  out["strings"] = std::move(said);
  // The functions: how many, how many unnamed, the largest.
  std::vector<const program::Function*> all;
  int unnamed = 0;
  for (const program::Function& f : model.functions().all()) {
    if (!counts(f)) continue;
    all.push_back(&f);
    if (f.symbol == nullptr || name_of(model, f).starts_with("FUN_")) ++unnamed;
  }
  std::ranges::stable_sort(all, std::greater<>{}, [](const program::Function* f) { return listing::ListingModel::body_size(*f); });
  json largest = json::array();
  for (std::size_t i = 0; i < all.size() && i < 20; ++i) {
    largest.push_back({{"name", name_of(model, *all[i])},
                       {"entry", shown(all[i]->entry)},
                       {"size", listing::ListingModel::body_size(*all[i])},
                       {"callers", model.reference_count(all[i]->entry)}});
  }
  out["functions"] = {{"count", all.size()}, {"unnamed", unnamed}, {"largest", std::move(largest)}};
  out["import_count"] = import_count;
  // The C of those that matter most.
  json c = json::array();
  for (const auto& [f, decoded] : code) {
    if (f == nullptr || decoded == nullptr || decoded->lines.empty()) continue;
    c.push_back({{"name", name_of(model, *f)}, {"entry", shown(f->entry)}, {"c", decomp::c_text(decoded->lines)}});
  }
  out["code"] = std::move(c);
  out["truncated"] = json::array();
  out["truncated_text"] = "";
  return out;
}

Result<json> fit_overview(json overview, int budget, const std::function<Result<int>(const json&)>& measure) {
  const auto fits = [&](const json& o) -> Result<bool> {
    auto n = measure(o);
    if (!n) return std::unexpected(n.error());
    return *n <= budget;
  };
  const auto left_out = [&](const std::string& what) {
    overview["truncated"].push_back(what);
    std::string text;
    for (const json& t : overview["truncated"]) text += (text.empty() ? "" : ", ") + t.get<std::string>();
    overview["truncated_text"] = text;
  };
  auto ok = fits(overview);
  if (!ok) return std::unexpected(ok.error());
  // The C, from the last.
  while (!*ok && !overview["code"].empty()) {
    left_out("the C of " + overview["code"].back()["name"].get<std::string>());
    overview["code"].erase(overview["code"].size() - 1);
    if (ok = fits(overview); !ok) return std::unexpected(ok.error());
  }
  // The strings, the least used first.
  if (!*ok && !overview["strings"].empty()) {
    const std::size_t had = overview["strings"].size();
    while (!*ok && !overview["strings"].empty()) {
      overview["strings"].erase(overview["strings"].size() - 1);
      if (ok = fits(overview); !ok) return std::unexpected(ok.error());
    }
    left_out(std::to_string(had - overview["strings"].size()) + " strings");
  }
  // The largest functions' list.
  if (!*ok && !overview["functions"]["largest"].empty()) {
    overview["functions"]["largest"] = json::array();
    left_out("the largest functions' list");
    if (ok = fits(overview); !ok) return std::unexpected(ok.error());
  }
  if (!*ok) return fail(Errc::InvalidArgument, "the program's overview doesn't fit the prompt's budget of " + std::to_string(budget) + " tokens, even cut down");
  return overview;
}

const ActionSpec& program_triage_action() {
  static const ActionSpec spec = [] {
    using detail::object_schema;
    const json& text = detail::text_schema();
    const json texts = {{"type", "array"}, {"items", text}};
    const json schema = object_schema(
        {{"summary", text},
         {"traits", {{"type", "array"}, {"items", object_schema({{"label", text}, {"kind", {{"type", "string"}, {"enum", {"network", "file", "crypto", "risk", "other"}}}}}, {"label"})}}},
         {"where_to_start", {{"type", "array"}, {"items", object_schema({{"function", text}, {"role", text}}, {"function", "role"})}}},
         {"talks_to", object_schema({{"imports", texts}, {"strings", texts}}, {})},
         {"open_questions", texts},
         {"follow_ups", texts}},
        {"summary"});
    ActionSpec a{"triage", "Triage", "triage", ActionSpec::Answer::Json, false, false, schema};
    a.lenient = true;
    return a;
  }();
  return spec;
}

Result<void> keep_brief(const std::filesystem::path& sidecar, const Brief& brief) {
  const std::filesystem::path file = sidecar / "ai" / "briefs" / file_name(brief.program);
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  json names = json::object();
  for (const auto& [entry, name] : brief.names) names[entry] = name;
  json all = {{"program", brief.program}, {"written", brief.written}, {"profile", brief.profile}, {"model", brief.model},
              {"answer", brief.answer},   {"sources", brief.sources}, {"names", std::move(names)}};
  if (!brief.edited.empty()) {
    all["edited"] = brief.edited;
    all["edited_at"] = brief.edited_at;
    if (!brief.authors.empty()) all["authors"] = authors_json(brief.authors);
  }
  return write_file_atomic(file, all.dump(1, ' ', false, json::error_handler_t::replace));
}

std::optional<Brief> read_brief(const std::filesystem::path& sidecar, const std::string& program) {
  auto text = read_text_file(sidecar / "ai" / "briefs" / file_name(program));
  if (!text) return std::nullopt;
  const json j = json::parse(*text, nullptr, false);
  if (!j.is_object()) return std::nullopt;
  Brief b;
  b.program = json_field(j, "program", "");
  b.written = json_field(j, "written", "");
  b.profile = json_field(j, "profile", "");
  b.model = json_field(j, "model", "");
  if (const auto a = j.find("answer"); a != j.end()) b.answer = *a;
  if (const auto s = j.find("sources"); s != j.end()) b.sources = *s;
  b.edited = json_field(j, "edited", "");
  b.edited_at = json_field(j, "edited_at", "");
  if (!b.edited.empty() && j.contains("authors")) b.authors = authors_of(b.edited, j);
  if (const auto n = j.find("names"); n != j.end() && n->is_object()) {
    for (auto it = n->begin(); it != n->end(); ++it) {
      if (it.value().is_string()) b.names[it.key()] = it.value().get<std::string>();
    }
  }
  return b;
}

int renamed_since(const Brief& brief, const std::map<std::string, std::string>& names_now) {
  int n = 0;
  for (const auto& [entry, name] : brief.names) {
    const auto it = names_now.find(entry);
    if (it == names_now.end() || it->second != name) ++n;
  }
  for (const auto& [entry, name] : names_now) {
    if (!brief.names.contains(entry)) ++n;
  }
  return n;
}

std::map<std::string, std::string> function_names(const listing::ListingModel& model) {
  std::map<std::string, std::string> out;
  for (const program::Function& f : model.functions().all()) {
    if (counts(f)) out[shown(f.entry)] = name_of(model, f);
  }
  return out;
}

std::string brief_markdown(const json& answer, const std::string& program) {
  const auto text = [](const json& j, const char* key) { return j.is_object() && j.contains(key) && j[key].is_string() ? j[key].get<std::string>() : std::string(); };
  const auto list = [](const json& j, const char* key) {
    std::vector<std::string> out;
    if (j.is_object() && j.contains(key) && j[key].is_array()) {
      for (const json& x : j[key]) {
        if (x.is_string()) out.push_back(x.get<std::string>());
      }
    }
    return out;
  };
  std::string out = "# What " + program + " does\n\n" + text(answer, "summary") + "\n";
  if (const auto t = answer.find("traits"); t != answer.end() && t->is_array() && !t->empty()) {
    std::string said;
    for (const json& x : *t) said += (said.empty() ? "" : " · ") + text(x, "label");
    out += "\n" + said + "\n";
  }
  if (const auto w = answer.find("where_to_start"); w != answer.end() && w->is_array() && !w->empty()) {
    out += "\n## Where to start\n\n";
    for (const json& x : *w) out += "- `" + text(x, "function") + "`: " + text(x, "role") + "\n";
  }
  const json talks = answer.contains("talks_to") ? answer["talks_to"] : json::object();
  const std::vector<std::string> imports = list(talks, "imports"), strings = list(talks, "strings");
  if (!imports.empty() || !strings.empty()) {
    out += "\n## What it talks to\n\n";
    if (!imports.empty()) {
      std::string said;
      for (const std::string& i : imports) said += (said.empty() ? "" : ", ") + ("`" + i + "`");
      out += "Imports: " + said + "\n\n";
    }
    if (!strings.empty()) {
      std::string said;
      for (const std::string& s : strings) said += (said.empty() ? "" : ", ") + ("\"" + s + "\"");
      out += "Strings: " + said + "\n";
    }
  }
  if (const std::vector<std::string> open = list(answer, "open_questions"); !open.empty()) {
    out += "\n## Open questions\n\n";
    for (const std::string& q : open) out += "- " + q + "\n";
  }
  while (!out.empty() && out.back() == '\n') out.pop_back();
  return out;
}

std::vector<std::string> document_sections(std::string_view text) {
  std::vector<std::string> out;
  std::string current;
  std::size_t at = 0;
  bool fenced = false;  // a heading-like line in a code block isn't one
  while (at < text.size()) {
    const std::size_t end = text.find('\n', at);
    const std::string_view line = text.substr(at, end == std::string_view::npos ? std::string_view::npos : end - at + 1);
    at = end == std::string_view::npos ? text.size() : end + 1;
    if (line.starts_with("```")) fenced = !fenced;
    if (!fenced && line.starts_with('#')) {
      if (current.find_first_not_of(" \t\r\n") != std::string::npos) out.push_back(current);
      current.clear();
    }
    current += line;
  }
  if (current.find_first_not_of(" \t\r\n") != std::string::npos) out.push_back(current);
  return out;
}

std::string section_hash(std::string_view section) {
  const std::size_t first = section.find_first_not_of(" \t\r\n");
  const std::size_t last = section.find_last_not_of(" \t\r\n");
  const std::string_view kept = first == std::string_view::npos ? std::string_view() : section.substr(first, last - first + 1);
  std::uint64_t h = 1469598103934665603ULL;  // FNV-1a: the same in every build
  for (const char c : kept) {
    h ^= static_cast<unsigned char>(c);
    h *= 1099511628211ULL;
  }
  char hex[17];
  std::snprintf(hex, sizeof hex, "%016llx", static_cast<unsigned long long>(h));
  return hex;
}

std::vector<SectionAuthor> authors_after(std::string_view before, const std::vector<SectionAuthor>& authors, std::string_view after, const SectionAuthor& by) {
  // The sections as they were, by their text: the author each had.
  std::map<std::string, SectionAuthor> was;
  const std::vector<std::string> old_sections = document_sections(before);
  for (std::size_t i = 0; i < old_sections.size(); ++i) {
    SectionAuthor a = i < authors.size() ? authors[i] : SectionAuthor{};
    a.hash = section_hash(old_sections[i]);
    was.emplace(a.hash, std::move(a));
  }
  std::vector<SectionAuthor> out;
  for (const std::string& section : document_sections(after)) {
    const std::string h = section_hash(section);
    if (const auto it = was.find(h); it != was.end()) {
      out.push_back(it->second);
      continue;
    }
    SectionAuthor a = by;
    a.hash = h;
    out.push_back(std::move(a));
  }
  return out;
}

std::string written_text(const Brief& brief) { return brief_markdown(brief.answer, brief.program.substr(brief.program.rfind('/') + 1)); }

std::string brief_text(const Brief& brief) { return brief.edited.empty() ? written_text(brief) : brief.edited; }

std::vector<SectionAuthor> brief_authors(const Brief& brief) {
  const auto day = [](const std::string& when) { return when.substr(0, 10); };
  const std::string written = written_text(brief);
  std::vector<SectionAuthor> ais;
  for (const std::string& section : document_sections(written)) ais.push_back({section_hash(section), "ai", brief.model, day(brief.written)});
  if (brief.edited.empty()) return ais;
  if (!brief.authors.empty()) return brief.authors;
  return authors_after(written, ais, brief.edited, {.author = "you", .date = day(brief.edited_at)});
}

void edit_brief(Brief& brief, std::string text, SectionAuthor by, const std::string& when) {
  if (by.date.empty()) by.date = when.substr(0, 10);
  brief.authors = authors_after(brief_text(brief), brief_authors(brief), text, by);
  brief.edited = std::move(text);
  brief.edited_at = when;
}

Notes read_notes(const std::filesystem::path& sidecar, const std::string& program) {
  Notes out;
  std::string name = file_name(program);
  name = name.substr(0, name.size() - 5);  // without ".json"
  if (auto text = read_text_file(sidecar / "ai" / "notes" / (name + ".md"))) out.text = std::move(*text);
  if (auto state = read_text_file(sidecar / "ai" / "notes" / (name + ".json"))) {
    const json j = json::parse(*state, nullptr, false);
    if (j.is_object() && j.contains("pinned") && j["pinned"].is_boolean()) out.pinned = j["pinned"].get<bool>();
    out.authors = authors_of(out.text, j);
  } else {
    out.authors = authors_of(out.text, {});
  }
  return out;
}

Result<void> keep_notes(const std::filesystem::path& sidecar, const std::string& program, const Notes& notes) {
  std::string name = file_name(program);
  name = name.substr(0, name.size() - 5);
  const std::filesystem::path dir = sidecar / "ai" / "notes";
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec) return fail(Errc::Io, "can't make " + dir.string() + ": " + ec.message());
  if (auto r = write_file_atomic(dir / (name + ".md"), notes.text); !r) return r;
  return write_file_atomic(dir / (name + ".json"), json{{"program", program}, {"pinned", notes.pinned}, {"authors", authors_json(notes.authors)}}.dump());
}

}  // namespace geryon::ai
