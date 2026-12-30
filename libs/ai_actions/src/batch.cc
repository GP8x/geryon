#include "geryon/ai/batch.hh"

#include <algorithm>
#include <cctype>
#include <set>

#include "geryon/analysis/calls.hh"
#include "geryon/base/file.hh"
#include "geryon/base/json_field.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"

namespace geryon::ai {

namespace {

using json = nlohmann::json;

std::string text_of(const json& j, const char* key) { return json_field(j, key, ""); }

json usage_json(const Usage& u) { return {{"prompt_tokens", u.prompt_tokens}, {"completion_tokens", u.completion_tokens}, {"cached_tokens", u.cached_tokens}}; }

Usage usage_of(const json& j) {
  return {json_field(j, "prompt_tokens", 0), json_field(j, "completion_tokens", 0), json_field(j, "cached_tokens", 0)};
}

bool safe_name(const std::string& id) {
  return !id.empty() && id.size() < 200 && std::ranges::all_of(id, [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_'; });
}

std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

}  // namespace

std::string state_name(BatchState::State state) {
  switch (state) {
    case BatchState::State::Running: return "running";
    case BatchState::State::Paused: return "paused";
    case BatchState::State::Stopped: return "stopped";
    case BatchState::State::Done: return "done";
  }
  return "stopped";
}

std::vector<std::string> BatchState::pending() const {
  std::vector<std::string> out;
  for (const std::string& f : functions) {
    if (!done.contains(f)) out.push_back(f);
  }
  return out;
}

int BatchState::failed() const {
  return static_cast<int>(std::ranges::count_if(done, [](const auto& d) { return d.second.failed; }));
}

std::optional<std::string> BatchState::over_budget() const {
  if (max_tokens > 0 && static_cast<std::int64_t>(usage.prompt_tokens) + usage.completion_tokens >= max_tokens) return "the token budget";
  if (max_cost > 0 && cost >= max_cost) return "the cost cap";
  return std::nullopt;
}

json BatchState::to_json() const {
  json results = json::object();
  for (const auto& [entry, d] : done) {
    json one = {{"failed", d.failed}, {"name", d.name}, {"usage", usage_json(d.usage)}};
    if (!d.error.empty()) one["error"] = d.error;
    if (!d.text.empty()) one["text"] = d.text;
    if (!d.items.empty()) one["items"] = d.items;
    if (!d.dropped.empty()) one["dropped"] = d.dropped;
    results[entry] = std::move(one);
  }
  return {{"batch", id},
          {"action", action},
          {"title", title},
          {"program", program},
          {"profile", profile},
          {"model", model},
          {"created", created},
          {"time", time},
          {"functions", functions},
          {"done", std::move(results)},
          {"state", state_name(state)},
          {"why", why},
          {"max_tokens", max_tokens},
          {"max_cost", max_cost},
          {"concurrency", concurrency},
          {"usage", usage_json(usage)},
          {"cost", cost},
          {"review", review},
          {"other_program", other_program},
          {"others", others}};
}

Result<BatchState> BatchState::from_json(const json& j) {
  if (!j.is_object() || !j.contains("batch")) return fail(Errc::Parse, "it isn't a batch");
  BatchState b;
  b.id = text_of(j, "batch");
  b.action = text_of(j, "action");
  b.title = text_of(j, "title");
  b.program = text_of(j, "program");
  b.profile = text_of(j, "profile");
  b.model = text_of(j, "model");
  b.created = text_of(j, "created");
  b.time = text_of(j, "time");
  for (const json& f : json_array(j, "functions")) {
    if (f.is_string()) b.functions.push_back(f.get<std::string>());
  }
  // Kept: items() of a temporary doesn't outlive the loop's start before C++23.
  const json done = json_object(j, "done");
  for (const auto& [entry, d] : done.items()) {
    if (!d.is_object()) continue;
    Done one;
    one.failed = json_field(d, "failed", false);
    one.error = text_of(d, "error");
    one.name = text_of(d, "name");
    one.text = text_of(d, "text");
    one.items = json_array(d, "items");
    for (const json& x : json_array(d, "dropped")) {
      if (x.is_string()) one.dropped.push_back(x.get<std::string>());
    }
    one.usage = usage_of(json_object(d, "usage"));
    b.done[entry] = std::move(one);
  }
  const std::string state = text_of(j, "state");
  b.state = state == "running" ? State::Running : state == "paused" ? State::Paused : state == "done" ? State::Done : State::Stopped;
  b.why = text_of(j, "why");
  b.max_tokens = json_field(j, "max_tokens", std::int64_t{0});
  b.max_cost = json_field(j, "max_cost", 0.0);
  b.concurrency = json_field(j, "concurrency", 0);
  b.usage = usage_of(json_object(j, "usage"));
  b.cost = json_field(j, "cost", -1.0);
  b.review = text_of(j, "review");
  b.other_program = text_of(j, "other_program");
  const json others = json_object(j, "others");
  for (const auto& [entry, other] : others.items()) {
    if (other.is_string()) b.others[entry] = other.get<std::string>();
  }
  return b;
}

std::filesystem::path batches_dir(const std::filesystem::path& sidecar) { return sidecar / "ai" / "batches"; }

Result<void> keep_batch(const std::filesystem::path& sidecar, const BatchState& batch) {
  if (!safe_name(batch.id)) return fail(Errc::InvalidArgument, "a batch's id is letters, digits, - and _");
  return write_file_atomic(batches_dir(sidecar) / (batch.id + ".json"), batch.to_json().dump(1, ' ', false, json::error_handler_t::replace));
}

Result<BatchState> read_batch(const std::filesystem::path& sidecar, const std::string& id) {
  if (!safe_name(id)) return fail(Errc::InvalidArgument, "there's no batch " + id);
  auto text = read_text_file(batches_dir(sidecar) / (id + ".json"));
  if (!text) return fail(Errc::NotFound, "there's no batch " + id + " kept in the project");
  const json j = json::parse(*text, nullptr, false);
  if (j.is_discarded()) return fail(Errc::Parse, "the batch " + id + " can't be read");
  return BatchState::from_json(j);
}

std::vector<BatchState> list_batches(const std::filesystem::path& sidecar) {
  std::vector<BatchState> out;
  std::error_code ec;
  for (const auto& file : std::filesystem::directory_iterator(batches_dir(sidecar), ec)) {
    if (file.path().extension() != ".json") continue;
    auto text = read_text_file(file.path());
    if (!text) continue;
    auto b = BatchState::from_json(json::parse(*text, nullptr, false));
    if (b) out.push_back(std::move(*b));
  }
  std::ranges::sort(out, [](const BatchState& a, const BatchState& b) { return a.created != b.created ? a.created > b.created : a.id > b.id; });
  return out;
}

std::vector<std::string> pick_functions(const listing::ListingModel& model, FunctionSet set, const std::string& filter, std::size_t limit) {
  std::vector<std::string> out;
  const program::SymbolTable& symbols = model.symbols();
  const std::string wanted = lower(filter);
  for (const program::Function& f : model.functions().all()) {
    if (f.external || f.thunked) continue;
    const std::string name = f.symbol != nullptr ? symbols.name(*f.symbol) : std::string();
    if (set == FunctionSet::DefaultNames && f.symbol != nullptr && f.symbol->source != symbols.default_source) continue;
    if (set == FunctionSet::Named && lower(name).find(wanted) == std::string::npos) continue;
    out.push_back(f.entry.str());
    if (limit > 0 && out.size() >= limit) break;
  }
  return out;
}

std::vector<std::string> pick_called(const listing::ListingModel& model, const std::string& entry, std::size_t limit) {
  std::vector<std::string> out;
  std::vector<const program::Function*> met;
  for (const program::Function& f : model.functions().all()) {
    if (f.entry.str() == entry) met.push_back(&f);
  }
  std::set<const program::Function*> seen(met.begin(), met.end());
  const analysis::calls::ListingReader reader(model);
  for (std::size_t i = 0; i < met.size() && out.size() < limit; ++i) {  // it grows as they're met
    const program::Function& f = *met[i];
    if (!f.external && !f.thunked) out.push_back(f.entry.str());
    for (const analysis::calls::Call& call : analysis::calls::callees(reader, f)) {
      if (call.callee != nullptr && !call.callee->external && seen.insert(call.callee).second) met.push_back(call.callee);
    }
  }
  return out;
}

}  // namespace geryon::ai
