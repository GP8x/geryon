#include "geryon/ai/probe.hh"

#include <algorithm>
#include <format>

#include "geryon/base/file.hh"
#include "geryon/base/json_field.hh"
#include "geryon/base/paths.hh"

namespace geryon::ai {

namespace {

using nlohmann::json;

[[nodiscard]] std::filesystem::path cache_file() { return paths::user_cache_dir() / "ai-capabilities.json"; }

[[nodiscard]] json read_cache() {
  auto text = read_text_file(cache_file());
  if (!text) return json::object();
  try {
    json j = json::parse(*text);
    return j.is_object() ? j : json::object();
  } catch (const json::exception&) {
    return json::object();
  }
}

/// A model card's context window: vLLM's max_model_len, OpenRouter's context_length.
[[nodiscard]] std::optional<int> window_of(const json& card) {
  for (const char* key : {"max_model_len", "context_length", "context_window"}) {
    if (const auto it = card.find(key); it != card.end() && json_holds<int>(*it)) return it->get<int>();
  }
  return std::nullopt;
}

/// A model card's prices: OpenRouter's "pricing", dollars a token as text, made a million's.
[[nodiscard]] std::optional<Prices> card_prices(const json& card) {
  const auto it = card.find("pricing");
  if (it == card.end() || !it->is_object()) return std::nullopt;
  const auto number = [&](const char* key) -> std::optional<double> {
    const auto v = it->find(key);
    if (v == it->end()) return std::nullopt;
    try {
      const double per_token = v->is_string() ? std::stod(v->get<std::string>()) : v->is_number() ? v->get<double>() : -1;
      if (per_token < 0) return std::nullopt;
      return per_token * 1e6;
    } catch (...) {
      return std::nullopt;
    }
  };
  const auto prompt = number("prompt"), completion = number("completion");
  if (!prompt || !completion) return std::nullopt;
  return Prices{*prompt, *completion, number("input_cache_read")};
}

}  // namespace

std::optional<Prices> prices_of(const Profile& profile) {
  if (profile.prices) return profile.prices;
  if (auto known = cached_capabilities(profile.base_url, profile.model)) return known->prices;
  return std::nullopt;
}

double cost_of(const Usage& usage, const Prices& prices) {
  const double cached = std::min(usage.cached_tokens, usage.prompt_tokens);
  return ((usage.prompt_tokens - cached) * prices.prompt + cached * prices.cached.value_or(prices.prompt) + usage.completion_tokens * prices.completion) / 1e6;
}

std::string cost_text(double dollars) {
  if (dollars <= 0) return "$0";
  if (dollars < 0.0001) return "<$0.0001";
  if (dollars < 1) return std::format("${:.4f}", dollars);
  return std::format("${:.2f}", dollars);
}

json Capabilities::to_json() const {
  json j = {{"models", models}, {"tools", tools}, {"json_schema", json_schema}, {"tokenize", tokenize}, {"reasoning", reasoning}, {"notes", notes}};
  if (context_window) j["context_window"] = *context_window;
  if (prices) j["prices"] = prices->to_json();
  return j;
}

Capabilities Capabilities::from_json(const json& j) {
  Capabilities c;
  if (!j.is_object()) return c;
  // The cache, and a profile's overrides in ai.toml: what's of the wrong kind is as if not said.
  for (const json& m : json_array(j, "models")) {
    if (m.is_string()) c.models.push_back(m.get<std::string>());
  }
  if (const auto w = j.find("context_window"); w != j.end() && json_holds<int>(*w)) c.context_window = w->get<int>();
  c.tools = json_field(j, "tools", false);
  c.json_schema = json_field(j, "json_schema", false);
  c.tokenize = json_field(j, "tokenize", false);
  c.reasoning = json_field(j, "reasoning", false);
  if (const auto p = j.find("prices"); p != j.end()) c.prices = Prices::from_json(*p);
  for (const json& n : json_array(j, "notes")) {
    if (n.is_string()) c.notes.push_back(n.get<std::string>());
  }
  return c;
}

Capabilities Capabilities::with(const json& overrides) const {
  if (!overrides.is_object() || overrides.empty()) return *this;
  json merged = to_json();
  for (const auto& [k, v] : overrides.items()) merged[k] = v;
  return from_json(merged);
}

Result<Capabilities> probe(Client& client) {
  Capabilities found;
  const Endpoint& e = client.endpoint();
  auto models = client.get("/models");
  if (!models) {
    // A key refused, or nothing there: probing can't go on.
    if (models.error().code == Errc::PermissionDenied || models.error().code == Errc::Io) return std::unexpected(models.error());
    found.notes.push_back("/models: " + models.error().message);
  } else {
    for (const json& card : json_array(*models, "data")) {
      const std::string id = json_field(card, "id", "");
      if (id.empty()) continue;
      found.models.push_back(id);
      if (id == e.model) {
        found.context_window = window_of(card);
        found.prices = card_prices(card);
      }
    }
    if (std::ranges::find(found.models, e.model) == found.models.end()) found.notes.push_back("the server doesn't list " + e.model);
  }

  // A tool call, the server choosing: refused where it doesn't parse tool calls.
  ChatRequest tool;
  tool.stream = false;
  tool.max_tokens = 64;
  tool.messages = json::array({{{"role", "user"}, {"content", "Call report_number with n set to 7."}}});
  tool.tools = json::array({{{"type", "function"},
                             {"function",
                              {{"name", "report_number"},
                               {"description", "Reports a number."},
                               {"parameters", {{"type", "object"}, {"properties", {{"n", {{"type", "integer"}}}}}, {"required", {"n"}}}}}}}});
  tool.tool_choice = "auto";
  if (auto r = client.chat_now(std::move(tool))) {
    found.tools = true;
    found.reasoning = found.reasoning || !r->reasoning.empty();
    if (r->tool_calls.empty()) found.notes.push_back("the model answered the tool probe without calling the tool");
  } else if (r.error().code == Errc::PermissionDenied) {
    return std::unexpected(r.error());
  } else {
    found.notes.push_back("tools: " + r.error().message);
  }

  // An answer to a JSON schema.
  ChatRequest schema;
  schema.stream = false;
  schema.max_tokens = 32;
  schema.messages = json::array({{{"role", "user"}, {"content", "Give n = 7 as JSON."}}});
  schema.response_format = {{"type", "json_schema"},
                            {"json_schema",
                             {{"name", "probe"}, {"strict", true}, {"schema", {{"type", "object"}, {"properties", {{"n", {{"type", "integer"}}}}}, {"required", {"n"}}}}}}};
  if (auto r = client.chat_now(std::move(schema))) {
    found.reasoning = found.reasoning || !r->reasoning.empty();
    try {
      const json answer = json::parse(r->content);
      found.json_schema = answer.is_object() && answer.contains("n");
    } catch (const json::exception&) {
    }
    if (!found.json_schema) found.notes.push_back("the answer to a JSON schema didn't keep to it");
  } else {
    found.notes.push_back("json_schema: " + r.error().message);
  }

  // Exact token counts.
  auto counted = client.post("/tokenize", {{"model", e.model}, {"prompt", "probe"}}, true);
  found.tokenize = counted.has_value() && counted->contains("count");
  return found;
}

std::optional<Capabilities> cached_capabilities(const std::string& base_url, const std::string& model) {
  const json cache = read_cache();
  const auto it = cache.find(base_url + "|" + model);
  if (it == cache.end()) return std::nullopt;
  return Capabilities::from_json(*it);
}

Result<void> remember_capabilities(const std::string& base_url, const std::string& model, const Capabilities& found) {
  json cache = read_cache();
  cache[base_url + "|" + model] = found.to_json();
  std::error_code ec;
  std::filesystem::create_directories(cache_file().parent_path(), ec);
  return write_file_atomic(cache_file(), cache.dump(2) + "\n");
}

int estimate_tokens(std::string_view text) {
  // A token is about four bytes of English and fewer of code and hex: three, and a tenth more.
  const auto bytes = static_cast<double>(text.size());
  return static_cast<int>(bytes / 3.0 * 1.1) + 8;
}

}  // namespace geryon::ai
