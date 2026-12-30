#pragma once

#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/client.hh"
#include "geryon/ai/profile.hh"
#include "geryon/base/error.hh"

namespace geryon::ai {

/// What an endpoint and its model can do, as probing found it.
struct Capabilities {
  std::vector<std::string> models;    ///< what /models lists
  std::optional<int> context_window;  ///< the model's, where its card says (max_model_len, context_length)
  /// The server parses tool calls itself (tool_choice "auto" works). Without it, tools are
  /// offered through a prompted JSON protocol.
  bool tools = false;
  bool json_schema = false;  ///< it keeps to response_format's json_schema
  bool tokenize = false;     ///< /tokenize counts tokens exactly (vLLM's)
  bool reasoning = false;    ///< answers carry the model's reasoning apart
  std::optional<Prices> prices;  ///< the model's, where its card says (OpenRouter's pricing)
  std::vector<std::string> notes;  ///< what probing met on the way

  [[nodiscard]] nlohmann::json to_json() const;
  [[nodiscard]] static Capabilities from_json(const nlohmann::json& j);
  /// With a profile's own say over what was found: {"tools": false, "context_window": 8192 …}.
  [[nodiscard]] Capabilities with(const nlohmann::json& overrides) const;
};

/// Asks the endpoint: /models, a tool call with tool_choice "auto", an answer to a JSON schema,
/// /tokenize. Two short chats, a few dozen tokens. Fails only where the endpoint can't be reached
/// or refuses the key; what it can't do is a capability it hasn't.
[[nodiscard]] Result<Capabilities> probe(Client& client);

/// What probing found, kept between runs in Geryon's cache directory (ai-capabilities.json), by
/// base URL and model.
[[nodiscard]] std::optional<Capabilities> cached_capabilities(const std::string& base_url, const std::string& model);
[[nodiscard]] Result<void> remember_capabilities(const std::string& base_url, const std::string& model, const Capabilities& found);

/// What a profile's tokens cost: its own prices, else those probing found; none where neither says.
[[nodiscard]] std::optional<Prices> prices_of(const Profile& profile);
/// What usage cost at prices, in dollars.
[[nodiscard]] double cost_of(const Usage& usage, const Prices& prices);
/// A cost as it's shown: "$0.0123", "<$0.0001".
[[nodiscard]] std::string cost_text(double dollars);

/// Tokens in some text, without asking: an over-estimate, with a margin, for budgets.
[[nodiscard]] int estimate_tokens(std::string_view text);

}  // namespace geryon::ai
