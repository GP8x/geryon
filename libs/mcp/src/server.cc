#include "geryon/mcp/server.hh"

#include <algorithm>
#include <format>
#include <random>

namespace geryon::mcp {

namespace {

using json = nlohmann::json;

std::string text_of(const json& j, const char* key) {
  const auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>() : std::string();
}

/// A backend's error as JSON-RPC's: what isn't there is the request's fault (unknown tool,
/// resource or prompt, MCP 2026-07-28's -32602), the rest the server's.
json backend_error(const json& id, const Error& error) {
  if (error.code == Errc::NotFound || error.code == Errc::InvalidArgument) return error_response(id, codes::kInvalidParams, error.message);
  return error_response(id, codes::kInternal, error.message);
}

}  // namespace

const std::vector<std::string>& legacy_versions() {
  static const std::vector<std::string> kLegacy = {"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"};
  return kLegacy;
}

std::vector<std::string> supported_versions() {
  std::vector<std::string> out{std::string(kModern)};
  for (const std::string& v : legacy_versions()) out.push_back(v);
  return out;
}

Result<json> Backend::read_resource(const CallContext&, const std::string& uri) { return fail(Errc::NotFound, "there's no resource " + uri); }

Result<json> Backend::get_prompt(const CallContext&, const std::string& name, const json&) { return fail(Errc::NotFound, "there's no prompt " + name); }

json error_response(const json& id, int code, const std::string& message, const json& data) {
  json error = {{"code", code}, {"message", message}};
  if (!data.is_null()) error["data"] = data;
  return {{"jsonrpc", "2.0"}, {"id", id}, {"error", std::move(error)}};
}

bool is_request(const json& message) { return message.is_object() && message.contains("id") && !message["id"].is_null(); }

std::string new_id(std::string_view prefix) {
  std::random_device random;
  std::uniform_int_distribution<std::uint64_t> any;
  return std::format("{}-{:016x}", prefix, any(random));
}

json tool_result(const json& value, bool error) {
  const std::string text = value.is_string() ? value.get<std::string>() : value.dump(-1, ' ', false, json::error_handler_t::replace);
  json out = {{"content", json::array({{{"type", "text"}, {"text", text}}})}, {"isError", error}};
  // Structured as well where it's an object: what every revision since 2025-06-18 takes.
  if (value.is_object() && !error) out["structuredContent"] = value;
  return out;
}

Server::Server(std::shared_ptr<Backend> backend, Implementation info) : backend_(std::move(backend)), info_(std::move(info)) {}

json Server::capabilities() const { return {{"tools", {{"listChanged", false}}}, {"resources", json::object()}, {"prompts", json::object()}}; }

Reply Server::handle(const json& message, Session& session, const std::function<bool()>& given_canceled) const {
  const std::function<bool()> canceled = given_canceled ? given_canceled : [] { return false; };
  if (!message.is_object() || text_of(message, "jsonrpc") != "2.0" || !message.contains("method") || !message["method"].is_string()) {
    // A response from the client, which this server never asked for, is no business of it.
    if (message.is_object() && (message.contains("result") || message.contains("error"))) return {std::nullopt, 202};
    return {error_response(message.is_object() ? message.value("id", json()) : json(), codes::kInvalidRequest, "not a JSON-RPC 2.0 request"), 400};
  }
  const std::string method = message["method"];
  const json params = message.contains("params") && message["params"].is_object() ? message["params"] : json::object();
  if (!is_request(message)) return {std::nullopt, 202};  // notifications: initialized, canceled (the transport's), …
  const json& id = message["id"];
  if (!id.is_string() && !id.is_number_integer()) return {error_response(nullptr, codes::kInvalidRequest, "a request's id is a string or an integer"), 400};

  // A legacy client opens a session (2025-11-25 and before).
  if (method == "initialize") {
    const std::string asked = text_of(params, "protocolVersion");
    const auto& legacy = legacy_versions();
    session.legacy = true;
    session.version = std::ranges::find(legacy, asked) != legacy.end() ? asked : legacy.front();
    if (const auto it = params.find("clientInfo"); it != params.end() && it->is_object()) session.client = text_of(*it, "name");
    json result = {{"protocolVersion", session.version}, {"capabilities", capabilities()}, {"serverInfo", {{"name", info_.name}, {"version", info_.version}}}};
    if (std::string told = backend_->instructions(); !told.empty()) result["instructions"] = std::move(told);
    return {json{{"jsonrpc", "2.0"}, {"id", id}, {"result", std::move(result)}}, 200};
  }

  // A modern request says its version, and the client's capabilities, in its _meta.
  const json meta = params.contains("_meta") && params["_meta"].is_object() ? params["_meta"] : json::object();
  const bool modern = meta.contains(kMetaVersion);
  CallContext context;
  context.canceled = canceled;
  if (modern) {
    const json& version = meta[kMetaVersion];
    if (!version.is_string() || version.get<std::string>() != kModern) {
      return {error_response(id, codes::kUnsupportedVersion, "Unsupported protocol version", {{"supported", supported_versions()}, {"requested", version}}), 400};
    }
    if (!meta.contains(kMetaClientCapabilities) || !meta[kMetaClientCapabilities].is_object()) {
      return {error_response(id, codes::kInvalidParams, "a request's _meta says the client's capabilities (" + std::string(kMetaClientCapabilities) + ")"), 400};
    }
    if (const auto it = meta.find(kMetaClientInfo); it != meta.end() && it->is_object()) context.client = text_of(*it, "name");
  } else if (session.legacy) {
    context.session = session.id;
    context.client = session.client;
  } else if (method != "ping") {
    // Neither: a legacy client that skipped initialize, or a modern one that left out its _meta.
    return {error_response(id, codes::kInvalidParams,
                           "this server speaks MCP " + std::string(kModern) + " (each request's _meta saying its " + kMetaVersion + ") and, after initialize, " +
                               legacy_versions().front() + " and earlier",
                           {{"supported", supported_versions()}}),
            400};
  }

  Result<json> result = json::object();
  if (method == "ping") {
    result = json::object();
  } else if (method == "server/discover") {
    json found = {{"supportedVersions", supported_versions()}, {"capabilities", capabilities()}};
    if (std::string told = backend_->instructions(); !told.empty()) found["instructions"] = std::move(told);
    result = std::move(found);
  } else if (method == "tools/list") {
    result = json{{"tools", backend_->tools()}};
  } else if (method == "tools/call") {
    const std::string name = text_of(params, "name");
    if (name.empty()) return {error_response(id, codes::kInvalidParams, "tools/call names a tool"), 400};
    const json arguments = params.contains("arguments") && params["arguments"].is_object() ? params["arguments"] : json::object();
    result = backend_->call_tool(context, name, arguments);
  } else if (method == "resources/list") {
    result = json{{"resources", backend_->resources()}};
  } else if (method == "resources/templates/list") {
    result = json{{"resourceTemplates", backend_->resource_templates()}};
  } else if (method == "resources/read") {
    const std::string uri = text_of(params, "uri");
    auto contents = backend_->read_resource(context, uri);
    if (contents) result = json{{"contents", std::move(*contents)}};
    else result = std::unexpected(contents.error());
  } else if (method == "prompts/list") {
    result = json{{"prompts", backend_->prompts()}};
  } else if (method == "prompts/get") {
    const json arguments = params.contains("arguments") && params["arguments"].is_object() ? params["arguments"] : json::object();
    result = backend_->get_prompt(context, text_of(params, "name"), arguments);
  } else if (method == "logging/setLevel" || method == "resources/subscribe" || method == "resources/unsubscribe") {
    result = json::object();  // nothing to log, nothing that changes: agreed to
  } else {
    // An unknown method: on HTTP a modern one is 404, which tells it from a server without the endpoint.
    return {error_response(id, codes::kMethodNotFound, "there's no method " + method), modern ? 404 : 200};
  }
  if (!result) return {backend_error(id, result.error()), 200};
  json out = std::move(*result);
  if (modern) {
    out["resultType"] = "complete";
    out["_meta"][kMetaServerInfo] = {{"name", info_.name}, {"version", info_.version}};
  }
  return {json{{"jsonrpc", "2.0"}, {"id", id}, {"result", std::move(out)}}, 200};
}

}  // namespace geryon::mcp
