#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/base/error.hh"

namespace geryon::mcp {

/// The Model Context Protocol's revisions this speaks: 2026-07-28, stateless, each request
/// carrying its version and capabilities in `_meta`; and the legacy ones, a session opened with
/// `initialize`, newest first.
inline constexpr std::string_view kModern = "2026-07-28";
[[nodiscard]] const std::vector<std::string>& legacy_versions();
/// Every version, the modern first.
[[nodiscard]] std::vector<std::string> supported_versions();

/// JSON-RPC's errors, and the ones MCP defines.
namespace codes {
inline constexpr int kParse = -32700;
inline constexpr int kInvalidRequest = -32600;
inline constexpr int kMethodNotFound = -32601;
inline constexpr int kInvalidParams = -32602;
inline constexpr int kInternal = -32603;
inline constexpr int kHeaderMismatch = -32020;
inline constexpr int kMissingClientCapability = -32021;
inline constexpr int kUnsupportedVersion = -32022;
}  // namespace codes

/// The `_meta` keys of a modern request.
inline constexpr const char* kMetaVersion = "io.modelcontextprotocol/protocolVersion";
inline constexpr const char* kMetaClientInfo = "io.modelcontextprotocol/clientInfo";
inline constexpr const char* kMetaClientCapabilities = "io.modelcontextprotocol/clientCapabilities";
inline constexpr const char* kMetaServerInfo = "io.modelcontextprotocol/serverInfo";

struct Implementation {
  std::string name, version;
};

/// What a request is in: the legacy session it came in (none for a modern request), the client's
/// name as it gives it (for display and the records, never trusted), and whether it was given up.
struct CallContext {
  std::string session;
  std::string client;
  std::function<bool()> canceled = [] { return false; };
};

/// What a server offers: its tools, resources and prompts. Called from the transports' threads,
/// any number at once.
class Backend {
 public:
  virtual ~Backend() = default;
  /// MCP Tool objects: name, description, inputSchema, annotations.
  [[nodiscard]] virtual nlohmann::json tools() = 0;
  /// A CallToolResult ({content, structuredContent, isError}); Errc::NotFound for no such tool.
  [[nodiscard]] virtual Result<nlohmann::json> call_tool(const CallContext& context, const std::string& name, const nlohmann::json& arguments) = 0;
  [[nodiscard]] virtual nlohmann::json resources() { return nlohmann::json::array(); }
  [[nodiscard]] virtual nlohmann::json resource_templates() { return nlohmann::json::array(); }
  /// A ReadResourceResult's contents; Errc::NotFound for no such resource.
  [[nodiscard]] virtual Result<nlohmann::json> read_resource(const CallContext& context, const std::string& uri);
  [[nodiscard]] virtual nlohmann::json prompts() { return nlohmann::json::array(); }
  /// A GetPromptResult ({description, messages}); Errc::NotFound for no such prompt.
  [[nodiscard]] virtual Result<nlohmann::json> get_prompt(const CallContext& context, const std::string& name, const nlohmann::json& arguments);
  [[nodiscard]] virtual std::string instructions() { return {}; }
  /// A session ended: its connection closed, an HTTP DELETE, or it went idle.
  virtual void session_ended(const std::string& session) { (void)session; }
};

/// A connection's state: what a legacy client's `initialize` set up. A modern request needs none.
struct Session {
  std::string id;
  bool legacy = false;  ///< it began with initialize
  std::string version;  ///< the legacy version agreed
  std::string client;
};

/// A message's answer: the response (none for a notification), and the HTTP status it goes with.
struct Reply {
  std::optional<nlohmann::json> message;
  int status = 200;
};

/// The protocol: JSON-RPC messages in, answers out, as both eras want them.
class Server {
 public:
  Server(std::shared_ptr<Backend> backend, Implementation info);
  /// One message. `session` is its connection's; `canceled` says the request was given up.
  [[nodiscard]] Reply handle(const nlohmann::json& message, Session& session, const std::function<bool()>& canceled = {}) const;
  [[nodiscard]] Backend& backend() const { return *backend_; }
  [[nodiscard]] const Implementation& info() const { return info_; }

 private:
  [[nodiscard]] nlohmann::json capabilities() const;
  std::shared_ptr<Backend> backend_;
  Implementation info_;
};

/// A JSON-RPC error response.
[[nodiscard]] nlohmann::json error_response(const nlohmann::json& id, int code, const std::string& message, const nlohmann::json& data = nullptr);
/// Whether a message is a request (it has an id that isn't null).
[[nodiscard]] bool is_request(const nlohmann::json& message);
/// A random id: "<prefix>-<16 hex digits>".
[[nodiscard]] std::string new_id(std::string_view prefix);
/// A CallToolResult of text and, where it isn't text, the value as structured content too.
[[nodiscard]] nlohmann::json tool_result(const nlohmann::json& value, bool error = false);

}  // namespace geryon::mcp
