#pragma once

#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/base/error.hh"
#include "geryon/mcp/server.hh"

namespace geryon::mcp {

/// An external MCP server the chat and the agent may use, as `mcp.toml` lists it.
struct ServerConfig {
  std::string name;                          ///< letters, digits, - and _: its tools are offered as <name>__<tool>
  bool enabled = false;                      ///< off until the user turns it on
  std::vector<std::string> command;          ///< stdio: the program and its arguments
  std::map<std::string, std::string> env;    ///< stdio: added to the environment; a value may be secret:<name> or env:<NAME>
  std::string cwd;                           ///< stdio: where it runs
  std::string url;                           ///< Streamable HTTP: the MCP endpoint
  std::map<std::string, std::string> headers;  ///< HTTP: sent with each request
  std::string bearer;                        ///< HTTP: a token as secret:<name> or env:<NAME>, sent as Authorization: Bearer
  int timeout = 60;                          ///< seconds a call may take
  std::set<std::string> always;              ///< tools let without asking ("Always for this tool")
};

struct ServersFile {
  std::vector<ServerConfig> servers;
};

/// `mcp.toml` in Geryon's configuration directory, beside `ai.toml`.
[[nodiscard]] std::filesystem::path servers_path();
[[nodiscard]] Result<ServersFile> parse_servers(std::string_view text, std::string_view source);
[[nodiscard]] Result<ServersFile> load_servers(const std::filesystem::path& path = servers_path());
[[nodiscard]] std::string to_toml(const ServersFile& file);
[[nodiscard]] Result<void> save_servers(const ServersFile& file, const std::filesystem::path& path = servers_path());
/// Whether a server's name may be one: what its tools' names start with.
[[nodiscard]] bool valid_server_name(std::string_view name);

/// A connection to an external MCP server, of either era: a `2026-07-28` server is asked
/// statelessly, an older one after `initialize`.
class Client {
 public:
  /// Resolves a `secret:<name>` or `env:<NAME>` reference to its value.
  using Secret = std::function<Result<std::string>(std::string_view reference)>;
  struct Options {
    Implementation self{"geryon", "0"};
    std::chrono::milliseconds probe{5000};  ///< how long stdio waits for server/discover before taking it for a legacy server
    std::function<bool()> canceled = {};    ///< asked while connecting and listing tools: true gives it up (Errc::Canceled)
  };
  [[nodiscard]] static Result<std::unique_ptr<Client>> connect(const ServerConfig& config, const Secret& secret, Options options);
  ~Client();
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;

  /// Its tools, every page of them: MCP Tool objects. Over HTTP, those whose x-mcp-header
  /// annotations break the specification's rules are left out, as it says.
  [[nodiscard]] Result<nlohmann::json> list_tools();
  /// A CallToolResult. Errc::Canceled when `canceled` says so first.
  [[nodiscard]] Result<nlohmann::json> call_tool(const std::string& name, const nlohmann::json& arguments, const std::function<bool()>& canceled = {});
  [[nodiscard]] bool modern() const;
  [[nodiscard]] const std::string& version() const;
  [[nodiscard]] const Implementation& server() const;

  struct Channel;

 private:
  Client() = default;
  [[nodiscard]] Result<nlohmann::json> request(const std::string& method, nlohmann::json params, std::chrono::milliseconds timeout, const std::function<bool()>& canceled);
  std::unique_ptr<Channel> channel_;
  Options options_;
  bool modern_ = false;
  std::string version_;
  Implementation server_;
  std::map<std::string, nlohmann::json> schemas_;  ///< tools' inputSchemas, for HTTP's mirrored headers
  int timeout_ = 60;
};

/// A tool's text, from a CallToolResult: its text content joined, or its structured content.
[[nodiscard]] std::string result_text(const nlohmann::json& call_tool_result);

}  // namespace geryon::mcp
