#pragma once

#include <atomic>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/agent.hh"
#include "geryon/ai/endpoints.hh"
#include "geryon/base/error.hh"
#include "geryon/mcp/client.hh"

namespace geryon::ai {

/// The tools of the external MCP servers `mcp.toml` enables, for the chat and the agent:
/// offered as `<server>__<tool>`; a tool its server marks read-only runs without asking, as do those
/// the user let always; any other asks first. Every call goes in the audit log.
class ExternalTools {
 public:
  enum class Answer { Once, Always, Deny };
  struct Ask {
    std::string server, tool, description;
    nlohmann::json arguments;
  };
  /// Asks the user, on the run's thread (it may wait for them); `canceled` says the run stopped.
  using Approve = std::function<Answer(const Ask& ask, const std::function<bool()>& canceled)>;
  struct Options {
    mcp::ServersFile servers;
    std::filesystem::path file;  ///< mcp.toml, where an "always" is kept; none keeps it for the session alone
    mcp::Client::Secret secret;
    Approve approve;
    std::shared_ptr<AuditLog> audit;
    std::string client = "chat";  ///< who asked, for the audit log
    mcp::Implementation self{"geryon", "0"};
  };

  explicit ExternalTools(Options options);
  ~ExternalTools();

  /// Connects to the enabled servers not connected yet: why any couldn't be.
  std::vector<std::string> connect();
  /// Their tools, as the registry describes its own (`writes` for those not marked read-only,
  /// offered with Agent alone).
  [[nodiscard]] nlohmann::json tools();
  [[nodiscard]] bool owns(const std::string& name) const;
  /// Calls one, asking first where it must: {"result"} or {"error"}, as a ToolHost's call gives.
  [[nodiscard]] nlohmann::json call(const std::string& name, const nlohmann::json& arguments, const std::function<bool()>& canceled);
  /// Whether there's any server enabled.
  [[nodiscard]] bool any() const;
  /// Whether `file` enables the same servers, set up the same way, whatever tools each lets always.
  [[nodiscard]] bool same_servers(const mcp::ServersFile& file) const;
  /// Takes up the tools each lets always from `file` (one written since, its "always" alone changed).
  void take_always(const mcp::ServersFile& file);

  /// A tool's name as the model is offered it: <server>__<tool>, as OpenAI-style APIs take names.
  [[nodiscard]] static std::string exposed(const std::string& server, const std::string& tool);

 private:
  struct Server {
    mcp::ServerConfig config;
    std::unique_ptr<mcp::Client> client;
    std::string problem;
    nlohmann::json tools = nlohmann::json::array();
  };
  struct Offered {
    std::size_t server;
    std::string tool;
    bool read_only = false;
    std::string description;
  };
  void remember_always(const std::string& server, const std::string& tool);

  Options options_;
  mutable std::mutex mutex_;
  std::vector<Server> servers_;
  std::map<std::string, Offered> offered_;  ///< by exposed name
  bool connected_ = false;
};

/// A ToolHost with the external servers' tools beside another's (the registry's).
class CombinedToolHost final : public ToolHost {
 public:
  CombinedToolHost(std::shared_ptr<ToolHost> inner, std::shared_ptr<ExternalTools> external);
  [[nodiscard]] Result<nlohmann::json> tools() override;
  [[nodiscard]] Result<void> begin(const std::string& session, const std::string& label, bool writes) override;
  [[nodiscard]] Result<nlohmann::json> call(const std::string& session, const std::string& name, const nlohmann::json& arguments) override;
  [[nodiscard]] Result<std::string> end(const std::string& session) override;
  void cancel() override;
  void interrupt() override;

 private:
  std::shared_ptr<ToolHost> inner_;
  std::shared_ptr<ExternalTools> external_;
  std::atomic<bool> stopped_{false}, interrupted_{false};
};

}  // namespace geryon::ai
