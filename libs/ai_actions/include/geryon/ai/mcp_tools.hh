#pragma once

#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/agent.hh"
#include "geryon/base/error.hh"
#include "geryon/mcp/server.hh"

namespace geryon::ai {

/// Geryon's MCP server's offer: the tool registry's tools, each
/// taking a `draft` and a `program`; `submit_changes`, `discard_changes`, `list_drafts` and
/// `list_programs`; the programs and their functions as resources; the AI's actions as prompts.
///
/// A draft is a dry run of one program that the tools' writes go into: a write without one
/// starts one, which its result names; reads with one see the program as the draft has it. A legacy
/// session has a draft of its own, used where a call names none and submitted when the session
/// ends. A submitted draft's changes go where `Hooks::submit` sends them: the window's review queue,
/// or the project's queue in the sidecar with no window open.
class McpTools final : public mcp::Backend {
 public:
  using Clock = std::chrono::steady_clock;

  /// A draft's changes on their way to review.
  struct Submitted {
    std::string draft, program, client, title;
    std::string changes;  ///< the ChangeSet's JSON
  };
  struct Hooks {
    /// The programs a call may name, and the one a call that names none is on.
    std::function<std::vector<std::string>()> programs;
    std::function<std::string()> default_program;
    /// A program's tool host: the scripting runtime's tools on it.
    std::function<Result<std::shared_ptr<ToolHost>>(const std::string& program)> host;
    /// Sends a draft's changes to review: what came of it ("3 proposals wait for review").
    std::function<Result<std::string>(const Submitted&)> submit;
    /// Whether the navigation tools are offered: the window's, attached to.
    bool navigation = false;
    /// What the server is called in its instructions: "the window's" or "headless".
    std::string where = "headless";
  };
  struct Draft {
    std::string id, program, client, title, session;
    int calls = 0, writes = 0;
    Clock::time_point used;
  };

  explicit McpTools(Hooks hooks);
  ~McpTools() override;

  [[nodiscard]] nlohmann::json tools() override;
  [[nodiscard]] Result<nlohmann::json> call_tool(const mcp::CallContext& context, const std::string& name, const nlohmann::json& arguments) override;
  [[nodiscard]] nlohmann::json resources() override;
  [[nodiscard]] nlohmann::json resource_templates() override;
  [[nodiscard]] Result<nlohmann::json> read_resource(const mcp::CallContext& context, const std::string& uri) override;
  [[nodiscard]] nlohmann::json prompts() override;
  [[nodiscard]] Result<nlohmann::json> get_prompt(const mcp::CallContext& context, const std::string& name, const nlohmann::json& arguments) override;
  [[nodiscard]] std::string instructions() override;
  void session_ended(const std::string& session) override;

  [[nodiscard]] std::vector<Draft> drafts() const;
  /// Sends a draft to review now (the user taking it early from the Review panel, or the agent).
  [[nodiscard]] Result<std::string> submit(const std::string& draft, const std::string& title = {});
  /// Drafts not used for `idle` go to review by themselves (ai.mcp.server.draft_idle).
  void submit_idle(Clock::duration idle);
  /// Every draft to review: the server is stopping.
  void submit_all();
  /// Ends the read sessions it opened on a program, which is closing.
  void forget_program(const std::string& program);

 private:
  struct Opened {
    std::shared_ptr<ToolHost> host;
    bool read_session = false;
  };
  [[nodiscard]] Result<nlohmann::json> registry();
  [[nodiscard]] Result<std::shared_ptr<ToolHost>> host_of(const std::string& program);
  [[nodiscard]] Result<nlohmann::json> run(const mcp::CallContext& context, const std::string& name, nlohmann::json arguments, bool as_resource);
  [[nodiscard]] Result<std::string> submit_locked(const std::string& draft, const std::string& title);

  Hooks hooks_;
  mutable std::mutex mutex_;  ///< the drafts and the hosts
  std::mutex calls_;          ///< one call at a time
  std::mutex registry_mutex_;
  nlohmann::json registry_;   ///< the tools as the runtime describes them
  std::map<std::string, Opened> hosts_;          ///< by program
  std::map<std::string, Draft> drafts_;          ///< by id
  std::map<std::string, std::string> sessions_;  ///< a legacy session's own draft
};

}  // namespace geryon::ai
