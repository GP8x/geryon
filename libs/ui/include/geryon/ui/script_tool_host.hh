#pragma once

#ifdef GERYON_SCRIPTING

#include <QPointer>

#include <atomic>
#include <memory>
#include <mutex>
#include <string>

#include <nlohmann/json.hpp>

#include "geryon/ai/agent.hh"
#include "geryon/script/runtime.hh"

namespace geryon::ui {

class AiWork;

/// The @gy.tool functions, through the process's interpreter, on a program open in the
/// window: what they read is it as it is, what they write goes into a dry run of it. The
/// chat's turns and the MCP server's calls go through one each. Each call has a run of its
/// own, so interrupting one leaves the next alone.
class ScriptToolHost final : public ai::ToolHost {
 public:
  /// `navigation`: "act" asks `work` to do a navigation tool's action, on its thread;
  /// "suggest" says it was shown as a button; "off" leaves the navigation tools out.
  ScriptToolHost(script::Runtime& runtime, std::shared_ptr<script::SharedProgram> program, std::string label, QPointer<AiWork> work, std::string navigation);
  [[nodiscard]] Result<nlohmann::json> tools() override;
  [[nodiscard]] Result<void> begin(const std::string& session, const std::string& label, bool writes) override;
  [[nodiscard]] Result<nlohmann::json> call(const std::string& session, const std::string& name, const nlohmann::json& arguments) override;
  [[nodiscard]] Result<std::string> end(const std::string& session) override;
  void cancel() override;
  void interrupt() override;

 private:
  /// On the call's thread, without Python's lock: the window does it on its own.
  std::string navigate(std::string_view payload);
  [[nodiscard]] bool given_up() const;

  script::Runtime& runtime_;
  QPointer<AiWork> work_;
  std::string navigation_;
  script::RunContext context_;
  mutable std::mutex mutex_;
  bool stopped_ = false;                    ///< the run was stopped: no more calls
  script::RunControl* current_ = nullptr;  ///< the call under way's
};

}  // namespace geryon::ui

#endif
