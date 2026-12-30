#pragma once

#include <QIcon>
#include <QObject>
#include <QString>

#include <functional>
#include <memory>
#include <mutex>
#include <string>

#include "geryon/ai/endpoints.hh"
#include "geryon/ai/keys.hh"
#include "geryon/ai/profile.hh"
#include "geryon/ai/service.hh"
#include "geryon/ui_core/ai_surfaces.hh"

namespace geryon::ui {

class AiWork;
class McpService;
class Workspace;

/// The AI in a workspace: the user's profiles, where keys are kept, and a service for the
/// project that's open. What a window starts asks on the trust card before a project's data goes to
/// a host that isn't trusted; what starts by itself, a script or a name suggested in the
/// background, in a dialog on the windows' thread.
class AiHost : public QObject {
  Q_OBJECT

 public:
  explicit AiHost(Workspace& workspace);
  ~AiHost() override;

  [[nodiscard]] const ai::Profiles& profiles() const { return profiles_; }
  /// Why the profiles file couldn't be read, if it couldn't.
  [[nodiscard]] const QString& profiles_error() const { return error_; }
  /// Saves profiles to ai.toml and takes them up; profiles_changed() follows.
  [[nodiscard]] Result<void> save_profiles(ai::Profiles profiles);
  /// Reads ai.toml again.
  void reload();
  [[nodiscard]] ai::KeyStore& keys() { return *keys_; }
  /// Keys kept elsewhere than the Secret Service (a test's, in memory).
  void use_keys(std::unique_ptr<ai::KeyStore> keys);
  /// The service for the project open now (none: outside any), made again as the profiles or the
  /// project change. Asked for on any thread.
  [[nodiscard]] std::shared_ptr<ai::Service> service();
  /// A service of other profiles (a dialog's, not saved yet), for the same project; its keys
  /// looked up in `keys` where given (a set-up's, not kept yet), which has to outlive it.
  [[nodiscard]] std::shared_ptr<ai::Service> service_for(ai::Profiles profiles, ai::KeyStore* keys = nullptr);
  /// `host` among ai.trusted_hosts in the user's settings: asked about in no project again.
  void trust(const std::string& host);
  /// The name of the program in front, which what's sent is part of: empty with none open.
  [[nodiscard]] QString program_in_front() const;
  [[nodiscard]] const settings::Store& workspace_store() const;
  [[nodiscard]] Workspace& workspace() const { return workspace_; }
  /// Whether the AI's surfaces show: the master switch.
  [[nodiscard]] bool enabled() const;
  /// Every part of the windows that belongs to the AI, each turned off and on with the switch.
  [[nodiscard]] AiSurfaces& surfaces() { return surfaces_; }
  /// The AI's work: actions run, their answers, and proposals waiting for review.
  [[nodiscard]] AiWork& work() { return *work_; }
  /// The window's MCP server.
  [[nodiscard]] McpService& mcp() { return *mcp_; }
  /// How the question about a host that isn't trusted is answered, in place of the dialog (tests).
  void set_confirm(std::function<bool(const ai::Profile&, const std::string&)> confirm);
  /// Where an endpoint's requests go, with the hosts trusted now.
  [[nodiscard]] ai::Reach reach(const std::string& base_url) const;

 Q_SIGNALS:
  void profiles_changed();
  /// The master switch, or one of its toggles, changed. The surfaces have followed it already.
  void enabled_changed(bool enabled);

 private:
  bool confirm(const ai::Profile& profile, const std::string& host);
  /// Under mutex_.
  [[nodiscard]] std::shared_ptr<ai::Service> make_service(ai::Profiles profiles, ai::KeyStore* keys = nullptr);

  Workspace& workspace_;
  AiSurfaces surfaces_;
  ai::Profiles profiles_;
  QString error_;
  std::unique_ptr<ai::KeyStore> keys_;
  std::mutex mutex_;
  std::shared_ptr<ai::Service> service_;  ///< under mutex_: none until asked for, or after a change
  std::function<bool(const ai::Profile&, const std::string&)> confirm_;
  settings::Store::Subscription subscription_;
  AiWork* work_ = nullptr;  ///< a child, made last
  McpService* mcp_ = nullptr;  ///< a child, after the work it hands changes to
};

/// A profile's badge: a padlock for Local, a shield for Trusted, a globe for Remote.
[[nodiscard]] QIcon reach_badge(ai::Reach reach);
/// What the badge means, for its tooltip.
[[nodiscard]] QString reach_words(ai::Reach reach);
/// What's said once a host was refused: nothing went to it.
[[nodiscard]] QString nothing_sent(const std::string& host);

}  // namespace geryon::ui
