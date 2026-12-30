#pragma once

#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/client.hh"
#include "geryon/ai/endpoints.hh"
#include "geryon/ai/keys.hh"
#include "geryon/ai/probe.hh"
#include "geryon/ai/profile.hh"
#include "geryon/settings/store.hh"

namespace geryon::ai {

/// Where the AI is used from: the settings and the project, which say what may reach out.
struct ServiceOptions {
  const settings::Store* store = nullptr;
  settings::Context context;     ///< the project's, for its policy and its audit settings
  std::filesystem::path sidecar;  ///< the project's sidecar: consent and the audit log go in its ai/; empty keeps neither
  KeyStore* keys = nullptr;       ///< where secret: keys are looked up
  /// Asked, once per project, before the first request to a host that isn't trusted: true lets
  /// it, and is kept. None refuses such hosts.
  std::function<bool(const Profile& profile, const std::string& host)> confirm;
};

/// The AI as the application, the command line and scripts use it: clients of the profiles,
/// each checked first (the master switch and the caller's toggle, the project's policy, the host's
/// trust or the project's consent, the key) and audited after.
class Service {
 public:
  Service(Profiles profiles, ServiceOptions options);

  [[nodiscard]] const Profiles& profiles() const { return profiles_; }
  /// A profile by its name, or a role's ("chat", "batch"): none if neither.
  [[nodiscard]] const Profile* profile(std::string_view name_or_role) const;
  /// A client of a profile (by its name or a role's), for `surface`, its requests audited as
  /// `who`'s ("chat", "agent", an MCP client, a script's path). Why not: PermissionDenied for the
  /// switch, the policy or a host refused; NotFound for no such profile or no key.
  [[nodiscard]] Result<std::shared_ptr<Client>> client(Surface surface, std::string_view name_or_role, std::string who);
  /// What a profile's endpoint can do: what was found before (or now, if `fresh` or never), with
  /// the profile's own say over it.
  [[nodiscard]] Result<Capabilities> capabilities(Surface surface, std::string_view name_or_role, bool fresh = false);

  [[nodiscard]] Consent& consent() { return consent_; }
  [[nodiscard]] AuditLog& audit() { return *audit_; }

 private:
  [[nodiscard]] Result<Endpoint> endpoint_of(const Profile& profile, const std::string& who);

  Profiles profiles_;
  ServiceOptions options_;
  Consent consent_;
  std::shared_ptr<AuditLog> audit_;
  std::mutex confirm_mutex_;  ///< one question about a host at a time
};

}  // namespace geryon::ai
