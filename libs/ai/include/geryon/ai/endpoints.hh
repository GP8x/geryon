#pragma once

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <set>
#include <map>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "geryon/base/error.hh"
#include "geryon/settings/store.hh"

namespace geryon::ai {

/// The host of a URL, with its port where it gives one ("10.0.0.5:8000"), lower-cased.
[[nodiscard]] std::string host_of(std::string_view url);
/// Whether a URL's host is this machine (localhost, 127.0.0.0/8, ::1) or one the user trusts
/// (ai.trusted_hosts, by host or host:port). Every other host is confirmed once per project,
/// private addresses too.
[[nodiscard]] bool trusted(std::string_view url, const settings::StringList& trusted_hosts);

/// Whether a URL's host is on a private network: 10/8, 172.16/12, 192.168/16, 169.254/16,
/// fc00::/7, a name without a dot, or one under .local, .lan, .internal or .home.arpa. Not this
/// machine's (loopback is local). Such a host is still remote until it's trusted.
[[nodiscard]] bool private_address(std::string_view url);

/// Where a URL's requests go: this machine, a host the user trusts (ai.trusted_hosts), or
/// anywhere else, private addresses included. What a profile's badge shows.
enum class Reach : std::uint8_t { Local, Trusted, Remote };
[[nodiscard]] Reach reach(std::string_view url, const settings::StringList& trusted_hosts);

/// The hosts a project's user has said its data may go to: ai/endpoints.json in its sidecar.
class Consent {
 public:
  /// `file` is where it is kept; none keeps it in memory alone (no project).
  explicit Consent(std::filesystem::path file = {});
  [[nodiscard]] bool given(std::string_view host) const;
  [[nodiscard]] Result<void> give(std::string_view host);
  [[nodiscard]] Result<void> withdraw(std::string_view host);
  [[nodiscard]] std::set<std::string> hosts() const;

 private:
  [[nodiscard]] Result<void> save() const;
  std::filesystem::path file_;
  mutable std::mutex mutex_;
  std::set<std::string> hosts_;
};

/// One AI request, as the audit log keeps it.
struct AuditEntry {
  std::string kind;     ///< "chat", "probe", "models", "tokenize" …
  std::string client;   ///< who asked: "chat", "agent", an MCP client's name, a script's path
  std::string profile;
  std::string endpoint;  ///< the host
  std::string model;
  int prompt_tokens = 0;
  int completion_tokens = 0;
  int cached_tokens = 0;
  double ms = 0;
  std::string error;  ///< why it failed, if it did
  nlohmann::json request;   ///< kept with ai.audit.bodies alone
  nlohmann::json response;  ///< likewise
};

/// The audit log: a JSON line for each request, appended, in the project's sidecar
/// (ai/audit.jsonl). From any thread.
class AuditLog {
 public:
  /// None: nothing is kept (no project, or ai.audit.enabled off).
  explicit AuditLog(std::filesystem::path file = {}, bool bodies = false);
  [[nodiscard]] Result<void> add(const AuditEntry& entry);
  [[nodiscard]] const std::filesystem::path& file() const { return file_; }

 private:
  std::filesystem::path file_;
  bool bodies_ = false;
  std::mutex mutex_;
};

/// What the audit log says was asked since a time: requests, and tokens in and out.
struct AuditTotals {
  int requests = 0;
  std::int64_t prompt_tokens = 0;
  std::int64_t completion_tokens = 0;
  /// The same, by the profile each request went to: tokens in, tokens out.
  std::map<std::string, std::pair<std::int64_t, std::int64_t>> by_profile;
  /// By who asked ("ghost names" …): requests, and tokens in and out together.
  std::map<std::string, std::pair<int, std::int64_t>> by_client;
};
/// The log's lines at or after `since` (UTC, as it writes its times: "2026-12-18T00:00:00.000Z"),
/// added up. A log that isn't there is none; a line that isn't one of its own is skipped.
[[nodiscard]] Result<AuditTotals> audit_totals(const std::filesystem::path& file, std::string_view since);

}  // namespace geryon::ai
