#include "geryon/ai/service.hh"

namespace geryon::ai {

namespace {

[[nodiscard]] std::filesystem::path in_sidecar(const std::filesystem::path& sidecar, const char* name) {
  return sidecar.empty() ? std::filesystem::path() : sidecar / "ai" / name;
}

}  // namespace

Service::Service(Profiles profiles, ServiceOptions options)
    : profiles_(std::move(profiles)), options_(std::move(options)), consent_(in_sidecar(options_.sidecar, "endpoints.json")) {
  const bool keep = options_.store != nullptr && options_.store->get(keys::audit_enabled, options_.context);
  const bool bodies = options_.store != nullptr && options_.store->get(keys::audit_bodies, options_.context);
  audit_ = std::make_shared<AuditLog>(keep ? in_sidecar(options_.sidecar, "audit.jsonl") : std::filesystem::path(), bodies);
}

const Profile* Service::profile(std::string_view name_or_role) const { return profiles_.resolve(name_or_role); }

Result<Endpoint> Service::endpoint_of(const Profile& p, const std::string& who) {
  Endpoint e;
  e.base_url = p.base_url;
  e.model = p.model;
  if (!p.api_key.empty()) {
    if (options_.keys == nullptr && p.api_key.starts_with("secret:")) return fail(Errc::NotFound, p.name + "'s key is in the Secret Service, which isn't open here");
    auto key = options_.keys != nullptr ? resolve_key(p.api_key, *options_.keys) : resolve_key(p.api_key, *memory_store());
    if (!key) return fail(key.error().code, p.name + "'s key: " + key.error().message);
    e.api_key = std::move(*key);
  }
  for (const auto& [name, value] : p.headers) e.headers.push_back(name + ": " + value);
  e.extra_body = p.extra_body;
  e.max_concurrency = p.max_concurrency;
  if (const settings::Store* s = options_.store) {
    e.connect_timeout = s->get(keys::connect_timeout);
    e.idle_timeout = s->get(keys::idle_timeout);
    e.max_attempts = static_cast<int>(s->get(keys::max_attempts));
    e.backoff = s->get(keys::backoff);
  }
  // Every chat, in the audit log.
  e.on_finished = [audit = audit_, profile = p.name, host = host_of(p.base_url), model = p.model, who](std::string_view body, const Result<ChatResult>& outcome,
                                                                                                         std::chrono::milliseconds took) {
    AuditEntry entry;
    entry.kind = "chat";
    entry.client = who;
    entry.profile = profile;
    entry.endpoint = host;
    entry.model = model;
    entry.ms = static_cast<double>(took.count());
    if (outcome) {
      entry.prompt_tokens = outcome->usage.prompt_tokens;
      entry.completion_tokens = outcome->usage.completion_tokens;
      entry.cached_tokens = outcome->usage.cached_tokens;
      entry.response = {{"content", outcome->content}, {"reasoning", outcome->reasoning}, {"finish_reason", outcome->finish_reason}};
    } else {
      entry.error = outcome.error().to_string();
    }
    try {
      entry.request = nlohmann::json::parse(body);
    } catch (const nlohmann::json::exception&) {
    }
    (void)audit->add(entry);
  };
  return e;
}

Result<std::shared_ptr<Client>> Service::client(Surface surface, std::string_view name_or_role, std::string who) {
  if (options_.store != nullptr) {
    if (auto ok = allowed(*options_.store, surface); !ok) return std::unexpected(ok.error());
  }
  const Profile* p = profile(name_or_role);
  if (p == nullptr) {
    return fail(Errc::NotFound, profiles_.profiles.empty() ? std::string("no AI profile is set up (ai.toml)") : "no AI profile or role called " + std::string(name_or_role));
  }
  if (options_.store != nullptr) {
    if (auto ok = profile_allowed(effective_policy(*options_.store, options_.context), p->name); !ok) return std::unexpected(ok.error());
  }
  // A host that isn't trusted: the project's consent, asked for once.
  const settings::StringList trusted_list = options_.store != nullptr ? options_.store->get(keys::trusted_hosts) : settings::StringList{};
  if (!trusted(p->base_url, trusted_list)) {
    const std::string host = host_of(p->base_url);
    std::lock_guard lock(confirm_mutex_);
    if (!consent_.given(host)) {
      if (!options_.confirm || !options_.confirm(*p, host)) {
        return fail(Errc::PermissionDenied, "sending this project's data to " + host + " wasn't allowed");
      }
      if (auto kept = consent_.give(host); !kept) return std::unexpected(kept.error());
    }
  }
  auto e = endpoint_of(*p, who);
  if (!e) return std::unexpected(e.error());
  return std::make_shared<Client>(std::move(*e));
}

Result<Capabilities> Service::capabilities(Surface surface, std::string_view name_or_role, bool fresh) {
  const Profile* p = profile(name_or_role);
  if (p == nullptr) return fail(Errc::NotFound, "no AI profile or role called " + std::string(name_or_role));
  if (!fresh) {
    if (auto known = cached_capabilities(p->base_url, p->model)) return known->with(p->capabilities);
  }
  auto c = client(surface, p->name, "probe");
  if (!c) return std::unexpected(c.error());
  auto found = probe(**c);
  if (!found) return std::unexpected(found.error());
  (void)remember_capabilities(p->base_url, p->model, *found);
  return found->with(p->capabilities);
}

}  // namespace geryon::ai
