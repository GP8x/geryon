#include "geryon/ai/profile.hh"

#include <cctype>

#include "geryon/ai/endpoints.hh"

#include <set>
#include <sstream>

#include "geryon/base/file.hh"
#include "geryon/base/paths.hh"
#include "geryon/base/toml.hh"

namespace geryon::ai {

namespace {

using nlohmann::json;

[[nodiscard]] json json_of(const toml::node& node) {
  if (const auto* t = node.as_table()) {
    json out = json::object();
    for (const auto& [k, v] : *t) out[std::string(k.str())] = json_of(v);
    return out;
  }
  if (const auto* a = node.as_array()) {
    json out = json::array();
    for (const toml::node& v : *a) out.push_back(json_of(v));
    return out;
  }
  if (const auto* s = node.as_string()) return s->get();
  if (const auto* i = node.as_integer()) return i->get();
  if (const auto* f = node.as_floating_point()) return f->get();
  if (const auto* b = node.as_boolean()) return b->get();
  std::ostringstream text;  // a date or a time: as TOML writes it
  node.visit([&](const auto& n) { text << n; });
  return text.str();
}

void put(toml::table& table, const std::string& key, const json& value);

[[nodiscard]] toml::array array_of(const json& value) {
  toml::array out;
  for (const json& v : value) {
    if (v.is_object()) {
      toml::table t;
      for (const auto& [k, x] : v.items()) put(t, k, x);
      out.push_back(std::move(t));
    } else if (v.is_array()) {
      out.push_back(array_of(v));
    } else if (v.is_string()) {
      out.push_back(v.get<std::string>());
    } else if (v.is_boolean()) {
      out.push_back(v.get<bool>());
    } else if (v.is_number_integer()) {
      out.push_back(v.get<std::int64_t>());
    } else if (v.is_number()) {
      out.push_back(v.get<double>());
    }
  }
  return out;
}

/// A JSON value into a TOML table (null has no TOML: left out).
void put(toml::table& table, const std::string& key, const json& value) {
  if (value.is_object()) {
    toml::table t;
    for (const auto& [k, v] : value.items()) put(t, k, v);
    table.insert_or_assign(key, std::move(t));
  } else if (value.is_array()) {
    table.insert_or_assign(key, array_of(value));
  } else if (value.is_string()) {
    table.insert_or_assign(key, value.get<std::string>());
  } else if (value.is_boolean()) {
    table.insert_or_assign(key, value.get<bool>());
  } else if (value.is_number_integer()) {
    table.insert_or_assign(key, value.get<std::int64_t>());
  } else if (value.is_number()) {
    table.insert_or_assign(key, value.get<double>());
  }
}

[[nodiscard]] Error bad(std::string_view source, const std::string& what) { return Error{Errc::Parse, std::string(source) + ": " + what}; }

}  // namespace

const Profile* Profiles::find(std::string_view name) const {
  for (const Profile& p : profiles) {
    if (p.name == name) return &p;
  }
  return nullptr;
}

json Prices::to_json() const {
  json j = {{"prompt", prompt}, {"completion", completion}};
  if (cached) j["cached"] = *cached;
  return j;
}

std::optional<Prices> Prices::from_json(const json& j) {
  if (!j.is_object() || !j.contains("prompt") || !j.contains("completion") || !j["prompt"].is_number() || !j["completion"].is_number()) return std::nullopt;
  Prices p{j["prompt"].get<double>(), j["completion"].get<double>(), std::nullopt};
  if (const auto it = j.find("cached"); it != j.end() && it->is_number()) p.cached = it->get<double>();
  if (p.prompt < 0 || p.completion < 0 || (p.cached && *p.cached < 0)) return std::nullopt;
  return p;
}

const Profile* Profiles::for_role(std::string_view role) const {
  if (const auto it = roles.find(std::string(role)); it != roles.end()) {
    if (const Profile* p = find(it->second)) return p;
  }
  return profiles.empty() ? nullptr : &profiles.front();
}

const Profile* Profiles::resolve(std::string_view name_or_role) const {
  if (const Profile* named = find(name_or_role)) return named;
  if (roles.contains(std::string(name_or_role)) || name_or_role == "chat" || name_or_role == "batch" || name_or_role == "embed") return for_role(name_or_role);
  return nullptr;
}

std::string endpoint_url(std::string_view typed) {
  std::string url(typed);
  while (!url.empty() && std::isspace(static_cast<unsigned char>(url.front())) != 0) url.erase(url.begin());
  while (!url.empty() && std::isspace(static_cast<unsigned char>(url.back())) != 0) url.pop_back();
  if (url.empty()) return url;
  if (url.find("://") == std::string::npos) url = "http://" + url;
  while (url.ends_with('/')) url.pop_back();
  const std::size_t host_at = url.find("://") + 3;
  if (url.find('/', host_at) == std::string::npos) url += "/v1";
  return url;
}

std::string profile_name_for(std::string_view base_url, const Profiles& taken) {
  std::string host = host_of(base_url);
  // Without its port; an IPv6 address without its brackets.
  if (host.starts_with('[')) {
    host = host.substr(1, host.find(']') == std::string::npos ? std::string::npos : host.find(']') - 1);
  } else if (const std::size_t colon = host.rfind(':'); colon != std::string::npos) {
    host.resize(colon);
  }
  if (host.empty()) host = "endpoint";
  if (taken.find(host) == nullptr) return host;
  for (int n = 2;; ++n) {
    std::string name = host + "-" + std::to_string(n);
    if (taken.find(name) == nullptr) return name;
  }
}

std::filesystem::path profiles_path() { return paths::user_config_dir() / "ai.toml"; }

Result<Profiles> parse_profiles(std::string_view text, std::string_view source) {
  toml::table root;
  try {
    root = toml::parse(text, source);
  } catch (const toml::parse_error& e) {
    const auto& where = e.source().begin;
    return std::unexpected(bad(source, "line " + std::to_string(where.line) + ", column " + std::to_string(where.column) + ": " + std::string(e.description())));
  }
  Profiles out;
  std::set<std::string> names;
  if (const toml::node* list = root.get("profile")) {
    const toml::array* tables = list->as_array();
    if (tables == nullptr) return std::unexpected(bad(source, "profile is [[profile]] tables"));
    for (const toml::node& node : *tables) {
      const toml::table* t = node.as_table();
      if (t == nullptr) return std::unexpected(bad(source, "profile is [[profile]] tables"));
      Profile p;
      p.name = t->get_as<std::string>("name") != nullptr ? t->get_as<std::string>("name")->get() : std::string();
      p.base_url = t->get_as<std::string>("base_url") != nullptr ? t->get_as<std::string>("base_url")->get() : std::string();
      p.model = t->get_as<std::string>("model") != nullptr ? t->get_as<std::string>("model")->get() : std::string();
      if (p.name.empty() || p.base_url.empty() || p.model.empty()) {
        return std::unexpected(bad(source, "a profile has a name, a base_url and a model" + (p.name.empty() ? std::string() : ": " + p.name + " hasn't")));
      }
      if (!names.insert(p.name).second) return std::unexpected(bad(source, "two profiles are called " + p.name));
      if (const auto* key = t->get_as<std::string>("api_key")) {
        p.api_key = key->get();
        if (!p.api_key.empty() && !p.api_key.starts_with("secret:") && !p.api_key.starts_with("env:")) {
          return std::unexpected(bad(source, p.name + "'s api_key is a key itself: a key isn't kept in a file; give \"secret:<name>\" (the Secret Service) or \"env:<NAME>\""));
        }
      }
      if (const auto* n = t->get_as<std::int64_t>("max_concurrency")) p.max_concurrency = static_cast<int>(std::clamp<std::int64_t>(n->get(), 1, 4096));
      if (const auto* g = t->get_as<bool>("ghost_names")) p.ghost_names = g->get();
      if (const auto* n = t->get_as<std::int64_t>("context_window")) p.context_window = static_cast<int>(n->get());
      if (const toml::node* extra = t->get("extra_body")) {
        if (!extra->is_table()) return std::unexpected(bad(source, p.name + "'s extra_body is a table"));
        p.extra_body = json_of(*extra);
      }
      if (const toml::node* caps = t->get("capabilities")) {
        if (!caps->is_table()) return std::unexpected(bad(source, p.name + "'s capabilities is a table"));
        p.capabilities = json_of(*caps);
      }
      if (const toml::node* prices = t->get("prices")) {
        if (!prices->is_table()) return std::unexpected(bad(source, p.name + "'s prices is a table: prompt, completion and cached, dollars a million tokens"));
        p.prices = Prices::from_json(json_of(*prices));
        if (!p.prices) return std::unexpected(bad(source, p.name + "'s prices have a prompt and a completion, numbers of dollars a million tokens"));
      }
      if (const toml::node* headers = t->get("headers")) {
        const toml::table* h = headers->as_table();
        if (h == nullptr) return std::unexpected(bad(source, p.name + "'s headers is a table of names and values"));
        for (const auto& [k, v] : *h) {
          if (!v.is_string()) return std::unexpected(bad(source, p.name + "'s header " + std::string(k.str()) + " is text"));
          p.headers[std::string(k.str())] = v.as_string()->get();
        }
      }
      out.profiles.push_back(std::move(p));
    }
  }
  if (const toml::node* roles = root.get("roles")) {
    const toml::table* r = roles->as_table();
    if (r == nullptr) return std::unexpected(bad(source, "roles is a table"));
    for (const auto& [k, v] : *r) {
      if (!v.is_string()) return std::unexpected(bad(source, "a role names a profile"));
      const std::string name = v.as_string()->get();
      if (out.find(name) == nullptr) return std::unexpected(bad(source, "the role " + std::string(k.str()) + " names " + name + ", which isn't a profile"));
      out.roles[std::string(k.str())] = name;
    }
  }
  return out;
}

Result<Profiles> load_profiles(const std::filesystem::path& path) {
  auto text = read_text_file(path);
  if (!text) {
    if (text.error().code == Errc::NotFound) return Profiles{};
    return std::unexpected(text.error());
  }
  return parse_profiles(*text, path.string());
}

std::string to_toml(const Profiles& profiles) {
  toml::table root;
  toml::array list;
  for (const Profile& p : profiles.profiles) {
    toml::table t;
    t.insert_or_assign("name", p.name);
    t.insert_or_assign("base_url", p.base_url);
    t.insert_or_assign("model", p.model);
    if (!p.api_key.empty()) t.insert_or_assign("api_key", p.api_key);
    t.insert_or_assign("max_concurrency", static_cast<std::int64_t>(p.max_concurrency));
    if (p.ghost_names) t.insert_or_assign("ghost_names", true);
    if (p.context_window) t.insert_or_assign("context_window", static_cast<std::int64_t>(*p.context_window));
    if (p.extra_body.is_object() && !p.extra_body.empty()) put(t, "extra_body", p.extra_body);
    if (p.capabilities.is_object() && !p.capabilities.empty()) put(t, "capabilities", p.capabilities);
    if (p.prices) put(t, "prices", p.prices->to_json());
    if (!p.headers.empty()) {
      toml::table h;
      for (const auto& [k, v] : p.headers) h.insert_or_assign(k, v);
      t.insert_or_assign("headers", std::move(h));
    }
    list.push_back(std::move(t));
  }
  if (!list.empty()) root.insert_or_assign("profile", std::move(list));
  if (!profiles.roles.empty()) {
    toml::table roles;
    for (const auto& [k, v] : profiles.roles) roles.insert_or_assign(k, v);
    root.insert_or_assign("roles", std::move(roles));
  }
  std::ostringstream out;
  out << "# Geryon's AI profiles. A key is never kept here: api_key names where it is,\n"
         "# \"secret:<name>\" in the Secret Service or \"env:<NAME>\" in the environment.\n\n";
  out << root << "\n";
  return out.str();
}

Result<void> save_profiles(const Profiles& profiles, const std::filesystem::path& path) { return write_file_atomic(path, to_toml(profiles)); }

}  // namespace geryon::ai
