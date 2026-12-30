#include "geryon/settings/registry.hh"

#include <algorithm>

#include "geryon/base/strings.hh"
#include "geryon/settings/sections.hh"

#include <mutex>

namespace geryon::settings {

bool is_valid_key(std::string_view key) {
  const auto parts = split(key, '.');
  if (parts.size() < 2) return false;
  return std::ranges::all_of(parts, [](std::string_view p) {
    return !p.empty() && std::ranges::all_of(p, [](char c) {
      return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
    });
  });
}

namespace {

bool is_table_prefix(std::string_view prefix, std::string_view key) {
  return key.size() > prefix.size() && key.starts_with(prefix) && key[prefix.size()] == '.';
}

}  // namespace

Result<void> Registry::add(Spec spec) {
  std::unique_lock lock(mutex_);
  if (!is_valid_key(spec.key)) {
    return fail(Errc::InvalidArgument, "invalid setting key '" + spec.key + "'");
  }
  if (spec.doc.empty() || spec.category.empty()) {
    return fail(Errc::InvalidArgument, spec.key + ": doc and category are required");
  }
  if (spec.scopes.empty() || spec.scopes.contains(Scope::Default)) {
    return fail(Errc::InvalidArgument, spec.key + ": scopes must be non-empty and exclude Default");
  }
  if (spec.type == Type::Enum && spec.enum_values.empty()) {
    return fail(Errc::InvalidArgument, spec.key + ": enum settings need enum_values");
  }

  auto taken = [&](std::string_view name) {
    return specs_.contains(name) || aliases_.contains(name);
  };
  if (taken(spec.key)) return fail(Errc::InvalidArgument, "duplicate setting key '" + spec.key + "'");
  for (const std::string& alias : spec.aliases) {
    if (!is_valid_key(alias) || taken(alias) || alias == spec.key) {
      return fail(Errc::InvalidArgument, spec.key + ": bad or duplicate alias '" + alias + "'");
    }
  }
  for (const auto& [existing, _] : specs_) {
    if (is_table_prefix(existing, spec.key) || is_table_prefix(spec.key, existing)) {
      return fail(Errc::InvalidArgument,
                  "setting '" + spec.key + "' conflicts with '" + existing +
                      "': a key can't also be a table of other keys");
    }
  }

  auto normalized = validate(spec, spec.default_value);
  if (!normalized) {
    return fail(Errc::InvalidArgument, "default rejected: " + normalized.error().message);
  }
  spec.default_value = std::move(*normalized);
  if (spec.title.empty()) spec.title = mapped_title(spec.key);

  for (const std::string& alias : spec.aliases) aliases_.emplace(alias, spec.key);
  std::string key = spec.key;
  specs_.emplace(std::move(key), std::make_unique<Spec>(std::move(spec)));
  return {};
}

const Spec* Registry::find(std::string_view key_or_alias) const {
  std::shared_lock lock(mutex_);
  if (auto it = specs_.find(key_or_alias); it != specs_.end()) return it->second.get();
  if (auto it = aliases_.find(key_or_alias); it != aliases_.end()) {
    return specs_.find(it->second)->second.get();
  }
  return nullptr;
}

std::vector<const Spec*> Registry::all() const {
  std::shared_lock lock(mutex_);
  std::vector<const Spec*> out;
  out.reserve(specs_.size());
  for (const auto& [_, spec] : specs_) out.push_back(spec.get());
  return out;  // std::map keeps them sorted by key
}

}  // namespace geryon::settings
