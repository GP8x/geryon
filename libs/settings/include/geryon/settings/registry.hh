#pragma once

#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/spec.hh"

namespace geryon::settings {

/// All declared settings. Modules register theirs explicitly at start-up
/// (e.g. ghidra_env::register_settings), never through static initializers. Scripts declare
/// theirs later, from any thread: the registry grows while it is read, and a spec it
/// gave out stays where it is.
class Registry {
 public:
  Registry() = default;
  /// Moved, it takes the specs with it: what a store was given of them stays where it is.
  Registry(Registry&& other) noexcept {
    std::unique_lock lock(other.mutex_);
    specs_ = std::move(other.specs_);
    aliases_ = std::move(other.aliases_);
  }
  Registry& operator=(Registry&& other) noexcept {
    if (this != &other) {
      std::scoped_lock lock(mutex_, other.mutex_);
      specs_ = std::move(other.specs_);
      aliases_ = std::move(other.aliases_);
    }
    return *this;
  }
  Registry(const Registry&) = delete;
  Registry& operator=(const Registry&) = delete;

  /// Fails on a malformed key, a duplicate key or alias, a key that is also another key's
  /// table prefix (TOML can't represent both), a missing doc or category, or a default
  /// that doesn't validate.
  [[nodiscard]] Result<void> add(Spec spec);

  /// Looks up a key or one of its aliases.
  [[nodiscard]] const Spec* find(std::string_view key_or_alias) const;

  /// All specs, sorted by key.
  [[nodiscard]] std::vector<const Spec*> all() const;
  [[nodiscard]] std::size_t size() const {
    std::shared_lock lock(mutex_);
    return specs_.size();
  }

 private:
  mutable std::shared_mutex mutex_;
  std::map<std::string, std::unique_ptr<Spec>, std::less<>> specs_;
  std::map<std::string, std::string, std::less<>> aliases_;  // alias -> key
};

/// True for dotted lowercase keys with at least two segments of [a-z0-9_].
[[nodiscard]] bool is_valid_key(std::string_view key);

}  // namespace geryon::settings
