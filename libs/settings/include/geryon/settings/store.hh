#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/spec.hh"

namespace geryon::settings {

/// One source of values at one scope, e.g. ~/.config/geryon/conf.d/10-fonts.toml.
struct Layer {
  Scope scope = Scope::User;
  std::string source;  ///< file path, or a description such as "environment"
  bool writable = false;  ///< the managed file set() writes to (one per scope and context)
  std::map<std::string, Value, std::less<>> values;  ///< canonical keys, validated
  /// Keys this build doesn't know, kept verbatim (TOML value text) so saving never drops them.
  std::map<std::string, std::string, std::less<>> unknown;
};

/// Which contextual layers apply. Empty ids mean "not in such a context".
struct Context {
  std::string project{};   ///< e.g. the project's .gpr path
  std::string program{};   ///< e.g. project path + program path
  std::string function{};  ///< e.g. program id + entry address
  std::string window{};
};

struct Origin {
  Scope scope = Scope::Default;
  std::string source;
  std::optional<Value> value{};  ///< what this layer sets (none for the registry's default)
};

struct Resolved {
  const Spec* spec = nullptr;
  Value value;
  Origin origin;                  ///< where the effective value came from
  bool locked = false;            ///< locked by system configuration
  std::vector<Origin> overridden; ///< lower-precedence layers that also set it, highest first
};

struct Diagnostic {
  std::string source;
  std::string key;
  std::string message;
};

/// Converts stored values to the C++ type code reads a setting as.
template <>
struct ValueTraits<bool> {
  static bool from(const Value& v) { return std::get<bool>(v); }
};
template <>
struct ValueTraits<std::int64_t> {
  static std::int64_t from(const Value& v) { return std::get<std::int64_t>(v); }
};
template <>
struct ValueTraits<double> {
  static double from(const Value& v) { return std::get<double>(v); }
};
template <>
struct ValueTraits<std::string> {
  static std::string from(const Value& v) { return std::get<std::string>(v); }
};
template <>
struct ValueTraits<StringList> {
  static StringList from(const Value& v) { return std::get<StringList>(v); }
};
template <>
struct ValueTraits<std::chrono::milliseconds> {
  static std::chrono::milliseconds from(const Value& v) {
    return std::chrono::milliseconds(std::get<std::int64_t>(v));
  }
};

/// Effective settings: registry defaults plus every loaded layer. Thread-safe.
class Store {
 public:
  using Callback = std::function<void(const std::vector<std::string>& changed_keys)>;

  /// What a write changed in one scope's own values: set where there was another value or none,
  /// or taken out (none now). `reread` is a scope's layers replaced (its file read again, a
  /// project opened), not one value set.
  struct Write {
    std::string key;
    Scope scope = Scope::User;
    std::string context;
    std::optional<Value> was;
    std::optional<Value> now;
    bool reread = false;
  };
  using WriteWatcher = std::function<void(const std::vector<Write>& writes)>;

  /// Keeps a subscription alive; unsubscribes on destruction.
  class Subscription {
   public:
    Subscription() = default;
    Subscription(Subscription&& other) noexcept
        : store_(std::exchange(other.store_, nullptr)), id_(other.id_) {}
    Subscription& operator=(Subscription&& other) noexcept {
      if (this != &other) {
        reset();
        store_ = std::exchange(other.store_, nullptr);
        id_ = other.id_;
      }
      return *this;
    }
    Subscription(const Subscription&) = delete;
    Subscription& operator=(const Subscription&) = delete;
    ~Subscription() { reset(); }

    void reset();

   private:
    friend class Store;
    Subscription(Store* store, std::uint64_t id) : store_(store), id_(id) {}
    Store* store_ = nullptr;
    std::uint64_t id_ = 0;
  };

  explicit Store(const Registry& registry);
  /// A store that may declare settings of its own later (declare()), into `registry`.
  explicit Store(Registry& registry);
  Store(const Store&) = delete;
  Store& operator=(const Store&) = delete;

  [[nodiscard]] const Registry& registry() const { return registry_; }

  /// Replaces every layer of one scope (and context id, for Project and above), lowest
  /// precedence first. Subscribers hear about keys whose effective value changed.
  void replace_layers(Scope scope, std::string_view context_id, std::vector<Layer> layers);

  /// Keys whose value is fixed by system configuration (the System layers, else the default).
  void set_locks(std::set<std::string, std::less<>> keys);
  [[nodiscard]] bool is_locked(std::string_view key) const;

  [[nodiscard]] Result<Resolved> resolve(std::string_view key, const Context& ctx = {}) const;

  /// Ghidra's preferences, read only: what `lookup` gives for a setting's
  /// ghidra_preference is its value while no layer sets it, its origin the default's scope with
  /// `source` (the file) as where it came from. An empty lookup stops it.
  using GhidraLookup = std::function<std::optional<std::string>(std::string_view name)>;
  void set_ghidra_preferences(GhidraLookup lookup, std::string source);

  /// Effective value of a registered setting. Unregistered keys are a programming error:
  /// they are logged and T{} is returned.
  template <class T>
  [[nodiscard]] T get(const Key<T>& key, const Context& ctx = {}) const {
    auto r = resolve(key.name, ctx);
    if (!r) return report_missing<T>(key.name);
    return ValueTraits<T>::from(r->value);
  }

  /// Sets a value in the writable layer of `scope` (creating one if needed).
  /// Fails if the key is unknown, locked, not allowed at that scope, or invalid.
  [[nodiscard]] Result<void> set(std::string_view key, const Value& value, Scope scope,
                                 std::string_view context_id = {});
  [[nodiscard]] Result<void> reset(std::string_view key, Scope scope,
                                   std::string_view context_id = {});

  /// Declares a setting after the start (a script's), from any thread: it is registered,
  /// and takes the value any loaded layer kept for it while it wasn't known. Declaring one that
  /// is there again is nothing, if it is of the same type. Fails for a store that can't grow.
  [[nodiscard]] Result<void> declare(Spec spec);

  /// Copy of the writable layer for a scope/context, if any (used when saving).
  [[nodiscard]] std::optional<Layer> writable_layer(Scope scope, std::string_view context_id = {}) const;
  /// Whether a scope/context has any layer: whether a function has settings of its own, say.
  [[nodiscard]] bool has_layers(Scope scope, std::string_view context_id = {}) const;
  /// A store of its own with this one's layers, locks and Ghidra preferences as they are now,
  /// and no subscribers: for a thread that reads more scopes than this one has loaded, without
  /// loading them where the application's windows would hear of it.
  [[nodiscard]] std::unique_ptr<Store> snapshot() const;

  [[nodiscard]] Subscription subscribe(Callback callback);

  /// Hears each set and reset, and each replacing of a scope's layers, as what changed in that
  /// scope's own values; after the change and before subscribers hear of it, on the writer's
  /// thread. One watcher; empty stops it.
  void watch_writes(WriteWatcher watcher);

 private:
  struct ScopeKey {
    Scope scope;
    std::string context;
    auto operator<=>(const ScopeKey&) const = default;
  };

  template <class T>
  static T report_missing(std::string_view key);
  static void log_missing(std::string_view key);

  [[nodiscard]] Result<Resolved> resolve_locked(std::string_view key, const Context& ctx) const;
  [[nodiscard]] std::map<std::string, Value> effective_for(const std::set<std::string>& keys,
                                                           const Context& ctx) const;
  void notify(const std::vector<std::string>& changed);
  [[nodiscard]] Result<void> mutate(std::string_view key, Scope scope, std::string_view context_id,
                                    const Value* value);
  void unsubscribe(std::uint64_t id);

  const Registry& registry_;
  Registry* growing_ = nullptr;  ///< the same registry, where this store may add to it
  mutable std::shared_mutex mutex_;
  std::map<ScopeKey, std::vector<Layer>> layers_;
  std::set<std::string, std::less<>> locks_;
  WriteWatcher write_watcher_;
  GhidraLookup ghidra_lookup_;
  std::string ghidra_source_;

  std::mutex callbacks_mutex_;
  std::map<std::uint64_t, std::shared_ptr<Callback>> callbacks_;
  std::uint64_t next_callback_ = 1;
};

template <class T>
T Store::report_missing(std::string_view key) {
  log_missing(key);
  return T{};
}

}  // namespace geryon::settings
