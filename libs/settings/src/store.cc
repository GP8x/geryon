#include "geryon/settings/store.hh"

#include "geryon/settings/files.hh"

#include <algorithm>
#include <cctype>

#include "geryon/base/log.hh"

namespace geryon::settings {

namespace {

Context context_for(Scope scope, std::string_view id) {
  Context c;
  switch (scope) {
    case Scope::Project: c.project = id; break;
    case Scope::Program: c.program = id; break;
    case Scope::Function: c.function = id; break;
    case Scope::Window: c.window = id; break;
    default: break;
  }
  return c;
}

bool is_contextual(Scope scope) {
  return scope == Scope::Project || scope == Scope::Program || scope == Scope::Function ||
         scope == Scope::Window;
}

/// A Ghidra preference's text as the setting's value: none where it's blank, or doesn't parse.
std::optional<Value> ghidra_value(const Spec& spec, const std::optional<std::string>& text) {
  const auto trimmed = [](std::string_view t) {
    while (!t.empty() && std::isspace(static_cast<unsigned char>(t.front())) != 0) t.remove_prefix(1);
    while (!t.empty() && std::isspace(static_cast<unsigned char>(t.back())) != 0) t.remove_suffix(1);
    return std::string(t);
  };
  if (!text || trimmed(*text).empty()) return std::nullopt;
  if (spec.type == Type::List) {
    StringList items;
    std::string_view rest = *text;
    while (true) {
      const std::size_t at = rest.find(spec.ghidra_separator);
      if (std::string item = trimmed(rest.substr(0, at)); !item.empty()) items.push_back(std::move(item));
      if (at == std::string_view::npos) break;
      rest.remove_prefix(at + 1);
    }
    if (items.empty()) return std::nullopt;
    return Value(std::move(items));
  }
  auto v = parse_text(spec, *text);
  if (!v) return std::nullopt;
  return std::move(*v);
}

}  // namespace

void Store::Subscription::reset() {
  if (store_ != nullptr) {
    store_->unsubscribe(id_);
    store_ = nullptr;
  }
}

Store::Store(const Registry& registry) : registry_(registry) {}

Store::Store(Registry& registry) : registry_(registry), growing_(&registry) {}


void Store::log_missing(std::string_view key) {
  log_error("settings", "read of unregistered setting '{}'", key);
}

Result<Resolved> Store::resolve(std::string_view key, const Context& ctx) const {
  const std::shared_lock lock(mutex_);
  return resolve_locked(key, ctx);
}

Result<Resolved> Store::resolve_locked(std::string_view key, const Context& ctx) const {
  const Spec* spec = registry_.find(key);
  if (spec == nullptr) return fail(Errc::NotFound, "unknown setting '" + std::string(key) + "'");

  Resolved r;
  r.spec = spec;
  r.value = spec->default_value;
  r.locked = locks_.contains(spec->key);

  // Highest precedence first.
  const std::pair<Scope, const std::string*> chain[] = {
      {Scope::Window, &ctx.window},   {Scope::Function, &ctx.function},
      {Scope::Program, &ctx.program}, {Scope::Project, &ctx.project},
  };
  std::vector<ScopeKey> order;
  for (const auto& [scope, id] : chain) {
    if (!id->empty()) order.push_back({scope, *id});
  }
  order.push_back({Scope::User, {}});
  order.push_back({Scope::System, {}});

  bool found = false;
  for (const ScopeKey& sk : order) {
    if (!spec->scopes.contains(sk.scope)) continue;
    if (r.locked && sk.scope != Scope::System) {
      // Ignored because of the lock, but still worth showing.
      if (auto it = layers_.find(sk); it != layers_.end()) {
        for (auto layer = it->second.rbegin(); layer != it->second.rend(); ++layer) {
          if (auto v = layer->values.find(spec->key); v != layer->values.end()) r.overridden.push_back({sk.scope, layer->source, v->second});
        }
      }
      continue;
    }
    auto it = layers_.find(sk);
    if (it == layers_.end()) continue;
    for (auto layer = it->second.rbegin(); layer != it->second.rend(); ++layer) {
      auto v = layer->values.find(spec->key);
      if (v == layer->values.end()) continue;
      if (!found) {
        r.value = v->second;
        r.origin = {sk.scope, layer->source, v->second};
        found = true;
      } else {
        r.overridden.push_back({sk.scope, layer->source, v->second});
      }
    }
  }
  if (!found && !r.locked && !spec->ghidra_preference.empty() && ghidra_lookup_) {
    if (auto v = ghidra_value(*spec, ghidra_lookup_(spec->ghidra_preference))) {
      r.value = *v;
      r.origin = {Scope::Default, ghidra_source_, std::move(*v)};
    }
  }
  return r;
}

std::map<std::string, Value> Store::effective_for(const std::set<std::string>& keys,
                                                  const Context& ctx) const {
  std::map<std::string, Value> out;
  for (const std::string& k : keys) {
    if (auto r = resolve_locked(k, ctx)) out.emplace(k, std::move(r->value));
  }
  return out;
}

void Store::notify(const std::vector<std::string>& changed) {
  if (changed.empty()) return;
  std::vector<std::shared_ptr<Callback>> targets;
  {
    const std::lock_guard lock(callbacks_mutex_);
    for (const auto& [_, cb] : callbacks_) targets.push_back(cb);
  }
  for (const auto& cb : targets) (*cb)(changed);
}

namespace {

std::vector<std::string> diff_keys(const std::map<std::string, Value>& before,
                                   const std::map<std::string, Value>& after) {
  std::vector<std::string> changed;
  for (const auto& [k, v] : after) {
    auto it = before.find(k);
    if (it == before.end() || it->second != v) changed.push_back(k);
  }
  for (const auto& [k, _] : before) {
    if (!after.contains(k)) changed.push_back(k);
  }
  std::ranges::sort(changed);
  changed.erase(std::ranges::unique(changed).begin(), changed.end());
  return changed;
}

}  // namespace

namespace {

/// A scope's own values, its later layers over its earlier ones.
std::map<std::string, Value, std::less<>> own_values(const std::vector<Layer>& layers) {
  std::map<std::string, Value, std::less<>> out;
  for (const Layer& l : layers) {
    for (const auto& [k, v] : l.values) out.insert_or_assign(k, v);
  }
  return out;
}

}  // namespace

void Store::replace_layers(Scope scope, std::string_view context_id, std::vector<Layer> layers) {
  std::vector<std::string> changed;
  std::vector<Write> writes;
  WriteWatcher watcher;
  {
    const std::unique_lock lock(mutex_);
    const ScopeKey sk{scope, is_contextual(scope) ? std::string(context_id) : std::string()};
    std::set<std::string> keys;
    std::map<std::string, Value, std::less<>> was;
    if (auto it = layers_.find(sk); it != layers_.end()) {
      for (const Layer& l : it->second) {
        for (const auto& [k, _] : l.values) keys.insert(k);
      }
      if (write_watcher_) was = own_values(it->second);
    }
    for (Layer& l : layers) {
      l.scope = scope;
      for (const auto& [k, _] : l.values) keys.insert(k);
    }
    const Context ctx = context_for(scope, sk.context);
    const auto before = effective_for(keys, ctx);
    if (layers.empty()) {
      layers_.erase(sk);
    } else {
      layers_[sk] = std::move(layers);
    }
    changed = diff_keys(before, effective_for(keys, ctx));
    if (write_watcher_) {
      watcher = write_watcher_;
      const auto it = layers_.find(sk);
      const auto now = it != layers_.end() ? own_values(it->second) : std::map<std::string, Value, std::less<>>{};
      for (const std::string& k : keys) {
        const auto w = was.find(k);
        const auto n = now.find(k);
        std::optional<Value> before_v = w != was.end() ? std::optional<Value>(w->second) : std::nullopt;
        std::optional<Value> after_v = n != now.end() ? std::optional<Value>(n->second) : std::nullopt;
        if (before_v != after_v) writes.push_back({k, scope, sk.context, std::move(before_v), std::move(after_v), true});
      }
    }
  }
  // The history first, so what hears the change finds it there.
  if (watcher && !writes.empty()) watcher(writes);
  notify(changed);
}

void Store::set_ghidra_preferences(GhidraLookup lookup, std::string source) {
  std::vector<std::string> changed;
  {
    const std::unique_lock lock(mutex_);
    std::set<std::string> affected;
    for (const Spec* spec : registry_.all()) {
      if (!spec->ghidra_preference.empty()) affected.insert(spec->key);
    }
    const auto before = effective_for(affected, {});
    ghidra_lookup_ = std::move(lookup);
    ghidra_source_ = std::move(source);
    changed = diff_keys(before, effective_for(affected, {}));
  }
  notify(changed);
}

void Store::set_locks(std::set<std::string, std::less<>> keys) {
  std::vector<std::string> changed;
  {
    const std::unique_lock lock(mutex_);
    std::set<std::string> affected(keys.begin(), keys.end());
    affected.insert(locks_.begin(), locks_.end());
    const auto before = effective_for(affected, {});
    locks_ = std::move(keys);
    changed = diff_keys(before, effective_for(affected, {}));
  }
  notify(changed);
}

bool Store::is_locked(std::string_view key) const {
  const std::shared_lock lock(mutex_);
  const Spec* spec = registry_.find(key);
  return spec != nullptr && locks_.contains(spec->key);
}

Result<void> Store::mutate(std::string_view key, Scope scope, std::string_view context_id,
                           const Value* value) {
  std::vector<std::string> changed;
  std::optional<Write> write;
  WriteWatcher watcher;
  {
    const std::unique_lock lock(mutex_);
    const Spec* spec = registry_.find(key);
    if (spec == nullptr) return fail(Errc::NotFound, "unknown setting '" + std::string(key) + "'");
    if (scope == Scope::Default) {
      return fail(Errc::InvalidArgument, "defaults can't be changed; pick a scope such as user");
    }
    if (!spec->scopes.contains(scope)) {
      return fail(Errc::InvalidArgument, spec->key + " can't be set at " +
                                             std::string(scope_name(scope)) + " scope");
    }
    if (is_contextual(scope) && context_id.empty()) {
      return fail(Errc::InvalidArgument, std::string(scope_name(scope)) + " scope needs a context");
    }
    if (scope != Scope::System && locks_.contains(spec->key)) {
      return fail(Errc::Locked, spec->key + " is locked by system configuration");
    }

    Value normalized;
    if (value != nullptr) {
      auto v = validate(*spec, *value);
      if (!v) return std::unexpected(v.error());
      normalized = std::move(*v);
    }

    const ScopeKey sk{scope, is_contextual(scope) ? std::string(context_id) : std::string()};
    const Context ctx = context_for(scope, sk.context);
    const std::set<std::string> keys{spec->key};
    const auto before = effective_for(keys, ctx);

    auto& layers = layers_[sk];
    std::optional<Value> was;
    if (write_watcher_) {
      const auto own = own_values(layers);
      if (const auto it = own.find(spec->key); it != own.end()) was = it->second;
    }
    auto writable = std::ranges::find_if(layers, &Layer::writable);
    if (writable == layers.end()) {
      if (value == nullptr) return {};  // nothing to reset
      Layer l;
      l.scope = scope;
      l.writable = true;
      layers.push_back(std::move(l));  // highest precedence within its scope
      writable = std::prev(layers.end());
    }
    if (value != nullptr) {
      writable->values[spec->key] = std::move(normalized);
    } else {
      writable->values.erase(spec->key);
    }
    changed = diff_keys(before, effective_for(keys, ctx));
    if (write_watcher_) {
      const auto own = own_values(layers);
      const auto it = own.find(spec->key);
      std::optional<Value> now = it != own.end() ? std::optional<Value>(it->second) : std::nullopt;
      if (now != was) {
        write = Write{spec->key, scope, sk.context, std::move(was), std::move(now), false};
        watcher = write_watcher_;
      }
    }
  }
  if (watcher && write) watcher({*write});
  notify(changed);
  return {};
}

void Store::watch_writes(WriteWatcher watcher) {
  const std::unique_lock lock(mutex_);
  write_watcher_ = std::move(watcher);
}

Result<void> Store::set(std::string_view key, const Value& value, Scope scope,
                        std::string_view context_id) {
  return mutate(key, scope, context_id, &value);
}

Result<void> Store::reset(std::string_view key, Scope scope, std::string_view context_id) {
  return mutate(key, scope, context_id, nullptr);
}

std::optional<Layer> Store::writable_layer(Scope scope, std::string_view context_id) const {
  const std::shared_lock lock(mutex_);
  const ScopeKey sk{scope, is_contextual(scope) ? std::string(context_id) : std::string()};
  auto it = layers_.find(sk);
  if (it == layers_.end()) return std::nullopt;
  for (const Layer& l : it->second) {
    if (l.writable) return l;
  }
  return std::nullopt;
}

bool Store::has_layers(Scope scope, std::string_view context_id) const {
  const std::shared_lock lock(mutex_);
  return layers_.contains(ScopeKey{scope, is_contextual(scope) ? std::string(context_id) : std::string()});
}

std::unique_ptr<Store> Store::snapshot() const {
  auto copy = std::make_unique<Store>(registry_);
  const std::shared_lock lock(mutex_);
  copy->layers_ = layers_;
  copy->locks_ = locks_;
  copy->ghidra_lookup_ = ghidra_lookup_;
  copy->ghidra_source_ = ghidra_source_;
  return copy;
}

Store::Subscription Store::subscribe(Callback callback) {
  const std::lock_guard lock(callbacks_mutex_);
  const std::uint64_t id = next_callback_++;
  callbacks_.emplace(id, std::make_shared<Callback>(std::move(callback)));
  return Subscription(this, id);
}

void Store::unsubscribe(std::uint64_t id) {
  const std::lock_guard lock(callbacks_mutex_);
  callbacks_.erase(id);
}

Result<void> Store::declare(Spec spec) {
  if (const Spec* had = registry_.find(spec.key)) {
    if (had->type != spec.type) return fail(Errc::InvalidArgument, spec.key + " is declared already, of another type");
    return {};
  }
  if (growing_ == nullptr) return fail(Errc::Unsupported, "these settings can't be added to: " + spec.key);
  const std::string key = spec.key;
  if (auto added = growing_->add(std::move(spec)); !added) return added;
  const Spec* declared = registry_.find(key);
  std::vector<std::string> changed;
  {
    const std::unique_lock lock(mutex_);
    const auto before = effective_for({key}, {});
    // What the files said of it while it wasn't known becomes its value, where it is one.
    for (auto& [scope, layers] : layers_) {
      for (Layer& layer : layers) {
        const auto it = layer.unknown.find(key);
        if (it == layer.unknown.end() || !declared->scopes.contains(layer.scope)) continue;
        const auto raw = value_of_toml(it->second);
        if (!raw) continue;
        auto valid = validate(*declared, *raw);
        if (!valid) continue;
        layer.values[key] = std::move(*valid);
        layer.unknown.erase(it);
      }
    }
    changed = diff_keys(before, effective_for({key}, {}));
  }
  notify(changed);
  return {};
}

}  // namespace geryon::settings
