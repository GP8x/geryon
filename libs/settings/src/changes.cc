#include "geryon/settings/changes.hh"

#include <string>

namespace geryon::settings {

namespace {

/// `context` without what's above `scope`.
Context up_to(Scope scope, Context context) {
  if (scope < Scope::Window) context.window.clear();
  if (scope < Scope::Function) context.function.clear();
  if (scope < Scope::Program) context.program.clear();
  if (scope < Scope::Project) context.project.clear();
  return context;
}

}  // namespace

std::string context_id(Scope scope, const Context& context) {
  switch (scope) {
    case Scope::Project: return context.project;
    case Scope::Program: return context.program;
    case Scope::Function: return context.function;
    case Scope::Window: return context.window;
    default: return {};
  }
}

Result<Value> beneath(const Store& store, std::string_view key, Scope scope, const Context& context) {
  const std::unique_ptr<Store> without = store.snapshot();
  // A locked setting's file values don't count: it is what it is without them.
  (void)without->reset(key, scope, context_id(scope, context));
  auto resolved = without->resolve(key, up_to(scope, context));
  if (!resolved) return std::unexpected(resolved.error());
  return std::move(resolved->value);
}

std::vector<Change> changes(const Store& store, Scope scope, const Context& context) {
  const std::string id = context_id(scope, context);
  const auto layer = store.writable_layer(scope, id);
  if (!layer) return {};
  const std::unique_ptr<Store> without = store.snapshot();
  for (const auto& [key, value] : layer->values) (void)without->reset(key, scope, id);
  const Context here = up_to(scope, context);
  std::vector<Change> out;
  for (const auto& [key, value] : layer->values) {
    const Spec* spec = store.registry().find(key);
    if (spec == nullptr || spec->remembered) continue;
    const auto under = without->resolve(key, here);
    const Value& was = under ? under->value : spec->default_value;
    if (was != value) out.push_back({spec, value, was});
  }
  return out;
}

Result<void> set_or_reset(Store& store, std::string_view key, const Value& value, Scope scope, const Context& context) {
  const std::string id = context_id(scope, context);
  const Spec* spec = store.registry().find(key);
  if (spec != nullptr && !store.is_locked(key)) {
    const auto valid = validate(*spec, value);
    const auto under = beneath(store, key, scope, context);
    if (valid && under && *valid == *under) return store.reset(key, scope, id);
  }
  return store.set(key, value, scope, id);
}

}  // namespace geryon::settings
