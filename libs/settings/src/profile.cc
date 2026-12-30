#include "geryon/settings/profile.hh"

#include "geryon/settings/files.hh"

namespace geryon::settings {

namespace {

bool selected(std::string_view key, const std::vector<std::string>& prefixes) {
  if (prefixes.empty()) return true;
  for (const std::string& p : prefixes) {
    if (key == p || (key.starts_with(p) && key.size() > p.size() && key[p.size()] == '.')) return true;
  }
  return false;
}

}  // namespace

std::string export_profile(const Store& store, Scope scope, const std::vector<std::string>& prefixes) {
  Layer out;
  out.scope = scope;
  out.source = "profile";
  if (auto layer = store.writable_layer(scope)) {
    for (const auto& [key, value] : layer->values) {
      // A dialog's last choice is no preference to take elsewhere.
      const Spec* spec = store.registry().find(key);
      if (spec != nullptr && spec->remembered) continue;
      if (selected(key, prefixes)) out.values.emplace(key, value);
    }
  }
  return render_managed(out, store.registry());
}

Result<std::vector<Diagnostic>> import_profile(Store& store, std::string_view toml_text, std::string source, Scope scope,
                                               std::string_view context_id) {
  ParsedLayer parsed = parse_layer(toml_text, source, scope, store.registry(), false);
  std::vector<Diagnostic> skipped = std::move(parsed.diagnostics);  // unknown keys included
  for (const auto& [key, value] : parsed.layer.values) {
    if (auto r = store.set(key, value, scope, context_id); !r) skipped.push_back({source, key, r.error().message});
  }
  return skipped;
}

}  // namespace geryon::settings
