#include "config_cmd.hh"

#include <algorithm>
#include <cstdio>
#include <format>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/settings/reference.hh"
#include "geryon/settings/sections.hh"

namespace geryon::cli {

namespace {

nlohmann::json to_json(const settings::Value& v) {
  return std::visit([](const auto& x) { return nlohmann::json(x); }, v);
}

std::string origin_text(const settings::Origin& o) {
  if (o.scope == settings::Scope::Default) return o.source.empty() ? "default" : std::format("default ({})", o.source);
  return std::format("{} ({})", settings::scope_name(o.scope), o.source.empty() ? "unsaved" : o.source);
}

void print_diagnostics(const std::vector<settings::Diagnostic>& diags) {
  for (const auto& d : diags) {
    std::fprintf(stderr, "warning: %s: %s%s%s\n", d.source.c_str(), d.key.c_str(),
                 d.key.empty() ? "" : ": ", d.message.c_str());
  }
}

/// One line of `config get`'s stack: a layer that sets the key, or the default.
struct StackLine {
  std::string scope;
  settings::Value value;
  std::string file;
  bool in_effect = false;
};

/// The layers that set the key, highest first, then the default (Ghidra's preference where that
/// is what's in effect).
std::vector<StackLine> layers_of(const settings::Resolved& r) {
  std::vector<StackLine> out;
  const bool from_default = r.origin.scope == settings::Scope::Default;
  if (!from_default) out.push_back({std::string(settings::scope_name(r.origin.scope)), r.origin.value.value_or(r.value), r.origin.source, true});
  for (const settings::Origin& o : r.overridden) {
    out.push_back({std::string(settings::scope_name(o.scope)), o.value.value_or(r.spec->default_value), o.source, false});
  }
  if (from_default && !r.origin.source.empty()) {
    out.push_back({"default", r.value, "Ghidra: " + r.origin.source, true});
  } else {
    out.push_back({"default", r.spec->default_value, {}, from_default});
  }
  return out;
}

/// Where the settings window shows it: "Appearance ▸ Look ▸ Code font".
std::string place_text(const settings::Spec& spec) {
  const settings::Place place = settings::place(spec);
  return std::format("{} ▸ {} ▸ {}", place.section->title, place.page->title, place.group);
}

int fail_with(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

std::optional<settings::Scope> writable_scope(const std::string& name, const settings::StandardDirs& dirs,
                                              std::filesystem::path& dir_out) {
  const auto scope = settings::parse_scope(name);
  if (scope == settings::Scope::User) {
    dir_out = dirs.user;
  } else if (scope == settings::Scope::System) {
    dir_out = dirs.system;
  } else {
    std::fprintf(stderr,
                 "error: geryon-cli can change the user and system scopes; project and narrower "
                 "scopes arrive with projects\n");
    return std::nullopt;
  }
  return scope;
}

}  // namespace

int run_config(settings::Store& store, const settings::StandardDirs& dirs,
               const std::vector<settings::Diagnostic>& diags, const ConfigArgs& args) {
  const settings::Registry& reg = store.registry();

  if (args.action == "reference") {
    std::fputs(settings::render_reference_markdown(reg).c_str(), stdout);
    return 0;
  }

  if (args.action == "paths") {
    std::printf("system: %s\nuser:   %s\n", dirs.system.c_str(), dirs.user.c_str());
    std::printf("Each directory holds %.*s (written by Geryon) and %.*s/*.toml (yours).\n",
                static_cast<int>(settings::kManagedFileName.size()), settings::kManagedFileName.data(),
                static_cast<int>(settings::kFragmentDirName.size()), settings::kFragmentDirName.data());
    print_diagnostics(diags);
    return 0;
  }

  print_diagnostics(diags);

  if (args.action == "list") {
    nlohmann::ordered_json out = nlohmann::ordered_json::object();
    for (const settings::Spec* spec : reg.all()) {
      auto r = store.resolve(spec->key);
      if (!r) return fail_with(r.error());
      if (!args.all && r->origin.scope == settings::Scope::Default && !r->locked) continue;
      if (args.json) {
        out[spec->key] = {{"value", to_json(r->value)}, {"origin", origin_text(r->origin)},
                          {"locked", r->locked}};
      } else {
        std::printf("%s = %s  # %s%s\n", spec->key.c_str(),
                    settings::format_display(*spec, r->value).c_str(), origin_text(r->origin).c_str(),
                    r->locked ? ", locked" : "");
      }
    }
    if (args.json) std::puts(out.dump(2).c_str());
    return 0;
  }

  if (args.action == "get") {
    auto r = store.resolve(args.key);
    if (!r) return fail_with(r.error());
    const settings::Spec& spec = *r->spec;
    if (args.json) {
      nlohmann::ordered_json out = {
          {"key", spec.key},
          {"title", settings::title(spec)},
          {"place", place_text(spec)},
          {"value", to_json(r->value)},
          {"type", std::string(settings::type_name(spec.type))},
          {"default", to_json(spec.default_value)},
          {"origin", origin_text(r->origin)},
          {"locked", r->locked},
          {"doc", spec.doc},
      };
      for (const auto& o : r->overridden) out["overridden"].push_back(origin_text(o));
      for (const StackLine& l : layers_of(*r)) {
        out["layers"].push_back({{"scope", l.scope}, {"value", to_json(l.value)}, {"file", l.file}, {"in_effect", l.in_effect}});
      }
      std::puts(out.dump(2).c_str());
      return 0;
    }
    std::printf("%s = %s\n", spec.key.c_str(), settings::format_display(spec, r->value).c_str());
    std::printf("  %s (%s)\n", settings::title(spec).c_str(), place_text(spec).c_str());
    std::printf("  %s\n", spec.doc.c_str());
    std::printf("  type: %s\n", std::string(settings::type_name(spec.type)).c_str());
    // Each layer that sets it, highest first, then the default: as the window's "where it comes
    // from" shows them.
    const std::vector<StackLine> layers = layers_of(*r);
    std::size_t scope_w = 0;
    std::size_t value_w = 0;
    std::vector<std::string> values;
    for (const StackLine& l : layers) {
      values.push_back(settings::format_display(spec, l.value));
      scope_w = std::max(scope_w, l.scope.size());
      value_w = std::max(value_w, values.back().size());
    }
    const std::string winner(settings::scope_name(r->origin.scope));
    for (std::size_t i = 0; i < layers.size(); ++i) {
      const StackLine& l = layers[i];
      std::string state = l.in_effect ? (r->locked ? "in effect, locked" : "in effect") : r->locked ? "ignored: locked" : "under " + winner;
      if (!l.in_effect && l.scope == "default") state.clear();
      std::string line = std::format("  {:<{}}  {:<{}}", l.scope, scope_w, values[i], value_w);
      if (!state.empty() || !l.file.empty()) line += std::format("  {:<17}", state);
      if (!l.file.empty()) line += "  " + l.file;
      while (!line.empty() && line.back() == ' ') line.pop_back();
      std::printf("%s\n", line.c_str());
    }
    return 0;
  }

  if (args.action == "set" || args.action == "reset") {
    std::filesystem::path dir;
    const auto scope = writable_scope(args.scope, dirs, dir);
    if (!scope) return 2;
    const settings::Spec* spec = reg.find(args.key);
    if (spec == nullptr) return fail_with(Error{Errc::NotFound, "unknown setting '" + args.key + "'"});
    Result<void> changed;
    if (args.action == "set") {
      auto value = settings::parse_text(*spec, args.value);
      if (!value) return fail_with(value.error());
      changed = store.set(spec->key, *value, *scope);
    } else {
      changed = store.reset(spec->key, *scope);
    }
    if (!changed) return fail_with(changed.error());
    if (auto saved = settings::save_scope(store, *scope, dir); !saved) return fail_with(saved.error());
    auto r = store.resolve(spec->key);
    std::printf("%s = %s  # %s\n", spec->key.c_str(),
                settings::format_display(*spec, r->value).c_str(), origin_text(r->origin).c_str());
    return 0;
  }

  std::fprintf(stderr, "error: unknown config action '%s'\n", args.action.c_str());
  return 2;
}

}  // namespace geryon::cli
