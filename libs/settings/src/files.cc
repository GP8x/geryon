#include "geryon/settings/files.hh"

#include <algorithm>
#include <format>
#include <iterator>
#include <map>
#include <sstream>

#include "geryon/base/toml.hh"

#include "geryon/base/file.hh"
#include "geryon/base/paths.hh"
#include "geryon/base/strings.hh"
#include "toml_util.hh"

namespace geryon::settings {

namespace fs = std::filesystem;

namespace {

constexpr std::string_view kLockedKey = "locked";

/// Converts a TOML node to a stored value, if it has a representable shape.
std::optional<Value> to_value(const toml::node& node) {
  if (const auto* b = node.as_boolean()) return Value{b->get()};
  if (const auto* i = node.as_integer()) return Value{static_cast<std::int64_t>(i->get())};
  if (const auto* d = node.as_floating_point()) return Value{d->get()};
  if (const auto* s = node.as_string()) return Value{s->get()};
  if (const auto* a = node.as_array()) {
    StringList list;
    for (const toml::node& el : *a) {
      const auto* s = el.as_string();
      if (s == nullptr) return std::nullopt;
      list.push_back(s->get());
    }
    return Value{std::move(list)};
  }
  return std::nullopt;
}

/// Validation messages start with "<key>: "; diagnostics carry the key separately.
std::string without_key_prefix(const std::string& message, const std::string& key) {
  const std::string prefix = key + ": ";
  return message.starts_with(prefix) ? message.substr(prefix.size()) : message;
}

/// TOML value text for the managed file. Durations are written with their unit ("1500ms")
/// so hand-editing stays obvious; everything else uses its plain literal.
std::string managed_literal(const Spec* spec, const Value& value) {
  if (spec != nullptr && spec->type == Type::Duration) {
    return detail::toml_quote(format_display(*spec, value));
  }
  return detail::toml_literal(value);
}

std::string node_text(const toml::node& node) {
  std::ostringstream os;
  node.visit([&](const auto& n) { os << n; });
  return os.str();
}

void flatten(const toml::table& table, const std::string& prefix,
             std::vector<std::pair<std::string, const toml::node*>>& out) {
  for (const auto& [k, node] : table) {
    std::string key = prefix.empty() ? std::string(k.str()) : prefix + "." + std::string(k.str());
    if (const auto* sub = node.as_table()) {
      flatten(*sub, key, out);
    } else {
      out.emplace_back(std::move(key), &node);
    }
  }
}

}  // namespace

ParsedLayer parse_layer(std::string_view toml_text, std::string source, Scope scope,
                        const Registry& registry, bool allow_locks) {
  ParsedLayer out;
  out.layer.scope = scope;
  out.layer.source = source;

  toml::table root;
  try {
    root = toml::parse(toml_text, std::string_view(source));
  } catch (const toml::parse_error& e) {
    const auto& where = e.source().begin;
    out.diagnostics.push_back({source, {},
                               std::format("line {}, column {}: {}", where.line, where.column,
                                           e.description())});
    return out;
  }

  if (const toml::node* locked = root.get(kLockedKey)) {
    if (!allow_locks) {
      out.diagnostics.push_back({source, std::string(kLockedKey),
                                 "'locked' is only allowed in system configuration; ignored"});
    } else if (const auto* arr = locked->as_array()) {
      for (const toml::node& el : *arr) {
        const auto* s = el.as_string();
        const Spec* spec = s ? registry.find(s->get()) : nullptr;
        if (spec == nullptr) {
          out.diagnostics.push_back({source, std::string(kLockedKey),
                                     "locked entry is not a known setting: " +
                                         (s ? s->get() : node_text(el))});
        } else {
          out.locks.insert(spec->key);
        }
      }
    } else {
      out.diagnostics.push_back({source, std::string(kLockedKey), "'locked' must be an array of keys"});
    }
    root.erase(kLockedKey);
  }

  std::vector<std::pair<std::string, const toml::node*>> leaves;
  flatten(root, {}, leaves);
  for (const auto& [key, node] : leaves) {
    const Spec* spec = registry.find(key);
    if (spec == nullptr) {
      out.layer.unknown.emplace(key, node_text(*node));
      out.diagnostics.push_back({source, key, "not a setting this version knows; kept as is"});
      continue;
    }
    if (spec->key != key) {
      out.diagnostics.push_back({source, key, "renamed to " + spec->key});
    }
    if (!spec->scopes.contains(scope)) {
      out.diagnostics.push_back({source, spec->key,
                                 "can't be set at " + std::string(scope_name(scope)) + " scope; ignored"});
      continue;
    }
    auto raw = to_value(*node);
    if (!raw) {
      out.diagnostics.push_back({source, spec->key, "unsupported value " + node_text(*node) + "; ignored"});
      continue;
    }
    auto v = validate(*spec, *raw);
    if (!v) {
      out.diagnostics.push_back({source, spec->key, without_key_prefix(v.error().message, spec->key) + "; ignored"});
      continue;
    }
    out.layer.values[spec->key] = std::move(*v);
  }
  return out;
}

LoadedScope load_scope_dir(const fs::path& dir, Scope scope, const Registry& registry,
                           bool allow_locks) {
  LoadedScope out;
  auto load_file = [&](const fs::path& file, bool writable) {
    auto text = read_text_file(file);
    if (!text) {
      if (text.error().code != Errc::NotFound) {
        out.diagnostics.push_back({file.string(), {}, text.error().to_string()});
      }
      if (writable) {
        Layer empty;
        empty.scope = scope;
        empty.source = file.string();
        empty.writable = true;
        out.layers.push_back(std::move(empty));
      }
      return;
    }
    ParsedLayer parsed = parse_layer(*text, file.string(), scope, registry, allow_locks);
    parsed.layer.writable = writable;
    out.layers.push_back(std::move(parsed.layer));
    out.locks.insert(parsed.locks.begin(), parsed.locks.end());
    std::ranges::move(parsed.diagnostics, std::back_inserter(out.diagnostics));
  };

  std::vector<fs::path> fragments;
  std::error_code ec;
  for (const auto& entry : fs::directory_iterator(dir / kFragmentDirName, ec)) {
    if (entry.is_regular_file(ec) && entry.path().extension() == ".toml") {
      fragments.push_back(entry.path());
    }
  }
  std::ranges::sort(fragments);
  for (const fs::path& f : fragments) load_file(f, false);
  load_file(dir / kManagedFileName, true);
  return out;
}

namespace {

/// Wraps text into "# "-prefixed comment lines of at most `width` characters.
void comment(std::string& out, std::string_view text, std::size_t width = 88) {
  std::string line = "#";
  for (std::string_view word : split(text, ' ')) {
    if (word.empty()) continue;
    if (line.size() + 1 + word.size() > width && line.size() > 1) {
      out += line + "\n";
      line = "#";
    }
    line += " ";
    line += word;
  }
  out += line + "\n";
}

}  // namespace

std::string render_managed(const Layer& layer, const Registry& registry) {
  struct Entry {
    std::string leaf;
    std::string text;  // full TOML line(s), including comments
  };
  std::map<std::string, std::vector<Entry>> tables;  // table path -> entries

  auto split_key = [](const std::string& key) {
    const auto dot = key.rfind('.');
    return std::pair{key.substr(0, dot), key.substr(dot + 1)};
  };

  for (const auto& [key, value] : layer.values) {
    const Spec* spec = registry.find(key);
    auto [table, leaf] = split_key(key);
    std::string text;
    if (spec != nullptr) {
      comment(text, spec->doc);
      comment(text, "Default: " + format_display(*spec, spec->default_value));
    }
    text += leaf + " = " + managed_literal(spec, value) + "\n";
    tables[table].push_back({leaf, std::move(text)});
  }
  for (const auto& [key, raw] : layer.unknown) {
    auto [table, leaf] = split_key(key);
    std::string text = "# Not a setting this version of Geryon knows; kept as is.\n";
    text += leaf + " = " + raw + "\n";
    tables[table].push_back({leaf, std::move(text)});
  }

  std::string out =
      "# Managed by Geryon: changes made in the settings editor or with `geryon-cli config`\n"
      "# are saved here. Hand-written settings belong in conf.d/*.toml, which Geryon reads\n"
      "# but never rewrites. Values here override conf.d.\n";
  for (auto& [table, entries] : tables) {
    std::ranges::sort(entries, {}, &Entry::leaf);
    out += "\n[" + table + "]\n";
    for (std::size_t i = 0; i < entries.size(); ++i) {
      if (i != 0) out += "\n";
      out += entries[i].text;
    }
  }
  return out;
}

Result<void> save_scope(const Store& store, Scope scope, const fs::path& dir,
                        std::string_view context_id) {
  Layer layer;
  if (auto l = store.writable_layer(scope, context_id)) layer = std::move(*l);
  return write_file_atomic(dir / kManagedFileName, render_managed(layer, store.registry()));
}

std::string toml_text(const Spec& spec, const Value& value) { return managed_literal(&spec, value); }

std::optional<Value> value_of_toml(std::string_view text) {
  try {
    const toml::table table = toml::parse("v = " + std::string(text));
    const toml::node* node = table.get("v");
    return node != nullptr ? to_value(*node) : std::nullopt;
  } catch (const toml::parse_error&) {
    return std::nullopt;
  }
}

StandardDirs standard_dirs() { return {paths::system_config_dir(), paths::user_config_dir()}; }

std::vector<Diagnostic> load_standard(Store& store, const StandardDirs& dirs) {
  LoadedScope system = load_scope_dir(dirs.system, Scope::System, store.registry(), true);
  LoadedScope user = load_scope_dir(dirs.user, Scope::User, store.registry(), false);
  store.set_locks(std::move(system.locks));
  store.replace_layers(Scope::System, {}, std::move(system.layers));
  store.replace_layers(Scope::User, {}, std::move(user.layers));
  std::vector<Diagnostic> diags = std::move(system.diagnostics);
  std::ranges::move(user.diagnostics, std::back_inserter(diags));
  return diags;
}

}  // namespace geryon::settings
