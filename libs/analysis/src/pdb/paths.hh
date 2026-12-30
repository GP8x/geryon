#pragma once

// SymbolPath and the PDB applicator's naming: PdbNamespaceUtils (unnamed tags numbered,
// invalid characters replaced) and PdbCategories (where each type goes).

#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/compat/compat.hh"
#include "geryon/demangle/demangled.hh"

namespace geryon::analysis::pdb {

/// String.equalsIgnoreCase, for ASCII.
inline bool equals_ignore_case(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
    if (lower(a[i]) != lower(b[i])) return false;
  }
  return true;
}

/// SymbolPath: a name and the namespaces it's in, from the outermost. Never empty.
struct SymbolPath {
  std::vector<std::string> parts;

  /// new SymbolPath(String): SymbolPathParser.parse(name) (a leading '(' keeps it whole).
  static SymbolPath parse(const std::string& name) { return of(demangle::parse_symbol_path(name, true)); }
  /// new SymbolPath(List): checkGlobal drops a first part that's the global namespace's name.
  static SymbolPath of(std::vector<std::string> parts) {
    if (parts.empty()) parts.emplace_back();
    if (parts.size() > 1 && equals_ignore_case(parts.front(), "Global")) parts.erase(parts.begin());
    return {std::move(parts)};
  }
  [[nodiscard]] const std::string& name() const { return parts.back(); }
  /// getParent: none for a name in no namespace.
  [[nodiscard]] std::optional<SymbolPath> parent() const {
    if (parts.size() < 2) return std::nullopt;
    return SymbolPath{std::vector<std::string>(parts.begin(), parts.end() - 1)};
  }
  [[nodiscard]] SymbolPath append(const SymbolPath& more) const {
    SymbolPath out = *this;
    out.parts.insert(out.parts.end(), more.parts.begin(), more.parts.end());
    return out;
  }
  /// replaceInvalidChars: SymbolUtilities.replaceInvalidChars(part, true) of each part.
  [[nodiscard]] SymbolPath replace_invalid_chars(const compat::Profile& profile) const {
    SymbolPath out;
    for (const std::string& p : parts) out.parts.push_back(profile.replace_invalid_symbol_chars(p));
    return out;
  }
  /// getPath: the parts joined by "::".
  [[nodiscard]] std::string path() const {
    std::string out;
    for (const std::string& p : parts) out += (out.empty() ? "" : "::") + p;
    return out;
  }
  friend auto operator<=>(const SymbolPath&, const SymbolPath&) = default;
};

/// PdbNamespaceUtils.fixUnnamed: the compiler's unnamed-type names made unique by a record number.
inline std::string fix_unnamed(const std::string& name, int index) {
  const auto numbered = [&](const char* prefix, const char* suffix) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "%08X", static_cast<unsigned>(index));
    return std::string(prefix) + buf + suffix;
  };
  if (name == "<unnamed-tag>") return numbered("<unnamed-tag_", ">");
  if (name == "<anonymous-tag>") return numbered("<anonymous-tag_", ">");
  if (name == "<unnamed-type>") return numbered("<unnamed-type_", ">");
  if (name == "__unnamed") return numbered("__unnamed_", "");
  return name;
}

/// PdbNamespaceUtils.convertToGhidraPathName(path, index): invalid characters replaced, the
/// name's unnamed tag numbered.
inline SymbolPath ghidra_path_name(const SymbolPath& path, int index, const compat::Profile& profile) {
  SymbolPath out = path.replace_invalid_chars(profile);
  out.parts.back() = fix_unnamed(out.parts.back(), index);
  return out;
}

/// PdbCategories: under a category named for the PDB file, a category per namespace.
class Categories {
 public:
  Categories(std::string pdb_name, const std::vector<std::string>& module_names) : root_{std::move(pdb_name)} {
    // setTypedefCategoryPaths: the root for module 0, then each module's under one category.
    typedefs_.push_back(root_);
    std::vector<std::string> base = root_;
    base.push_back("!_module_typedefs_");
    for (const std::string& name : module_names) {
      std::vector<std::string> c = base;
      c.push_back(name);
      typedefs_.push_back(std::move(c));
    }
  }
  [[nodiscard]] const std::vector<std::string>& root() const { return root_; }
  /// getCategory: a category for each part of the path (none: the root).
  [[nodiscard]] std::vector<std::string> category(const std::optional<SymbolPath>& path) const { return under(root_, path); }
  /// getTypedefsCategory: under the module's typedef category.
  [[nodiscard]] std::vector<std::string> typedefs(int module, const std::optional<SymbolPath>& path) const {
    const std::vector<std::string>& c = module >= 0 && static_cast<std::size_t>(module) < typedefs_.size() ? typedefs_[static_cast<std::size_t>(module)] : root_;
    return under(c, path);
  }
  [[nodiscard]] std::vector<std::string> anonymous_functions() const { return child("!_anon_funcs_"); }
  [[nodiscard]] std::vector<std::string> anonymous_types() const { return child("!_anon_types_"); }

 private:
  [[nodiscard]] std::vector<std::string> child(const char* name) const {
    std::vector<std::string> c = root_;
    c.push_back(name);
    return c;
  }
  static std::vector<std::string> under(std::vector<std::string> c, const std::optional<SymbolPath>& path) {
    if (path) c.insert(c.end(), path->parts.begin(), path->parts.end());
    return c;
  }
  std::vector<std::string> root_;
  std::vector<std::vector<std::string>> typedefs_;
};

}  // namespace geryon::analysis::pdb
