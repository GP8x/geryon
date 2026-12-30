// Whole data types as DataTypeManagerDB.resolve makes them from a StructureDataType,
// UnionDataType, EnumDataType, TypedefDataType or FunctionDefinitionDataType, with the default
// conflict handler: the definition as Java builds it (type_spec.cc), resolved as any other type.

#include <algorithm>
#include <string>
#include <vector>

#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "type_resolve.hh"

namespace geryon::edit {

using namespace detail;
using program::TypeKind;

std::string Editor::type_path(std::int64_t id) { return types().path(id); }

std::string Editor::unique_type_name(const std::string& category, std::string base) {
  int number = 0;
  std::string name = base;
  if (const auto pos = base.rfind('_'); pos != std::string::npos && pos > 0) {
    const std::string digits = base.substr(pos + 1);
    if (!digits.empty() && std::ranges::all_of(digits, [](char c) { return c >= '0' && c <= '9'; }) && digits.size() < 10) {
      number = std::stoi(digits);
      base = base.substr(0, pos);
    }
  }
  const std::string prefix = category == "/" ? std::string("/") : category + "/";
  while (types().listed_named(prefix + name) != nullptr) name = base + "_" + std::to_string(++number);
  return name;
}

Result<std::int64_t> Editor::define_type(const TypeDefinition& def) {
  return resolve_made([&](Resolver& r) { return r.of(def); }, ConflictHandler::Default);
}

Result<void> Editor::replace_definition(std::int64_t id, const TypeDefinition& def) {
  using What = DefinedType::What;
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  const program::DataTypeRecord* stored = types().find(id);
  if (stored == nullptr) return fail(Errc::NotFound, "no data type " + std::to_string(id));
  // Each kind takes only its own: StructureDB, UnionDB, EnumDB and FunctionDefinitionDB throw
  // IllegalArgumentException, TypedefDB UnsupportedOperationException, and the rest (pointers,
  // arrays, built-ins) don't replace at all.
  const TypeKind kind = program::type_kind(id);
  const bool same = (kind == TypeKind::Composite && def.what == (stored->is_union ? What::Union : What::Structure)) ||
                    (kind == TypeKind::Enum && def.what == What::Enum) || (kind == TypeKind::Typedef && def.what == What::Typedef) ||
                    (kind == TypeKind::FunctionDef && def.what == What::Function);
  if (!same) {
    const bool unsupported = kind == TypeKind::Typedef || kind == TypeKind::Pointer || kind == TypeKind::Array || kind == TypeKind::Builtin;
    return fail(unsupported ? Errc::Unsupported : Errc::InvalidArgument,
                std::string(unsupported ? "java.lang.UnsupportedOperationException" : "java.lang.IllegalArgumentException") + ": replaceWith of another kind");
  }
  const bool outermost = resolver_ == nullptr;
  if (outermost) resolver_ = std::make_unique<Resolver>(*this);
  Resolver& r = *resolver_;
  Result<void> done = [&]() -> Result<void> {
    auto made = r.of(def);
    if (!made) return std::unexpected(made.error());
    return r.replace_with(id, *made);
  }();
  if (outermost) {
    if (done) {
      if (auto f = r.finish(id, Handler{ConflictHandler::Default}); !f) done = std::unexpected(f.error());
    }
    r.cut_views();
    resolver_.reset();
  }
  if (!done) return done;
  if (kind == TypeKind::Typedef) {
    // copyTypeDefSettings(definition, this, true): all of its settings cleared, then the
    // definition's typedef settings its base now allows; then dataTypeSettingsChanged.
    constexpr std::string_view kSettings = "Default Settings", kNames = "Default Settings Names";
    if (auto c = remove_settings(id); !c) return c;
    const std::vector<std::string> allowed = typedef_setting_names(id);
    const auto copy = [&](const char* name, bool has, std::int64_t value) -> Result<void> {
      if (!has || !std::ranges::contains(allowed, std::string(name))) return {};
      auto w = update_setting(kSettings, kNames, id, name, std::nullopt, value);
      if (!w) return std::unexpected(w.error());
      return {};
    };
    if (auto c = copy("ptr_type", def.pointer_type != 0, def.pointer_type); !c) return c;
    if (auto c = copy("offset_mask", def.offset_mask != -1, def.offset_mask); !c) return c;
    if (auto c = copy("component_offset", def.component_offset != 0, def.component_offset); !c) return c;
    if (auto n = update_auto_name(id); !n) return n;
  }
  return note_type_change(id);
}

Result<void> Editor::replace_type_with(std::int64_t id, const DataTypePtr& type) {
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  const program::DataTypeRecord* stored = types().find(id);
  if (stored == nullptr) return fail(Errc::NotFound, "no data type " + std::to_string(id));
  const TypeKind kind = program::type_kind(id);
  const bool same = (kind == TypeKind::Composite && type->kind == (stored->is_union ? DataType::Kind::Union : DataType::Kind::Structure)) ||
                    (kind == TypeKind::Enum && type->kind == DataType::Kind::Enum) || (kind == TypeKind::FunctionDef && type->kind == DataType::Kind::Function);
  if (!same) return fail(Errc::InvalidArgument, "java.lang.IllegalArgumentException: replaceWith of another kind");
  const bool outermost = resolver_ == nullptr;
  if (outermost) resolver_ = std::make_unique<Resolver>(*this);
  Resolver& r = *resolver_;
  Result<void> done = r.replace_with(id, type);
  if (outermost) {
    if (done) {
      if (auto f = r.finish(id, Handler{ConflictHandler::Default}); !f) done = std::unexpected(f.error());
    }
    r.cut_views();
    resolver_.reset();
  }
  if (!done) return done;
  return note_type_change(id);
}

}  // namespace geryon::edit
