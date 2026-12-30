// The editor's side of resolving types from outside the program: the entry point, and what
// the resolver changes in a stored type's records.

#include <algorithm>
#include <map>
#include <functional>
#include <regex>
#include <chrono>
#include <deque>
#include <set>

#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/type_layout.hh"
#include "function_records.hh"
#include "records.hh"
#include "type_util.hh"
#include "type_resolve.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::TypeKind;

namespace {

constexpr std::string_view kBuiltins = "Built-in datatypes", kTypedefs = "Typedefs", kComposites = "Composite Data Types", kComponents = "Component Data Types", kEnums = "Enumeration Data Types",
                           kEnumValues = "Enumeration Values", kFunctionDefs = "Function Definitions", kParameters = "Function Parameters", kPointers = "Pointers",
                           kArrays = "Arrays", kParentChild = "DT_PARENT_CHILD", kData = "Data", kCategories = "Categories";
constexpr std::int64_t kRootCategory = 0;
constexpr int kKindShift = 56;


std::int64_t now_ms() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

/// The columns a named type's record keeps these in: name, archive, universal id, sync, last change.
struct Columns {
  std::string_view table;
  int name, archive, universal, sync, last;
};

std::optional<Columns> columns_of(std::int64_t id) {
  switch (program::type_kind(id)) {
    case TypeKind::Typedef: return Columns{kTypedefs, 2, 4, 5, 6, 7};
    case TypeKind::Composite: return Columns{kComposites, 0, 7, 8, 9, 10};
    case TypeKind::Enum: return Columns{kEnums, 0, 4, 5, 6, 7};
    case TypeKind::FunctionDef: return Columns{kFunctionDefs, 0, 6, 7, 8, 9};
    default: return std::nullopt;
  }
}

/// The column a type's record keeps its category in, by table.
std::optional<std::pair<std::string_view, std::size_t>> category_column(std::int64_t id) {
  switch (program::type_kind(id)) {
    case TypeKind::Typedef: return std::pair{kTypedefs, std::size_t{3}};
    case TypeKind::Composite: return std::pair{kComposites, std::size_t{3}};
    case TypeKind::Enum: return std::pair{kEnums, std::size_t{2}};
    case TypeKind::FunctionDef: return std::pair{kFunctionDefs, std::size_t{2}};
    case TypeKind::Pointer: return std::pair{kPointers, std::size_t{1}};
    case TypeKind::Array: return std::pair{kArrays, std::size_t{3}};
    default: return std::nullopt;
  }
}

}  // namespace

Editor::~Editor() = default;

Result<std::string> Editor::stored_type_name(std::int64_t id) {
  // getName as DataTypeDB's give it, read from the records: what this step made or renamed isn't
  // in the view until it ends.
  if (id == 0) return std::string("undefined");
  const TypeKind k = program::type_kind(id);
  if (const auto c = columns_of(id)) {
    auto row = writer_->get(c->table, long_value(id));
    if (!row) return std::unexpected(row.error());
    if (!*row) return fail(Errc::NotFound, "no data type " + std::to_string(id));
    return (**row).values.at(static_cast<std::size_t>(c->name)).bytes;
  }
  if (k == TypeKind::Builtin) {
    auto row = writer_->get(kBuiltins, long_value(id));
    if (!row) return std::unexpected(row.error());
    if (!*row) return fail(Errc::NotFound, "no data type " + std::to_string(id));
    return (**row).values.at(0).bytes;
  }
  if (k == TypeKind::Pointer) {
    // PointerDB.doGetName: its target's name and " *", and its length in bits when it has one.
    auto row = writer_->get(kPointers, long_value(id));
    if (!row) return std::unexpected(row.error());
    if (!*row) return fail(Errc::NotFound, "no data type " + std::to_string(id));
    const int length = static_cast<int>(static_cast<std::int8_t>((**row).values.at(2).integer));
    const std::string bits = length > 0 ? std::to_string(length * 8) : std::string();
    if ((**row).values.at(0).integer < 0) return "pointer" + bits;
    auto inner = stored_type_name((**row).values.at(0).integer);
    if (!inner) return inner;
    return *inner + " *" + bits;
  }
  if (k == TypeKind::Array) {
    // DataTypeUtilities.getName: the element's name, then each count from the outermost.
    std::string counts;
    std::int64_t at = id;
    for (int depth = 0; depth < 64 && program::type_kind(at) == TypeKind::Array; ++depth) {
      auto row = writer_->get(kArrays, long_value(at));
      if (!row) return std::unexpected(row.error());
      if (!*row) return fail(Errc::NotFound, "no data type " + std::to_string(at));
      counts += "[" + std::to_string((**row).values.at(1).integer) + "]";
      at = (**row).values.at(0).integer;
    }
    auto inner = stored_type_name(at);
    if (!inner) return inner;
    return *inner + counts;
  }
  return types().name(id);
}

Result<std::int64_t> Editor::resolve(const DataTypePtr& type, ConflictHandler handler) {
  return resolve_made([&](Resolver&) -> Result<DataTypePtr> { return type; }, handler);
}

Result<std::int64_t> Editor::resolve_made(const std::function<Result<DataTypePtr>(Resolver&)>& make, ConflictHandler handler) {
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  const bool outermost = resolver_ == nullptr;
  if (outermost) resolver_ = std::make_unique<Resolver>(*this);
  auto type = make(*resolver_);
  Result<std::int64_t> id = type ? resolver_->resolve(*type, Handler{handler}) : std::unexpected(type.error());
  if (outermost) {
    if (id) id = resolver_->finish(*id, Handler{handler});
    // The views of the program's types it read are its own: their cycles (two structures pointing
    // at each other) are cut so they free.
    resolver_->cut_views();
    resolver_.reset();
  }
  return id;
}

void Editor::index_name(std::int64_t category, const std::string& name, std::int64_t id) {
  if (!type_index_->named.emplace(std::pair{category, name}, id).second) return;
  const std::string_view base = program::without_conflict(name);
  type_index_->by_base[std::string(base)].emplace_back(category, id);
  if (base.size() != name.size()) type_index_->conflicts[{category, std::string(base)}].emplace_back(name, id);
}

Result<void> Editor::rename_type(std::int64_t id, const std::string& name) {
  // DataType.setName, with the index read again for the next lookup.
  // Pointers, arrays and built-ins keep their names (getUnusedConflictName gives them theirs).
  const auto c = columns_of(id);
  if (!c) return {};
  auto r = writer_->get(c->table, long_value(id));
  if (!r) return std::unexpected(r.error());
  if (!*r) return fail(Errc::NotFound, "no data type " + std::to_string(id));
  Record row = **r;
  if (row.values[static_cast<std::size_t>(c->name)].bytes == name) return {};
  row.values[static_cast<std::size_t>(c->name)] = string_value(name);
  row.values[static_cast<std::size_t>(c->last)] = long_value(now_ms());
  if (auto w = writer_->put(c->table, row); !w) return w;
  type_index_.reset();
  return index_types();
}

Result<void> Editor::set_type_times(std::int64_t id, std::int64_t last_change, std::optional<std::int64_t> source_sync) {
  const auto c = columns_of(id);
  if (!c) return {};
  auto r = writer_->get(c->table, long_value(id));
  if (!r) return std::unexpected(r.error());
  if (!*r) return {};
  Record row = **r;
  row.values[static_cast<std::size_t>(c->last)] = long_value(last_change);
  if (source_sync) row.values[static_cast<std::size_t>(c->sync)] = long_value(*source_sync);
  return writer_->put(c->table, row);
}

Result<void> Editor::set_type_source(std::int64_t id, std::int64_t archive, std::int64_t universal_id) {
  const auto c = columns_of(id);
  if (!c) return {};
  auto r = writer_->get(c->table, long_value(id));
  if (!r) return std::unexpected(r.error());
  if (!*r) return {};
  Record row = **r;
  row.values[static_cast<std::size_t>(c->archive)] = long_value(archive);
  row.values[static_cast<std::size_t>(c->universal)] = long_value(universal_id);
  return writer_->put(c->table, row);
}

Result<void> Editor::remove_components(std::int64_t composite) {
  // CompositeDB.doDelete of each: its type lets go of the composite, then its record goes.
  if (writer_->find_table(kComponents) == nullptr) return {};
  auto keys = writer_->keys_where(kComponents, 0, long_value(composite));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    auto r = writer_->get(kComponents, key);
    if (!r) return std::unexpected(r.error());
    if (!*r) continue;
    std::int64_t child = (**r).values.at(2).integer;
    if (program::type_kind(child) == TypeKind::BitField) {
      // A bit-field's parent is its typedef or enum base.
      const auto v = static_cast<std::uint64_t>(child);
      const int base_kind = static_cast<int>(((v >> 16) & 0xff) >> 5) & 3;
      const std::uint64_t index = (v >> 24) & 0xffffffffU;
      child = base_kind == 1 || base_kind == 2 ? static_cast<std::int64_t>((static_cast<std::uint64_t>(base_kind == 1 ? 5 : 8) << kKindShift) | index) : 0;
    }
    if (child != 0) {
      if (auto u = unlink_parent(composite, child); !u) return u;
    }
    if (auto gone = writer_->erase(kComponents, key); !gone) return std::unexpected(gone.error());
  }
  return {};
}

Result<void> Editor::remove_parameters(std::int64_t definition) {
  if (writer_->find_table(kParameters) == nullptr) return {};
  auto keys = writer_->keys_where(kParameters, 0, long_value(definition));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    auto r = writer_->get(kParameters, key);
    if (!r) return std::unexpected(r.error());
    if (!*r) continue;
    if (auto u = unlink_parent(definition, (**r).values.at(1).integer); !u) return u;
    if (auto gone = writer_->erase(kParameters, key); !gone) return std::unexpected(gone.error());
  }
  // The return lets go too; doReplaceWith sets it again.
  auto record = writer_->get(kFunctionDefs, long_value(definition));
  if (!record) return std::unexpected(record.error());
  if (*record) {
    if (auto u = unlink_parent(definition, (**record).values.at(3).integer); !u) return u;
  }
  return {};
}

Result<void> Editor::replace_enum_values(std::int64_t id, int length, const std::vector<DataType::EnumValue>& values) {
  // EnumDB.replaceWith: its values go, its size follows, the new ones come (a blank comment none).
  if (writer_->find_table(kEnumValues) != nullptr) {
    auto keys = writer_->keys_where(kEnumValues, 2, long_value(id));
    if (!keys) return std::unexpected(keys.error());
    for (const db::Value& key : *keys) {
      if (auto gone = writer_->erase(kEnumValues, key); !gone) return std::unexpected(gone.error());
    }
  }
  auto r = writer_->get(kEnums, long_value(id));
  if (!r) return std::unexpected(r.error());
  if (!*r) return fail(Errc::NotFound, "no enum " + std::to_string(id));
  Record row = **r;
  // Its time moves with a new size or a value added (updateRecord(record, true)), so an enum
  // emptied at the same size keeps it.
  if (row.values[3].integer != length || !values.empty()) row.values[7] = long_value(now_ms());
  row.values[3] = byte_value(length);
  if (auto w = writer_->put(kEnums, row); !w) return w;
  for (const DataType::EnumValue& v : values) {
    auto key = writer_->next_key(kEnumValues);
    if (!key) return std::unexpected(key.error());
    Record value;
    value.key = long_value(*key);
    const bool blank = !v.comment || v.comment->find_first_not_of(" \t\r\n\f\v") == std::string::npos;
    value.values = {string_value(v.name), long_value(v.value), long_value(id), blank ? null_of(FieldKind::String) : string_value(*v.comment)};
    if (auto w = writer_->put(kEnumValues, value); !w) return w;
  }
  new_types_[id] = {length, row.values[2].integer, nullptr, types().size_alignment(length)};
  return {};
}

Result<void> Editor::set_typedef_base(std::int64_t id, std::int64_t base) {
  // TypedefDB.dataTypeReplaced of its base: itself becomes the default type.
  auto r = writer_->get(kTypedefs, long_value(id));
  if (!r) return std::unexpected(r.error());
  if (!*r) return fail(Errc::NotFound, "no typedef " + std::to_string(id));
  Record row = **r;
  if (base == id) base = 0;
  if (row.values[0].integer == base) return {};
  if (auto u = unlink_parent(id, row.values[0].integer); !u) return u;
  row.values[0] = long_value(base);
  row.values[7] = long_value(now_ms());
  if (auto w = writer_->put(kTypedefs, row); !w) return w;
  return parent_child(id, base, false);
}

Result<bool> Editor::type_used_outside_types(std::int64_t id) {
  bool used = false;
  const auto look = [&](std::string_view table, std::size_t column) -> Result<void> {
    if (used || writer_->find_table(table) == nullptr) return {};
    return writer_->scan(table, [&](const Record& r) {
      used = column < r.values.size() && r.values[column].integer == id;
      return !used;
    });
  };
  if (auto r = look(kData, 0); !r) return std::unexpected(r.error());
  if (auto r = look(kFunctionData, kReturnType); !r) return std::unexpected(r.error());
  if (auto r = look("Symbols", kDataType); !r) return std::unexpected(r.error());
  return used;
}

Result<void> Editor::replace_type_uses(const std::map<std::int64_t, std::int64_t>& replacements) {
  if (program_ == nullptr || replacements.empty()) return {};
  // Each table's records in key order, those of a replaced type rewritten.
  const auto rewrite = [&](std::string_view table, std::size_t column, const std::function<bool(const Record&)>& wanted) -> Result<void> {
    if (writer_->find_table(table) == nullptr) return {};
    std::vector<Record> changed;
    auto scanned = writer_->scan(table, [&](const Record& r) {
      if (column < r.values.size() && replacements.contains(r.values[column].integer) && wanted(r)) changed.push_back(r);
      return true;
    });
    if (!scanned) return std::unexpected(scanned.error());
    for (Record& r : changed) {
      r.values[column] = long_value(replacements.at(r.values[column].integer));
      if (auto w = writer_->put(table, r); !w) return w;
    }
    return {};
  };
  // CodeManager: the data.
  if (auto r = rewrite(kData, 0, [](const Record&) { return true; }); !r) return r;
  // SymbolManager: parameters, locals, global variables, and labels at external addresses.
  const int global_var = compat::Profile::lookup(profile_->symbol_types, "GLOBAL_VAR").value_or(8);
  if (auto r = rewrite("Symbols", kDataType, [&](const Record& s) {
        const int type = static_cast<int>(s.values[kType].integer);
        if (type == parameter_type_ || type == local_type_ || type == global_var) return true;
        if (type != label_type_) return false;
        const program::Address at = program_->decode(s.values[kAddress].integer);
        return at.space != nullptr && at.space->type == program::SpaceType::External;
      });
      !r) {
    return r;
  }
  // FunctionManagerDB: the return types of functions that aren't thunks.
  return rewrite(kFunctionData, kReturnType, [&](const Record& f) {
    if (writer_->find_table(kThunkFunctions) == nullptr) return true;
    auto thunk = writer_->get(kThunkFunctions, f.key);
    return !thunk || !*thunk;
  });
}

Result<void> Editor::delete_type(std::int64_t id) {
  // deleteDataType, of one nothing refers to any more.
  const TypeKind kind = program::type_kind(id);
  if (keep_deleted_) {
    // The DB object as it stands, for whoever still holds it: its own records and its members',
    // what they are read again by id when it's looked at (detail::Resolver::view).
    detail::Resolver snapshot(*this);
    auto v = snapshot.view_with_shallow_members(id);
    if (!v) return std::unexpected(v.error());
    if (*v != nullptr) {
      DataTypePtr kept = std::make_shared<DataType>(**v);
      kept->program_id.reset();
      deleted_types_[id] = std::move(kept);
    }
  }
  if (kind == TypeKind::Composite) {
    if (auto r = remove_components(id); !r) return r;
  } else if (kind == TypeKind::FunctionDef) {
    if (auto r = remove_parameters(id); !r) return r;
  }
  // An enum's values stay where they are (EnumDBAdapterV1.removeRecord leaves them): an enum
  // given its key later has them.
  std::string_view table;
  switch (kind) {
    case TypeKind::Composite: table = kComposites; break;
    case TypeKind::FunctionDef: table = kFunctionDefs; break;
    case TypeKind::Enum: table = kEnums; break;
    case TypeKind::Typedef: table = kTypedefs; break;
    case TypeKind::Pointer: table = kPointers; break;
    case TypeKind::Array: table = kArrays; break;
    default: return fail(Errc::Unsupported, "deleting a type of that kind");
  }
  // Its own links to what it held.
  if (writer_->find_table(kParentChild) != nullptr) {
    auto links = writer_->keys_where(kParentChild, 0, long_value(id));
    if (!links) return std::unexpected(links.error());
    for (const db::Value& key : *links) {
      if (auto gone = writer_->erase(kParentChild, key); !gone) return std::unexpected(gone.error());
    }
  }
  // IdsToDataTypeMap.removeDataType: by what its source and id are now.
  if (const auto c = columns_of(id)) {
    auto r = writer_->get(c->table, long_value(id));
    if (!r) return std::unexpected(r.error());
    if (*r) ids_to_types_.erase({(**r).values.at(static_cast<std::size_t>(c->archive)).integer, (**r).values.at(static_cast<std::size_t>(c->universal)).integer});
  }
  if (auto gone = writer_->erase(table, long_value(id)); !gone) return std::unexpected(gone.error());
  new_types_.erase(id);
  type_index_.reset();
  return index_types();
}

}  // namespace geryon::edit

namespace geryon::edit {

Result<void> Editor::move_type(std::int64_t id, const std::vector<std::string>& path) {
  if (auto r = index_types(); !r) return r;
  const auto column = category_column(id);
  if (!column) return fail(Errc::InvalidArgument, "a built-in's category can't change");
  auto row = writer_->get(column->first, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "no data type " + std::to_string(id));
  Record r = **row;
  const std::int64_t old_category = r.values[column->second].integer;
  // The destination as it is, before it's made.
  std::optional<std::int64_t> there = kRootCategory;
  for (const std::string& part : path) {
    const auto it = type_index_->categories.find({*there, part});
    if (it == type_index_->categories.end()) {
      there.reset();
      break;
    }
    there = it->second;
  }
  if (there == old_category) return {};
  const auto names = columns_of(id);
  const bool named = names.has_value();
  const std::string name = named ? r.values[static_cast<std::size_t>(names->name)].bytes : std::string();
  std::string where;
  for (const std::string& part : path) where += "/" + part;
  if (where.empty()) where = "/";
  if (named && there && type_index_->named.contains({*there, name})) {
    return fail(Errc::InvalidArgument, "DataType named " + name + " already exists in category " + where);
  }
  if (!named && there) {
    // A pointer's or array's name is its target's and its length's (or count's): another of them
    // there has its name.
    auto others = writer_->keys_where(column->first, static_cast<int>(column->second), long_value(*there));
    if (!others) return std::unexpected(others.error());
    for (const db::Value& key : *others) {
      auto other = writer_->get(column->first, key);
      if (!other) return std::unexpected(other.error());
      if (!*other || key.integer == id) continue;
      const auto& v = (**other).values;
      const bool same = program::type_kind(id) == TypeKind::Pointer ? v[0].integer == r.values[0].integer && v[2].integer == r.values[2].integer
                                                                     : v[0].integer == r.values[0].integer && v[1].integer == r.values[1].integer && v[2].integer == r.values[2].integer;
      if (same) return fail(Errc::InvalidArgument, "DataType already exists in category " + where);
    }
  }
  auto to = category_id(path);
  if (!to) return std::unexpected(to.error());
  r.values[column->second] = long_value(*to);
  if (auto w = writer_->put(column->first, r); !w) return w;
  if (named) {
    // The index follows: its old place gone, its new one taken.
    type_index_->named.erase({old_category, name});
    const std::string base(program::without_conflict(name));
    if (const auto it = type_index_->conflicts.find({old_category, base}); it != type_index_->conflicts.end()) {
      std::erase_if(it->second, [&](const auto& entry) { return entry.second == id; });
    }
    if (const auto it = type_index_->by_base.find(base); it != type_index_->by_base.end()) {
      std::erase_if(it->second, [&](const auto& entry) { return entry.second == id; });
    }
    index_name(*to, name, id);
  }
  if (const auto it = new_types_.find(id); it != new_types_.end()) it->second.category = *to;
  // dataTypeCategoryPathChanged: the arrays and pointers of it in its old category follow it.
  const TypeKind kind = program::type_kind(id);
  if (kind == TypeKind::Array || kind == TypeKind::Pointer) return {};
  for (const auto& [table, col] : {std::pair{kArrays, std::size_t{3}}, std::pair{kPointers, std::size_t{1}}}) {
    if (writer_->find_table(table) == nullptr) continue;
    auto keys = writer_->keys_where(table, static_cast<int>(col), long_value(old_category));
    if (!keys) return std::unexpected(keys.error());
    for (const db::Value& key : *keys) {
      // getBaseDataType: through every pointer and array.
      std::int64_t base = key.integer;
      for (int depth = 0; depth < 64; ++depth) {
        const TypeKind k = program::type_kind(base);
        if (k != TypeKind::Array && k != TypeKind::Pointer) break;
        auto b = writer_->get(k == TypeKind::Array ? kArrays : kPointers, long_value(base));
        if (!b) return std::unexpected(b.error());
        if (!*b) break;
        base = (**b).values[0].integer;
      }
      if (base != id) continue;
      // A DuplicateNameException here "should not happen": Java leaves it where it is.
      if (auto moved = move_type(key.integer, path); !moved && moved.error().code != Errc::InvalidArgument) return moved;
    }
  }
  return {};
}

Result<bool> Editor::remove_empty_category(const std::vector<std::string>& path) {
  if (path.empty()) return false;
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  std::int64_t parent = kRootCategory, at = kRootCategory;
  for (const std::string& part : path) {
    const auto it = type_index_->categories.find({at, part});
    if (it == type_index_->categories.end()) return false;
    parent = at;
    at = it->second;
  }
  // getCategories and getDataTypes: nothing below it.
  for (const auto& [key, id] : type_index_->categories) {
    if (key.first == at) return false;
  }
  for (const auto& [key, id] : type_index_->named) {
    if (key.first == at) return false;
  }
  for (const auto& [table, col] : {std::pair{kArrays, 3}, std::pair{kPointers, 1}}) {
    if (writer_->find_table(table) == nullptr) continue;
    auto keys = writer_->keys_where(table, col, long_value(at));
    if (!keys) return std::unexpected(keys.error());
    if (!keys->empty()) return false;
  }
  auto gone = writer_->erase(kCategories, long_value(at));
  if (!gone) return std::unexpected(gone.error());
  type_index_->categories.erase({parent, path.back()});
  type_index_->category_by_id.erase(at);
  return true;
}

// --- type ops: DataType and Category as their DB objects change ------------------------

namespace {

/// DataUtilities.isValidDataTypeName: not blank, and no ISO control character (U+0000 to U+001F,
/// U+007F to U+009F; the latter as UTF-8's C2 80 to C2 9F).
bool valid_type_name(std::string_view name) {
  if (name.find_first_not_of(" \t\n\v\f\r\x1c\x1d\x1e\x1f") == std::string_view::npos) return false;
  for (std::size_t i = 0; i < name.size(); ++i) {
    const auto c = static_cast<unsigned char>(name[i]);
    if (c < 0x20 || c == 0x7f) return false;
    if (c == 0xc2 && i + 1 < name.size() && static_cast<unsigned char>(name[i + 1]) >= 0x80 && static_cast<unsigned char>(name[i + 1]) <= 0x9f) return false;
  }
  return true;
}

constexpr std::string_view kArchiveIds = "Data Type Archive IDs";

}  // namespace

std::string Editor::category_text(std::int64_t category) {
  // CategoryPath.getPath: each name from the root, its delimiters escaped.
  std::vector<std::string> parts;
  for (int depth = 0; category != kRootCategory && depth < 256; ++depth) {
    std::optional<std::pair<std::int64_t, std::string>> found;
    for (const auto& [key, id] : type_index_->categories) {
      if (id == category) {
        found = key;
        break;
      }
    }
    if (!found) break;
    std::string part;
    for (char c : found->second) {
      if (c == '/') part += '\\';
      part += c;
    }
    parts.push_back(std::move(part));
    category = found->first;
  }
  std::string out;
  for (auto it = parts.rbegin(); it != parts.rend(); ++it) out += "/" + *it;
  return out.empty() ? "/" : out;
}

Result<void> Editor::note_type_change(std::optional<std::int64_t> dirty) {
  // updateLastChangeTime: the manager's own source archive record synced now; setDirtyFlag: the
  // changed type's source archive's record dirty.
  if (writer_->find_table(kArchiveIds) == nullptr) return {};
  auto own = writer_->get(kArchiveIds, long_value(0));
  if (!own) return std::unexpected(own.error());
  if (*own) {
    Record r = **own;
    r.values[3] = long_value(now_ms());
    if (auto w = writer_->put(kArchiveIds, r); !w) return w;
  }
  if (!dirty) return {};
  const auto c = columns_of(*dirty);
  if (!c) return {};
  auto row = writer_->get(c->table, long_value(*dirty));
  if (!row) return std::unexpected(row.error());
  if (!*row) return {};
  const std::int64_t archive = (**row).values[static_cast<std::size_t>(c->archive)].integer;
  auto source = writer_->get(kArchiveIds, long_value(archive));
  if (!source) return std::unexpected(source.error());
  if (!*source) return {};
  Record r = **source;
  if (r.values[4].integer != 0) return {};
  r.values[4] = boolean_value(true);
  return writer_->put(kArchiveIds, r);
}

Result<void> Editor::set_type_name(std::int64_t id, const std::string& name) {
  // DataTypeDB.setName. Pointers, arrays and built-ins have the names their parts give them.
  if (auto r = index_types(); !r) return r;
  const auto c = columns_of(id);
  if (!c) return {};
  auto row = writer_->get(c->table, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "Object has been deleted.");
  Record r = **row;
  if (r.values[static_cast<std::size_t>(c->name)].bytes == name) return {};
  const auto category = category_column(id);
  const std::int64_t at = r.values[category->second].integer;
  // getDataType(categoryPath, name), DataType.DEFAULT's "undefined" in the root among them.
  if (type_index_->named.contains({at, name}) || (at == kRootCategory && name == "undefined")) {
    return fail(Errc::InvalidArgument, "DataType named " + name + " already exists in category " + category_text(at));
  }
  if (!valid_type_name(name)) return fail(Errc::InvalidArgument, "Invalid name error.");
  r.values[static_cast<std::size_t>(c->name)] = string_value(name);
  r.values[static_cast<std::size_t>(c->last)] = long_value(now_ms());
  if (program::type_kind(id) == TypeKind::Typedef) r.values[1] = byte_value(static_cast<std::int8_t>(r.values[1].integer & ~0x1));  // TYPEDEF_FLAG_AUTONAME
  if (auto w = writer_->put(c->table, r); !w) return w;
  type_index_.reset();
  if (auto i = index_types(); !i) return i;
  return note_type_change(id);
}

Result<void> Editor::set_type_category(std::int64_t id, const std::vector<std::string>& path) {
  // PointerDB's, ArrayDB's, a built-in's and an auto-named TypedefDB's setCategoryPath do nothing:
  // their category is their parts'.
  const TypeKind kind = program::type_kind(id);
  if (kind == TypeKind::Pointer || kind == TypeKind::Array || kind == TypeKind::Builtin) return {};
  if (kind == TypeKind::Typedef) {
    auto row = writer_->get(kTypedefs, long_value(id));
    if (!row) return std::unexpected(row.error());
    if (*row && ((**row).values[1].integer & 0x1) != 0) return {};
  }
  if (auto r = move_type(id, path); !r) return r;
  return note_type_change(std::nullopt);
}

Result<void> Editor::set_type_name_and_category(std::int64_t id, const std::string& name, const std::vector<std::string>& path) {
  if (auto r = index_types(); !r) return r;
  // getDataType(path, name): where it's going, if that category is there yet.
  std::optional<std::int64_t> there = kRootCategory;
  for (const std::string& part : path) {
    const auto it = type_index_->categories.find({*there, part});
    if (it == type_index_->categories.end()) {
      there.reset();
      break;
    }
    there = it->second;
  }
  if (there) {
    if (const auto it = type_index_->named.find({*there, name}); it != type_index_->named.end()) {
      if (it->second == id) return {};
      std::string where;
      for (const std::string& part : path) where += "/" + part;
      return fail(Errc::InvalidArgument, "DataType named " + name + " already exists in category " + (where.empty() ? std::string("/") : where));
    }
  }
  const auto category = category_column(id);
  if (!category) return set_type_name(id, name);
  auto row = writer_->get(category->first, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "Object has been deleted.");
  const std::int64_t from = (**row).values[category->second].integer;
  // getTemporaryUniqueName: free in both, then the move, then the name wanted.
  std::string temporary = name;
  for (int i = 1; type_index_->named.contains({from, temporary}) || (there && type_index_->named.contains({*there, temporary})); ++i) {
    temporary = name + "_" + std::to_string(i);
  }
  if (auto r = set_type_name(id, temporary); !r) return r;
  if (auto r = set_type_category(id, path); !r) return r;
  if (temporary != name) return set_type_name(id, name);
  return {};
}

Result<void> Editor::move_type_to(std::int64_t id, const std::vector<std::string>& path, ConflictHandler handler) {
  // CategoryDB.moveDataType.
  if (auto r = index_types(); !r) return r;
  const TypeKind kind = program::type_kind(id);
  if (kind == TypeKind::Pointer || kind == TypeKind::Array || kind == TypeKind::Builtin) return set_type_category(id, path);
  auto category = create_category(path);
  if (!category) return std::unexpected(category.error());
  // The handler's choice made with views of the types as they are, then carried out.
  Result<detail::MoveDecision> decided = fail(Errc::Internal, "");
  {
    const bool outermost = resolver_ == nullptr;
    if (outermost) resolver_ = std::make_unique<Resolver>(*this);
    decided = resolver_->decide_move(id, *category, detail::Handler{handler});
    if (outermost) {
      resolver_->cut_views();
      resolver_.reset();
    }
  }
  if (!decided) return std::unexpected(decided.error());
  using What = detail::MoveDecision::What;
  switch (decided->what) {
    case What::Nothing: return {};
    case What::Move: return set_type_category(id, path);
    case What::Replace: {
      // replaceDataType(existing, moved, true): the moved one takes the existing one's place.
      auto r = replace_type(decided->existing, TypeSpec::stored(id), true);
      if (!r) return std::unexpected(r.error());
      return {};
    }
    case What::UseExisting: {
      auto r = replace_type(id, TypeSpec::stored(decided->existing), false);
      if (!r) return std::unexpected(r.error());
      return {};
    }
    case What::Rename:
      // setNameAndCategory(path, getUnusedConflictName(path, moved)).
      return set_type_name_and_category(id, decided->name, path);
  }
  return {};
}

Result<std::int64_t> Editor::copy_type_to(std::int64_t id, const std::vector<std::string>& path, ConflictHandler handler, bool as_copy) {
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  auto to = create_category(path);
  if (!to) return to;
  // PointerDB's and ArrayDB's copy in their own manager is themselves, which can't be renamed or
  // moved (they follow what they point to or hold), and resolve gives back: nothing's made.
  if (const TypeKind kind = program::type_kind(id); kind == TypeKind::Pointer || kind == TypeKind::Array) return id;
  return resolve_made(
      [&](Resolver& r) -> Result<DataTypePtr> {
        auto copy = r.copy_of(id);
        if (!copy) return copy;
        DataType& c = **copy;
        if (c.category == path && as_copy) {
          // renameAsCopy: Copy_of_x becomes Copy_N_of_x, the first N free in the category.
          static const std::regex copied("Copy_(?:\\d+_)*of_(.*)");
          std::smatch m;
          const std::string base = std::regex_match(c.name, m, copied) ? m[1].str() : c.name;
          std::string name;
          for (int i = 1; i < 100; ++i) {
            name = "Copy_" + std::to_string(i) + "_of_" + base;
            if (!type_index_->named.contains({*to, name})) break;
          }
          c.name = name;
          return copy;
        }
        // addDataType: cloned into the category (where it isn't already).
        c.category = path;
        return copy;
      },
      handler);
}

Result<std::int64_t> Editor::add_type_to(const std::vector<std::string>& path, const DataTypePtr& type, ConflictHandler handler) {
  if (type == nullptr) return fail(Errc::InvalidArgument, "no type to add");
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  if (type->category != path) {
    if (auto to = create_category(path); !to) return to;
  }
  return resolve_made(
      [&](Resolver&) -> Result<DataTypePtr> {
        if (type->category == path) return type;
        // dt.clone(mgr), its category set: a pointer's, an array's and a built-in's can't be.
        std::map<const DataType*, DataTypePtr> memo;
        DataTypePtr clone = detail::cloned(type, memo);
        if (clone == type) clone = std::make_shared<DataType>(*type);
        clone->program_id.reset();
        clone->managed = false;
        if (detail::takes_category(*clone)) clone->category = path;
        return clone;
      },
      handler);
}

Result<void> Editor::set_type_description(std::int64_t id, const std::optional<std::string>& description) {
  // setDescription: a composite's and an enum's Comment; nothing for the rest but a built-in,
  // which refuses.
  const TypeKind kind = program::type_kind(id);
  if (kind == TypeKind::Builtin) {
    const program::DataTypeRecord* t = types().find(id);
    const std::string cls = t != nullptr && t->builtin != nullptr ? std::string(t->builtin->class_name) : std::string("BuiltIn");
    return fail(Errc::Unsupported, cls.substr(cls.rfind('.') + 1) + " doesn't allow the description to be changed.");
  }
  if (kind != TypeKind::Composite && kind != TypeKind::Enum) return {};
  const std::string_view table = kind == TypeKind::Composite ? kComposites : kEnums;
  auto row = writer_->get(table, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "Object has been deleted.");
  Record r = **row;
  const db::Value& stored = r.values[1];
  // A composite's is left as it is when it's the same (a null not the same as ""); an enum's is
  // written whatever it was.
  if (kind == TypeKind::Composite && (stored.null ? !description : description && stored.bytes == *description)) return {};
  r.values[1] = description ? string_value(*description) : null_of(FieldKind::String);
  r.values[static_cast<std::size_t>(columns_of(id)->last)] = long_value(now_ms());
  if (auto w = writer_->put(table, r); !w) return w;
  return note_type_change(id);
}

Result<void> Editor::add_enum_value(std::int64_t id, const std::string& name, std::int64_t value, const std::optional<std::string>& comment) {
  if (program::type_kind(id) != TypeKind::Enum) return fail(Errc::InvalidArgument, "java.lang.ClassCastException: not an enum");
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  const bool outermost = resolver_ == nullptr;
  if (outermost) resolver_ = std::make_unique<detail::Resolver>(*this);
  Result<void> done = [&]() -> Result<void> {
    auto view = resolver_->maker().stored(id);
    if (!view) return std::unexpected(view.error());
    if (*view == nullptr) return fail(Errc::NotFound, "Object has been deleted.");
    return resolver_->maker().add_stored_enum_value(**view, name, value, comment);
  }();
  if (outermost) {
    resolver_->cut_views();
    resolver_.reset();
  }
  if (!done) return done;
  return note_type_change(id);
}

Result<void> Editor::remove_enum_value(std::int64_t id, const std::string& name) {
  // EnumDB.remove: the first of its values by that name goes (none, and nothing does); its time is
  // updated either way.
  if (program::type_kind(id) != TypeKind::Enum) return fail(Errc::InvalidArgument, "java.lang.ClassCastException: not an enum");
  auto row = writer_->get(kEnums, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "Object has been deleted.");
  auto keys = writer_->keys_where(kEnumValues, 2, long_value(id));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    auto value = writer_->get(kEnumValues, key);
    if (!value) return std::unexpected(value.error());
    if (!*value || (**value).values[0].bytes != name) continue;
    if (auto gone = writer_->erase(kEnumValues, key); !gone) return std::unexpected(gone.error());
    break;
  }
  Record r = **row;
  r.values[static_cast<std::size_t>(columns_of(id)->last)] = long_value(now_ms());
  if (auto w = writer_->put(kEnums, r); !w) return w;
  return note_type_change(id);
}

Result<std::vector<std::map<std::string, Editor::SettingValue>>> Editor::member_settings(std::int64_t composite) {
  constexpr std::string_view kSettings = "Default Settings", kNames = "Default Settings Names";
  std::vector<std::map<std::string, SettingValue>> out;
  if (writer_->find_table(kComponents) == nullptr) return out;
  auto keys = writer_->keys_where(kComponents, 0, long_value(composite));
  if (!keys) return std::unexpected(keys.error());
  std::vector<Record> parts;
  for (const db::Value& key : *keys) {
    auto c = writer_->get(kComponents, key);
    if (!c) return std::unexpected(c.error());
    if (*c) parts.push_back(**c);
  }
  std::ranges::stable_sort(parts, {}, [](const Record& c) { return c.values.at(6).integer; });
  std::map<std::int64_t, std::string> names;
  if (writer_->find_table(kNames) != nullptr) {
    auto r = writer_->scan(kNames, [&](const Record& row) {
      names[row.key.integer] = row.values[0].bytes;
      return true;
    });
    if (!r) return std::unexpected(r.error());
  }
  for (const Record& part : parts) {
    std::map<std::string, SettingValue>& mine = out.emplace_back();
    if (!keeps_member_settings() || writer_->find_table(kSettings) == nullptr) continue;
    auto rows = writer_->keys_where(kSettings, 0, long_value(part.key.integer));
    if (!rows) return std::unexpected(rows.error());
    for (const db::Value& key : *rows) {
      auto row = writer_->get(kSettings, key);
      if (!row) return std::unexpected(row.error());
      if (!*row) continue;
      const auto n = names.find((**row).values[1].integer);
      if (n == names.end()) continue;
      if (!(**row).values[3].null) {
        mine[n->second] = (**row).values[3].bytes;
      } else {
        mine[n->second] = (**row).values[2].integer;
      }
    }
  }
  return out;
}

Result<void> Editor::set_member_settings(std::int64_t composite, const std::vector<std::map<std::string, SettingValue>>& settings, bool only_changed) {
  constexpr std::string_view kSettings = "Default Settings", kNames = "Default Settings Names";
  if (!keeps_member_settings()) return {};
  auto now = member_settings(composite);
  if (!now) return std::unexpected(now.error());
  auto keys = writer_->keys_where(kComponents, 0, long_value(composite));
  if (!keys) return std::unexpected(keys.error());
  std::vector<Record> parts;
  for (const db::Value& key : *keys) {
    auto c = writer_->get(kComponents, key);
    if (!c) return std::unexpected(c.error());
    if (*c) parts.push_back(**c);
  }
  std::ranges::stable_sort(parts, {}, [](const Record& c) { return c.values.at(6).integer; });
  bool changed = false;
  for (std::size_t i = 0; i < parts.size() && i < settings.size(); ++i) {
    if (only_changed && (*now)[i] == settings[i]) continue;  // hasSameSettings
    const std::int64_t key = parts[i].key.integer;
    for (const auto& [name, value] : (*now)[i]) {
      auto r = clear_setting(kSettings, kNames, key, name);
      if (!r) return std::unexpected(r.error());
      changed = changed || *r;
    }
    for (const auto& [name, value] : settings[i]) {
      auto r = write_setting(kSettings, kNames, key, name, std::optional<SettingValue>(value));
      if (!r) return std::unexpected(r.error());
      changed = changed || *r;
    }
  }
  if (changed) return note_type_change(composite);
  return {};
}

Result<bool> Editor::write_setting(std::string_view table, std::string_view names, std::int64_t association, std::string_view name,
                                   const std::optional<std::variant<std::int64_t, std::string>>& value) {
  // setLong, setString or clearSetting: a string's long is -1, a long's string none.
  if (!value) return clear_setting(table, names, association, name);
  if (std::holds_alternative<std::int64_t>(*value)) return update_setting(table, names, association, name, std::nullopt, std::get<std::int64_t>(*value));
  return update_setting(table, names, association, name, std::get<std::string>(*value), -1);
}

Result<void> Editor::set_default_setting(std::int64_t id, std::optional<int> ordinal, const std::string& name,
                                         const std::optional<std::variant<std::int64_t, std::string>>& value) {
  constexpr std::string_view kSettings = "Default Settings", kNames = "Default Settings Names";
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  if (ordinal) {
    // getComponent(ordinal), then its getDefaultSettings: NO_SETTINGS outside a program
    // (allowsDefaultComponentSettings), which ignores a change.
    if (program::type_kind(id) != TypeKind::Composite) return fail(Errc::InvalidArgument, "java.lang.ClassCastException: not a structure or union");
    auto row = writer_->get(kComposites, long_value(id));
    if (!row) return std::unexpected(row.error());
    if (!*row) return fail(Errc::NotFound, "Object has been deleted.");
    // getNumComponents: a structure's undefined bytes count where it isn't packed; a union's and a
    // packed structure's are their members, whatever the record's count says (UnionDB and a packed
    // StructureDB count their component records).
    int count = static_cast<int>((**row).values[6].integer);
    if ((**row).values[2].integer != 0 || (**row).values[11].integer >= 0) {
      auto members = writer_->find_table(kComponents) != nullptr ? writer_->keys_where(kComponents, 0, long_value(id)) : Result<std::vector<db::Value>>(std::vector<db::Value>{});
      if (!members) return std::unexpected(members.error());
      count = static_cast<int>(members->size());
    }
    if (*ordinal < 0 || *ordinal >= count) return fail(Errc::InvalidArgument, "Index " + std::to_string(*ordinal) + " out of bounds for length " + std::to_string(count));
    if (!keeps_member_settings()) return {};
    // ComponentDBSettings: a defined component (an undefined byte has no record) whose type offers
    // a setting takes any key, by its record's key; dataTypeChanged(parent).
    auto keys = writer_->keys_where(kComponents, 0, long_value(id));
    if (!keys) return std::unexpected(keys.error());
    for (const db::Value& key : *keys) {
      auto c = writer_->get(kComponents, key);
      if (!c) return std::unexpected(c.error());
      if (!*c || (**c).values[6].integer != *ordinal) continue;
      if (program::settings_definitions(types(), (**c).values[2].integer).empty()) return {};
      Result<bool> changed = write_setting(kSettings, kNames, (**c).key.integer, name, value);
      if (!changed) return std::unexpected(changed.error());
      if (!*changed) return {};
      return note_type_change(id);
    }
    return {};
  }
  // ArrayDB's default settings are its element's.
  for (int depth = 0; depth < 64 && program::type_kind(id) == TypeKind::Array; ++depth) {
    const program::DataTypeRecord* a = types().find(id);
    if (a == nullptr) return {};
    id = a->target;
  }
  if (id == 0) return {};  // DEFAULT has none
  if (program::type_kind(id) != TypeKind::Typedef) {
    // Outside a program a built-in's, pointer's or enum's are locked and a composite's or function
    // definition's are NO_SETTINGS: the change is ignored. In a program a built-in's take only the
    // keys of its own settings that aren't TypeDef ones (isBuiltInSettingAllowed), the other DB
    // types' any; dataTypeSettingsChanged.
    if (!keeps_member_settings()) return {};
    const TypeKind kind = program::type_kind(id);
    if (kind == TypeKind::Composite || kind == TypeKind::FunctionDef) return {};
    if (kind == TypeKind::Builtin) {
      const auto allowed = program::instance_settings_definitions(types(), id);
      if (std::ranges::none_of(allowed, [&](const program::SettingDefinition& d) { return d.key == name; })) return {};
    }
    Result<bool> changed = write_setting(kSettings, kNames, id, name, value);
    if (!changed) return std::unexpected(changed.error());
    if (!*changed) return {};
    return note_type_change(id);
  }
  auto row = writer_->get(kTypedefs, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "Object has been deleted.");
  // TypedefDB outside a program allows only its base's typedef settings ("Ignored disallowed
  // setting").
  if (!keeps_member_settings() && !std::ranges::contains(typedef_setting_names(id), name)) return {};
  Result<bool> changed = write_setting(kSettings, kNames, id, name, value);
  if (!changed) return std::unexpected(changed.error());
  if (!*changed) return {};
  // dataTypeSettingsChanged: an auto-named typedef named again, its time updated, its source
  // archive dirty.
  if (auto n = update_auto_name(id); !n) return n;
  auto again = writer_->get(kTypedefs, long_value(id));
  if (!again) return std::unexpected(again.error());
  if (*again) {
    Record r = **again;
    r.values[static_cast<std::size_t>(columns_of(id)->last)] = long_value(now_ms());
    if (auto w = writer_->put(kTypedefs, r); !w) return w;
  }
  return note_type_change(id);
}

Result<std::int64_t> Editor::create_category(const std::vector<std::string>& path) {
  // DataTypeManagerDB.createCategory: what's there, else made a parent at a time.
  for (const std::string& part : path) {
    if (part.empty()) return fail(Errc::InvalidArgument, "Name cannot be null or zero length");
  }
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  const std::size_t before = type_index_->categories.size();
  auto id = category_id(path);
  if (!id) return id;
  if (type_index_->categories.size() != before) {
    if (auto n = note_type_change(std::nullopt); !n) return std::unexpected(n.error());
  }
  return id;
}

namespace {

/// The category at a path from the root, and its parent; none where there's none.
std::optional<std::pair<std::int64_t, std::int64_t>> find_category(const std::map<std::pair<std::int64_t, std::string>, std::int64_t>& categories,
                                                                   const std::vector<std::string>& path) {
  std::int64_t parent = kRootCategory, at = kRootCategory;
  for (const std::string& part : path) {
    const auto it = categories.find({at, part});
    if (it == categories.end()) return std::nullopt;
    parent = at;
    at = it->second;
  }
  return std::pair{at, parent};
}

}  // namespace

Result<void> Editor::rename_category(const std::vector<std::string>& path, const std::string& name) {
  // CategoryDB.setName.
  if (name.empty()) return fail(Errc::InvalidArgument, "Name cannot be null or zero length");
  if (auto r = index_types(); !r) return r;
  const auto found = find_category(type_index_->categories, path);
  if (!found) return fail(Errc::NotFound, "no category " + (path.empty() ? std::string("/") : category_text(kRootCategory)));
  if (path.empty()) return {};  // the root's name is the manager's, not stored
  if (path.back() == name) return {};
  const auto [at, parent] = *found;
  if (type_index_->categories.contains({parent, name})) return fail(Errc::InvalidArgument, "Category named " + name + " already exists");
  auto row = writer_->get(kCategories, long_value(at));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "Object has been deleted.");
  Record r = **row;
  r.values[0] = string_value(name);
  if (auto w = writer_->put(kCategories, r); !w) return w;
  type_index_.reset();
  if (auto i = index_types(); !i) return i;
  return note_type_change(std::nullopt);
}

Result<void> Editor::move_category(const std::vector<std::string>& path, const std::vector<std::string>& to) {
  // CategoryDB.moveCategory, the destination's: a name taken there, then a move into itself.
  if (auto r = index_types(); !r) return r;
  const auto moved = find_category(type_index_->categories, path);
  const auto dest = find_category(type_index_->categories, to);
  if (!moved || !dest) return fail(Errc::NotFound, "no such category");
  const std::string name = path.empty() ? std::string() : path.back();
  if (!path.empty() && type_index_->categories.contains({dest->first, name})) return fail(Errc::InvalidArgument, "Category named " + name + " already exists");
  // isAncestorOrSelf: the destination at or below the one moved.
  if (path.size() <= to.size() && std::equal(path.begin(), path.end(), to.begin())) {
    return fail(Errc::InvalidArgument, "Moved category is an ancestor of destination category!");
  }
  auto row = writer_->get(kCategories, long_value(moved->first));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "Object has been deleted.");
  Record r = **row;
  r.values[1] = long_value(dest->first);
  if (auto w = writer_->put(kCategories, r); !w) return w;
  type_index_.reset();
  if (auto i = index_types(); !i) return i;
  return note_type_change(std::nullopt);
}

namespace {

constexpr std::int64_t kBadType = -2;  // BadDataType's id

}  // namespace

Result<bool> Editor::remove_type(std::int64_t id) { return remove_types({id}); }

Result<bool> Editor::remove_types(const std::vector<std::int64_t>& ids) {
  // DataTypeManagerDB.remove: what isn't the manager's (or DEFAULT, NULL, BAD) stays; the rest are
  // queued, each queued one's users told it goes (a pointer, array or typedef of it goes too, a
  // composite's components of it are BAD, a function definition's parameters and return
  // undefined), and then every one queued is deleted.
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  std::deque<std::int64_t> queue;
  std::set<std::int64_t> queued;
  for (const std::int64_t id : ids) {
    if (id <= 0 || queued.contains(id)) continue;
    const program::DataTypeRecord* t = types().find(id);
    if (t == nullptr && !new_types_.contains(id)) continue;
    queue.push_back(id);
    queued.insert(id);
  }
  if (queue.empty()) return false;
  // The integers defined bit-fields are kept for (blockDataTypeRemoval).
  std::set<std::int64_t> blocked;
  const auto enqueue = [&](std::int64_t parent) {
    if (queued.insert(parent).second) queue.push_back(parent);
  };
  while (!queue.empty()) {
    const std::int64_t t = queue.front();
    queue.pop_front();
    const std::string display = types().display_name(t);
    // getParentDataTypes: its DT_PARENT_CHILD rows; a built-in's users are every type, as a
    // built-in that isn't a DB object tells them all.
    std::vector<std::int64_t> parents;
    if (program::type_kind(t) == TypeKind::Builtin) {
      for (const program::DataTypeRecord& r : types().all()) {
        const auto holds = [&](const program::TypeComponent& c) {
          if (c.type == t) return true;
          const auto bits = types().bitfield(c.type);
          return bits && bits->base == t;
        };
        const bool uses = r.target == t || std::ranges::any_of(r.components, holds) ||
                          std::ranges::any_of(r.params, [&](const program::TypeParameter& p) { return p.type == t; });
        if (uses && r.id != t) parents.push_back(r.id);
      }
    } else if (writer_->find_table(kParentChild) != nullptr) {
      auto keys = writer_->keys_where(kParentChild, 1, long_value(t));
      if (!keys) return std::unexpected(keys.error());
      for (const db::Value& key : *keys) {
        auto row = writer_->get(kParentChild, key);
        if (!row) return std::unexpected(row.error());
        if (*row && std::ranges::find(parents, (**row).values[0].integer) == parents.end()) parents.push_back((**row).values[0].integer);
      }
      for (const db::Value& key : *keys) {
        if (auto gone = writer_->erase(kParentChild, key); !gone) return std::unexpected(gone.error());
      }
    }
    for (const std::int64_t p : parents) {
      if (queued.contains(p)) continue;  // going too: it doesn't listen
      switch (program::type_kind(p)) {
        case TypeKind::Pointer:
        case TypeKind::Array:
        case TypeKind::Typedef: enqueue(p); break;
        case TypeKind::Composite:
          if (auto r = components_deleted(p, t, display, blocked); !r) return std::unexpected(r.error());
          break;
        case TypeKind::FunctionDef:
          if (auto r = parameters_deleted(p, t, display); !r) return std::unexpected(r.error());
          break;
        default: break;
      }
    }
  }
  for (const std::int64_t t : queued) {
    // "retained for use by defined bitfields": its users were told all the same.
    if (blocked.contains(t)) continue;
    if (program::type_kind(t) == TypeKind::Builtin) {
      // A built-in's record and settings.
      if (auto gone = writer_->erase("Built-in datatypes", long_value(t)); !gone) return std::unexpected(gone.error());
      new_types_.erase(t);
      continue;
    }
    if (auto r = delete_type(t); !r) return std::unexpected(r.error());
  }
  type_index_.reset();
  if (auto i = index_types(); !i) return std::unexpected(i.error());
  if (auto n = note_type_change(std::nullopt); !n) return std::unexpected(n.error());
  return true;
}

Result<void> Editor::components_deleted(std::int64_t composite, std::int64_t gone, const std::string& display, std::set<std::int64_t>& blocked) {
  // StructureDB and UnionDB.dataTypeDeleted: each component of it BAD, where it was and as long,
  // its settings gone, its comment saying so; then a packed one repacked. A bit-field on it isn't
  // destroyed: its primitive integer is kept from removal, and becomes its base if it isn't the
  // one that goes.
  auto keys = writer_->keys_where(kComponents, 0, long_value(composite));
  if (!keys) return std::unexpected(keys.error());
  bool changed = false;
  const auto noted = [&](const db::Value& old) {
    const bool blank = old.null || old.bytes.find_first_not_of(" \t\n\r\f\v") == std::string::npos;
    return string_value("Type '" + display + "' was deleted" + (blank ? std::string() : "; " + old.bytes));
  };
  for (const db::Value& key : *keys) {
    auto row = writer_->get(kComponents, key);
    if (!row) return std::unexpected(row.error());
    if (!*row) continue;
    Record c = **row;
    const std::int64_t type = c.values[2].integer;
    if (program::type_kind(type) == TypeKind::BitField) {
      // getBaseDataType() == dt: the base as it reads now (int, which no type is, for a typedef
      // that's no longer of an integer or an enum).
      auto base = bitfield_base(type);
      if (!base) return std::unexpected(base.error());
      if (*base != gone) continue;
      auto primitive = bitfield_primitive(gone);
      if (!primitive) return std::unexpected(primitive.error());
      blocked.insert(*primitive);
      if (*primitive == gone) continue;
      // updateBitFieldDataType: the primitive, if the bit-field's bits fit in it.
      const auto v = static_cast<std::uint64_t>(type);
      const int declared = static_cast<int>(v & 0xff), bit_offset = static_cast<int>((v >> 8) & 0xff);
      const int old_length = type_length(TypeSpec::stored(gone)), length = type_length(TypeSpec::stored(*primitive));
      if (std::min(declared, 8 * old_length) > 8 * length) continue;
      c.values[2] = long_value(program::layout::bitfield_id(*primitive, declared, std::min(declared, 8 * length), bit_offset));
      c.values[4] = noted(c.values[4]);
      if (auto w = writer_->put(kComponents, c); !w) return w;
      changed = true;
      continue;
    }
    if (type != gone) continue;
    c.values[2] = long_value(kBadType);
    c.values[4] = noted(c.values[4]);
    if (auto w = writer_->put(kComponents, c); !w) return w;
    if (auto s = remove_settings(c.key.integer); !s) return s;
    changed = true;
  }
  if (!changed) return {};
  auto record = writer_->get(kComposites, long_value(composite));
  if (!record) return std::unexpected(record.error());
  if (!*record) return {};
  Record r = **record;
  r.values[static_cast<std::size_t>(columns_of(composite)->last)] = long_value(now_ms());
  if (auto w = writer_->put(kComposites, r); !w) return w;
  if (r.values[11].integer >= 0) {
    const bool outermost = resolver_ == nullptr;
    if (outermost) resolver_ = std::make_unique<detail::Resolver>(*this);
    Result<void> packed = resolver_->repack(composite);
    if (outermost) {
      resolver_->cut_views();
      resolver_.reset();
    }
    if (!packed) return packed;
  }
  return note_type_change(composite);
}

Result<std::optional<std::int64_t>> Editor::bitfield_base(std::int64_t bitfield) {
  // getTypeDef, getEnum and getIntegerType.
  const std::optional<std::int64_t> base = program::layout::bitfield_base(bitfield);
  if (!base) return std::nullopt;
  std::int64_t at = *base;
  for (int depth = 0; depth < 64; ++depth) {
    const TypeKind kind = program::type_kind(at);
    const std::string_view table = kind == TypeKind::Typedef ? kTypedefs : kind == TypeKind::Enum ? kEnums : kind == TypeKind::Builtin ? kBuiltins : std::string_view();
    if (table.empty() || writer_->find_table(table) == nullptr) return std::nullopt;
    auto row = writer_->get(table, long_value(at));
    if (!row) return std::unexpected(row.error());
    if (!*row) return std::nullopt;
    if (kind == TypeKind::Enum) return base;
    if (kind == TypeKind::Builtin) {
      const auto& builtins = profile().builtins;
      const std::string_view cls = compat::translated_class((**row).values.at(1).bytes);
      const auto it = std::ranges::lower_bound(builtins, cls, {}, &compat::BuiltinType::class_name);
      return it != builtins.end() && it->class_name == cls && compat::is_integer(*it) ? base : std::nullopt;
    }
    at = (**row).values.at(0).integer;  // getBaseDataType: every typedef followed
  }
  return std::nullopt;
}

Result<std::int64_t> Editor::bitfield_primitive(std::int64_t base) {
  // BitFieldDataType.getPrimitiveBaseDataType: through typedefs to an integer; an enum's is
  // AbstractIntegerDataType.getUnsignedDataType of its length, which blockDataTypeRemoval needs to
  // be this manager's (one the data organization doesn't name never is).
  std::int64_t at = base;
  for (int depth = 0; depth < 64 && program::type_kind(at) == TypeKind::Typedef; ++depth) {
    auto row = writer_->get(kTypedefs, long_value(at));
    if (!row) return std::unexpected(row.error());
    if (!*row) return fail(Errc::NotFound, "no data type " + std::to_string(at));
    at = (**row).values[0].integer;
  }
  if (program::type_kind(at) != TypeKind::Enum) return at;
  auto row = writer_->get(kEnums, long_value(at));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "no data type " + std::to_string(at));
  const int size = static_cast<int>((**row).values[3].integer);
  if (size < 1 || (size > 8 && size != 16)) return fail(Errc::InvalidArgument, "java.lang.ClassCastException: the unsigned type of an enum of " + std::to_string(size) + " bytes isn't an integer");
  const compat::DataOrganization& org = types().organization();
  std::string name;
  if (size == org.int_size) {
    name = "uint";
  } else if (size == org.short_size) {
    name = "ushort";
  } else if (size == org.long_size) {
    name = "ulong";
  } else if (size == org.long_long_size) {
    name = "ulonglong";
  }
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  const auto it = name.empty() ? type_index_->builtins.end() : type_index_->builtins.find(name);
  if (it == type_index_->builtins.end()) return fail(Errc::InvalidArgument, "Datatype instance is not associated with this manager");
  return it->second;
}

Result<void> Editor::parameters_deleted(std::int64_t definition, std::int64_t gone, const std::string& display) {
  // FunctionDefinitionDB.dataTypeDeleted: a parameter of it undefined (DEFAULT, one byte), its
  // comment saying so; a return of it DEFAULT.
  if (writer_->find_table(kParameters) != nullptr) {
    auto keys = writer_->keys_where(kParameters, 0, long_value(definition));
    if (!keys) return std::unexpected(keys.error());
    for (const db::Value& key : *keys) {
      auto row = writer_->get(kParameters, key);
      if (!row) return std::unexpected(row.error());
      if (!*row || (**row).values[1].integer != gone) continue;
      Record p = **row;
      const db::Value& old = p.values[3];
      const bool blank = old.null || old.bytes.find_first_not_of(" \t\n\r\f\v") == std::string::npos;
      p.values[1] = long_value(0);
      p.values[3] = string_value("Type '" + display + "' was deleted" + (blank ? std::string() : "; " + old.bytes));
      p.values[5] = int_value(1);
      if (auto w = writer_->put(kParameters, p); !w) return w;
    }
  }
  auto record = writer_->get(kFunctionDefs, long_value(definition));
  if (!record) return std::unexpected(record.error());
  if (*record && (**record).values[3].integer == gone) {
    Record r = **record;
    r.values[3] = long_value(0);
    r.values[static_cast<std::size_t>(columns_of(definition)->last)] = long_value(now_ms());
    if (auto w = writer_->put(kFunctionDefs, r); !w) return w;
  }
  return {};
}

Result<void> Editor::remove_settings(std::int64_t association) {
  constexpr std::string_view kSettings = "Default Settings";
  if (writer_->find_table(kSettings) == nullptr) return {};
  auto keys = writer_->keys_where(kSettings, 0, long_value(association));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    if (auto gone = writer_->erase(kSettings, key); !gone) return std::unexpected(gone.error());
  }
  return {};
}

Result<bool> Editor::remove_category(const std::vector<std::string>& path) {
  // Category.removeCategory, its parent's: the categories below it first (by name, where Java's
  // order is its map's), then every type in it removed together, then the category.
  if (path.empty()) return fail(Errc::InvalidArgument, "the root category has no parent to remove it from");
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  // The parent's to remove it from, which has to be there; then the child, which needn't.
  std::int64_t at = kRootCategory;
  for (std::size_t i = 0; i < path.size(); ++i) {
    const auto it = type_index_->categories.find({at, path[i]});
    if (it == type_index_->categories.end()) {
      if (i + 1 == path.size()) return false;
      return fail(Errc::NotFound, "no category " + path[i]);
    }
    at = it->second;
  }
  std::vector<std::string> children;
  for (const auto& [key, id] : type_index_->categories) {
    if (key.first == at) children.push_back(key.second);
  }
  for (const std::string& child : children) {
    std::vector<std::string> below = path;
    below.push_back(child);
    if (auto r = remove_category(below); !r) return r;
  }
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  std::vector<std::int64_t> inside;
  for (const auto& [key, id] : type_index_->named) {
    if (key.first == at) inside.push_back(id);
  }
  for (const auto& [table, col] : {std::pair{kArrays, 3}, std::pair{kPointers, 1}}) {
    if (writer_->find_table(table) == nullptr) continue;
    auto keys = writer_->keys_where(table, col, long_value(at));
    if (!keys) return std::unexpected(keys.error());
    for (const db::Value& key : *keys) inside.push_back(key.integer);
  }
  if (!inside.empty()) {
    if (auto r = remove_types(inside); !r) return r;
  }
  if (auto gone = writer_->erase(kCategories, long_value(at)); !gone) return std::unexpected(gone.error());
  type_index_.reset();
  if (auto i = index_types(); !i) return std::unexpected(i.error());
  if (auto n = note_type_change(std::nullopt); !n) return std::unexpected(n.error());
  return true;
}

Result<void> Editor::check_replacement(const TypeSpec& type) {
  // DataTypeUtilities.checkValidReplacementDataType: a DB object passes; a built-in (which isn't
  // one) mayn't be void, the default, a factory or dynamic one.
  const compat::BuiltinType* builtin = nullptr;
  std::string name;
  if (type.kind == TypeSpec::Kind::Stored) {
    if (type.id == 0) return fail(Errc::InvalidArgument, "Replacement data type may not be 'default' undefined data type");
    if (program::type_kind(type.id) != TypeKind::Builtin) return {};
    const program::DataTypeRecord* t = types().find(type.id);
    if (t != nullptr) builtin = t->builtin;
    name = types().name(type.id);
  } else if (type.kind == TypeSpec::Kind::Builtin) {
    builtin = type.builtin;
    name = builtin != nullptr ? std::string(builtin->name) : std::string();
  } else {
    return {};
  }
  if (builtin == nullptr) return {};
  const std::string_view cls = builtin->class_name;
  if (cls.ends_with(".VoidDataType")) return fail(Errc::InvalidArgument, "Replacement data type may not be 'void' data type");
  if (cls.ends_with(".DefaultDataType")) return fail(Errc::InvalidArgument, "Replacement data type may not be 'default' undefined data type");
  if (builtin->repr == "FactoryStructureDataType") return fail(Errc::InvalidArgument, "Replacement data type may not be a Factory data type: " + name);
  const auto i = static_cast<std::size_t>(std::max(0, types().organization_index()));
  if (i < builtin->length.size() && builtin->length[i] < 0) return fail(Errc::InvalidArgument, "Replacement data type may not be a Dynamic data type: " + name);
  return {};
}

Result<std::int64_t> Editor::replace_type(std::int64_t existing, const TypeSpec& replacement, bool update_category) {
  // DataTypeManagerDB.replaceDataType.
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  if (existing <= 0 || (types().find(existing) == nullptr && !new_types_.contains(existing))) {
    return fail(Errc::InvalidArgument, "Datatype to replace is not contained in this datatype manager.");
  }
  if (auto r = check_replacement(TypeSpec::stored(existing)); !r) return std::unexpected(r.error());
  if (auto r = check_replacement(replacement); !r) return std::unexpected(r.error());
  // checkForInvalidFunctionDefinitionReplacement, each through its typedefs.
  const auto function = [&](const TypeSpec& t) {
    if (t.kind != TypeSpec::Kind::Stored || t.id <= 0) return false;
    return program::type_kind(types().typedef_base(t.id)) == TypeKind::FunctionDef;
  };
  const std::string existing_name = types().name(existing);
  const std::string replacement_name = replacement.kind == TypeSpec::Kind::Stored ? types().name(replacement.id) : std::string();
  if (function(TypeSpec::stored(existing)) && !function(replacement)) {
    return fail(Errc::InvalidArgument, "Existing function definition \"" + existing_name + "\" may not be replaced with \"" + replacement_name + "\"");
  }
  if (!function(TypeSpec::stored(existing)) && function(replacement)) {
    return fail(Errc::InvalidArgument, "Existing data type \"" + existing_name + "\" may not be replaced with function definition \"" + replacement_name + "\"");
  }
  const std::string category = types().type_category(existing);
  std::vector<std::string> path;
  for (std::size_t at = 1; at < category.size();) {
    const std::size_t slash = category.find('/', at);
    path.push_back(category.substr(at, slash == std::string::npos ? std::string::npos : slash - at));
    at = slash == std::string::npos ? category.size() : slash + 1;
  }
  // One that isn't the manager's yet: cloned into the replaced one's category, then resolved.
  std::int64_t resolved = 0;
  bool fixup = false;
  if (replacement.kind == TypeSpec::Kind::Stored && replacement.id > 0) {
    resolved = replacement.id;
  } else {
    auto made = resolve_made(
        [&](detail::Resolver& r) -> Result<DataTypePtr> {
          auto t = r.of(replacement);
          if (!t) return t;
          if (*t != nullptr && ((*t)->kind == DataType::Kind::Structure || (*t)->kind == DataType::Kind::Union || (*t)->kind == DataType::Kind::Enum ||
                                (*t)->kind == DataType::Kind::Typedef || (*t)->kind == DataType::Kind::Function)) {
            (*t)->category = path;
            fixup = (*t)->name == existing_name;
          }
          return t;
        },
        ConflictHandler::Default);
    if (!made) return made;
    resolved = *made;
  }
  if (resolved == existing) return existing;
  // replace: not with what depends on it (a pointer, array or typedef of it, however deep). Read
  // from the records: the pointer or array resolve just made isn't in the view until the step ends.
  const auto target_of = [&](std::int64_t id) -> Result<std::optional<std::int64_t>> {
    const TypeKind k = program::type_kind(id);
    const std::string_view table = k == TypeKind::Pointer ? kPointers : k == TypeKind::Array ? kArrays : k == TypeKind::Typedef ? kTypedefs : std::string_view();
    if (table.empty()) return std::nullopt;
    auto row = writer_->get(table, long_value(id));
    if (!row) return std::unexpected(row.error());
    if (!*row || (**row).values.at(0).integer < 0) return std::nullopt;
    return (**row).values.at(0).integer;
  };
  for (std::int64_t at = resolved, depth = 0; depth < 64; ++depth) {
    auto target = target_of(at);
    if (!target) return std::unexpected(target.error());
    if (!*target) break;
    if (**target == existing) {
      auto name = stored_type_name(resolved);
      if (!name) return std::unexpected(name.error());
      return fail(Errc::InvalidArgument, "Replace failed: " + *name + " depends on " + types().display_name(existing));
    }
    at = **target;
  }
  {
    const bool outermost = resolver_ == nullptr;
    if (outermost) resolver_ = std::make_unique<detail::Resolver>(*this);
    Result<void> done = resolver_->replace(existing, resolved);
    if (outermost) {
      if (done) {
        if (auto f = resolver_->finish(resolved, detail::Handler{ConflictHandler::Default}); !f) done = std::unexpected(f.error());
      }
      resolver_->cut_views();
      resolver_.reset();
    }
    if (!done) return std::unexpected(done.error());
  }
  type_index_.reset();
  if (auto i = index_types(); !i) return std::unexpected(i.error());
  if (fixup) {
    // Its own name back, its change time as it was (an error only logged, in Java).
    std::optional<std::int64_t> last;
    if (const auto c = columns_of(resolved)) {
      auto row = writer_->get(c->table, long_value(resolved));
      if (row && *row) last = (**row).values[static_cast<std::size_t>(c->last)].integer;
    }
    if (auto n = set_type_name(resolved, existing_name); n && last) {
      (void)set_type_times(resolved, *last, std::nullopt);
      (void)note_type_change(resolved);
    }
  }
  if (update_category && types().type_category(resolved) != category) (void)set_type_category(resolved, path);
  return resolved;
}

}  // namespace geryon::edit
