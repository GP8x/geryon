// Functions (FunctionManagerDB, FunctionDB, FunctionVariables, VariableDB, VariableUtilities). A
// function's symbol id keys its Function Data record. Its parameters and locals are symbols
// inside it, and the storage they name is a row of Variable Storage that all may share.

#include <algorithm>
#include <cctype>
#include <array>
#include <cstdio>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "geryon/edit/editor.hh"
#include "geryon/program/data.hh"
#include "function_records.hh"
#include "type_resolve.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/prototype.hh"
#include "range_map.hh"
#include "records.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::Address;
using program::VariableStorage;

namespace {

// generic.algorithms.CRC64.
std::int64_t crc64(std::string_view text) {
  static const auto table = [] {
    std::array<std::uint64_t, 256> t{};
    for (std::uint64_t b = 0; b < 256; ++b) {
      std::uint64_t r = b;
      for (int i = 0; i < 8; ++i) r = (r & 1) != 0 ? (r >> 1) ^ 0xC96C5795D7870F42ULL : r >> 1;
      t[static_cast<std::size_t>(b)] = r;
    }
    return t;
  }();
  std::uint64_t crc = ~std::uint64_t{0};
  for (const char c : text) crc = table[(static_cast<unsigned char>(c) ^ crc) & 0xff] ^ (crc >> 8);
  return static_cast<std::int64_t>(~crc);
}

bool storage_valid(const VariableStorage& s) { return s.kind == VariableStorage::Kind::Varnodes; }

bool overlaps(const program::Varnode& a, const program::Varnode& b) {
  if (a.address.space != b.address.space) return false;
  // The last bytes, since a stack offset can run up to the top of the space.
  const auto a_last = a.address.offset + static_cast<std::uint64_t>(a.size) - 1, b_last = b.address.offset + static_cast<std::uint64_t>(b.size) - 1;
  return a.address.offset <= b_last && b.address.offset <= a_last;
}

// VariableStorage.intersects.
bool intersect(const VariableStorage& a, const VariableStorage& b) {
  if (!storage_valid(a) || !storage_valid(b)) return false;
  for (const program::Varnode& x : a.varnodes) {
    for (const program::Varnode& y : b.varnodes) {
      if (overlaps(x, y)) return true;
    }
  }
  return false;
}

}  // namespace

/// A function's variables, as the transaction sees them.
// --- Storage ---------------------------------------------------------------------------------

Result<std::int64_t> Editor::storage_key(const VariableStorage& storage) {
  const std::string text = program::serialize_storage(storage);
  const std::int64_t hash = crc64(text);
  auto found = writer_->keys_where(kVariableStorage, static_cast<int>(kStorageHash), long_value(hash));
  if (!found) return std::unexpected(found.error());
  std::int64_t key = 0;
  if (!found->empty()) {
    key = found->front().integer;
  } else {
    auto next = writer_->next_key(kVariableStorage);
    if (!next) return std::unexpected(next.error());
    key = std::max<std::int64_t>(*next, 1);
    Record r;
    r.key = long_value(key);
    r.values = {long_value(hash), string_value(text)};
    if (auto w = writer_->put(kVariableStorage, r); !w) return std::unexpected(w.error());
  }
  const Address address{program_->addresses().variable_space(), static_cast<std::uint64_t>(key)};
  return *program_->address_map().key_of(address);
}

Result<VariableStorage> Editor::storage_of(const Record& variable) {
  const Address address = program_->decode(variable.values[kAddress].integer);
  const bool param = static_cast<int>(variable.values[kType].integer) == parameter_type_;
  VariableStorage bad;
  bad.kind = param ? VariableStorage::Kind::Unassigned : VariableStorage::Kind::Bad;
  if (!address.valid() || address.space != program_->addresses().variable_space()) return bad;
  auto row = writer_->get(kVariableStorage, long_value(static_cast<std::int64_t>(address.offset)));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return bad;
  return program::parse_storage((**row).values[kStorageText].bytes, program_->addresses());
}

// --- Finding functions -----------------------------------------------------------------------

Result<std::optional<std::int64_t>> Editor::function_holding(Address address) {
  RangeMap body = scope_map();
  auto value = body.value_at(address);
  if (!value) return std::unexpected(value.error());
  if (!value->has_value()) return std::optional<std::int64_t>{};
  for (std::int64_t id = (**value).integer; id != kGlobalNamespace;) {
    auto r = symbol(id);
    if (!r) return std::unexpected(r.error());
    if (static_cast<int>(r->values[kType].integer) == function_type_) return std::optional<std::int64_t>{id};
    id = r->values[kParent].integer;
  }
  return std::optional<std::int64_t>{};
}

Result<std::vector<std::int64_t>> Editor::functions_holding(const program::AddressSet& set) {
  RangeMap map = scope_map();
  std::vector<std::int64_t> out;
  for (const program::AddressSet::Range& r : set.ranges()) {
    auto held = map.values_in(r.first, r.last);
    if (!held) return std::unexpected(held.error());
    for (const db::Value& value : *held) {
      for (std::int64_t id = value.integer; id != kGlobalNamespace;) {
        auto s = symbol(id);
        if (!s) return std::unexpected(s.error());
        if (static_cast<int>(s->values[kType].integer) == function_type_) {
          if (std::ranges::find(out, id) == out.end()) out.push_back(id);
          break;
        }
        id = s->values[kParent].integer;
      }
    }
  }
  return out;
}

std::string overlapping_function(Address entry) {
  return "Unable to create function at " + program::ghidra_address_string(entry) + " due to overlap with another namespace";
}

std::string overlapping_function(Address entry, Address first, Address last) {
  return "Unable to create function at " + program::ghidra_address_string(entry) + " due to overlap with range [" + program::ghidra_address_string(first) +
         "," + program::ghidra_address_string(last) + "]";
}

bool is_overlapping_function(const Error& error) {
  return error.code == Errc::InvalidArgument && error.message.starts_with("Unable to create function at ") &&
         error.message.find(" due to overlap with ") != std::string::npos;
}

Result<std::optional<Address>> Editor::next_symbol_address(Address from) {
  // The space's keys in address order (AddressIndexPrimaryKeyIterator), each run searched through
  // the address index from where `from` falls in it.
  for (const program::AddressMap::KeyRange& range : program_->address_map().key_ranges(from.space)) {
    const std::uint64_t last = range.first + static_cast<std::uint64_t>(range.last_key - range.first_key);
    if (last < from.offset) continue;
    const std::int64_t start = range.first_key + static_cast<std::int64_t>(from.offset > range.first ? from.offset - range.first : 0);
    auto found = writer_->index_at_or_after(kSymbols, static_cast<int>(kAddress), long_value(start));
    if (!found) return std::unexpected(found.error());
    if (!*found || (*found)->first.integer > range.last_key) continue;
    const Address at = program_->address_map().decode((*found)->first.integer);
    if (program_->block_at(at) == nullptr) return std::optional<Address>{};
    return std::optional<Address>{at};
  }
  return std::optional<Address>{};
}

Result<std::optional<std::int64_t>> Editor::function_at(Address entry) {
  auto key = program_->address_map().key_of(entry);
  if (!key) return std::optional<std::int64_t>{};
  auto here = symbols_at(*key);
  if (!here) return std::unexpected(here.error());
  for (const Record& r : *here) {
    if (static_cast<int>(r.values[kType].integer) == function_type_) return std::optional<std::int64_t>{r.key.integer};
  }
  return std::optional<std::int64_t>{};
}

detail::RangeMap Editor::scope_map() {
  return RangeMap(*writer_, *program_, "SCOPE ADDRESSES", db::FieldKind::Long, true, [this](Address a) { return address_key(a); });
}

// FunctionManagerDB.setThunkedFunction.
Result<void> Editor::set_thunked_function(std::int64_t id, std::optional<std::int64_t> target) {
  const db::Value key = long_value(id);
  if (!target) {
    if (writer_->find_table(kThunkFunctions) == nullptr) return {};
    auto end = thunk_end(id);
    if (!end) return std::unexpected(end.error());
    if (*end == id) return {};
    auto gone = writer_->erase(kThunkFunctions, key);
    if (!gone) return std::unexpected(gone.error());
    return {};
  }
  std::int64_t end = *target;
  for (int depth = 0; end != id && depth < 256 && writer_->find_table(kThunkFunctions) != nullptr; ++depth) {
    auto link = writer_->get(kThunkFunctions, long_value(end));
    if (!link) return std::unexpected(link.error());
    if (!link->has_value()) break;
    end = (**link).values[0].integer;
  }
  if (end == id) return fail(Errc::InvalidArgument, "Cannot create a thunk function which results in loop to itself");
  Record row;
  row.key = key;
  row.values = {long_value(*target)};
  function_changed(id, false);
  return writer_->put(kThunkFunctions, row);
}

// What a thunk's edits really change: FunctionDB passes them on to what it thunks. Removing a
// function only removes one of its thunks, and the others are ordinary functions until undo brings
// it back (FunctionManagerDB.getThunkedFunction).
Result<std::int64_t> Editor::thunk_end(std::int64_t id) {
  if (writer_->find_table(kThunkFunctions) == nullptr) return id;
  for (int depth = 0; depth < 64; ++depth) {
    auto link = writer_->get(kThunkFunctions, long_value(id));
    if (!link) return std::unexpected(link.error());
    if (!link->has_value()) return id;
    auto target = writer_->get(kFunctionData, long_value((**link).values[0].integer));
    if (!target) return std::unexpected(target.error());
    if (!target->has_value()) return id;
    id = (**link).values[0].integer;
  }
  return fail(Errc::InvalidArgument, "that thunk goes round in a loop");
}

Result<Record> Editor::function_data(std::int64_t id) {
  auto r = writer_->get(kFunctionData, long_value(id));
  if (!r) return std::unexpected(r.error());
  if (!r->has_value()) return fail(Errc::NotFound, "no function with that id");
  return **r;
}

Result<std::unique_ptr<Editor::FunctionVariables>> Editor::variables_of(std::int64_t id) {
  auto out = std::make_unique<FunctionVariables>();
  auto children = writer_->keys_where(kSymbols, static_cast<int>(kParent), long_value(id));
  if (!children) return std::unexpected(children.error());
  for (const db::Value& child : *children) {
    auto r = symbol(child.integer);
    if (!r) return std::unexpected(r.error());
    const int type = static_cast<int>(r->values[kType].integer);
    if (type == parameter_type_) out->params.push_back(std::move(*r));
    if (type == local_type_) out->locals.push_back(std::move(*r));
  }
  std::ranges::stable_sort(out->params, {}, [](const Record& r) { return r.values[kVariableOffset].integer; });
  return out;
}

Result<std::vector<std::pair<Address, Address>>> Editor::body_of(std::int64_t id) {
  std::vector<std::pair<Address, Address>> out;
  const std::string table = "Range Map - SCOPE ADDRESSES";
  if (writer_->find_table(table) == nullptr) return out;
  auto keys = writer_->keys_where(table, 1, long_value(id));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    auto r = writer_->get(table, key);
    if (!r) return std::unexpected(r.error());
    if (r->has_value()) out.emplace_back(program_->decode(key.integer), program_->decode((**r).values[0].integer));
  }
  return out;
}

Result<std::optional<std::int64_t>> Editor::find_variable(std::int64_t function, std::string_view name) {
  auto end = thunk_end(function);
  if (!end) return std::unexpected(end.error());
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  for (const auto* list : {&(*variables)->params, &(*variables)->locals}) {
    if (list == &(*variables)->locals && *end != function) break;  // a thunk shows its target's parameters only
    for (const Record& r : *list) {
      auto storage = storage_of(r);
      if (!storage) return std::unexpected(storage.error());
      if (variable_name(r, *storage) == name) return std::optional<std::int64_t>{r.key.integer};
    }
  }
  return std::optional<std::int64_t>{};
}

Result<std::vector<Editor::VariableView>> Editor::function_variables(std::int64_t id) {
  std::vector<VariableView> out;
  auto variables = variables_of(id);
  if (!variables) return std::unexpected(variables.error());
  auto data = function_data(id);
  if (!data) return std::unexpected(data.error());
  std::optional<DynamicLayout> layout;
  if ((data->values[kFunctionFlags].integer & kCustomStorage) == 0) {
    auto made = dynamic_layout(id, *data);
    if (!made) return std::unexpected(made.error());
    layout = std::move(*made);
    for (const NewVariable& a : layout->autos) out.push_back(VariableView{a.name, a.storage, 0, false, false});
  }
  const auto undefined = [&](const Record& r) { return program::is_undefined_type(types(), r.values[kDataType].integer); };
  for (std::size_t i = 0; i < (*variables)->params.size(); ++i) {
    const Record& p = (*variables)->params[i];
    VariableStorage storage;
    if (layout) {
      if (i < layout->params.size()) storage = layout->params[i];
    } else {
      auto s = storage_of(p);
      if (!s) return std::unexpected(s.error());
      storage = *s;
    }
    out.push_back(VariableView{variable_name(p, storage), storage, 0, false, undefined(p)});
  }
  for (const Record& l : (*variables)->locals) {
    auto storage = storage_of(l);
    if (!storage) return std::unexpected(storage.error());
    out.push_back(VariableView{variable_name(l, *storage), *storage, static_cast<int>(l.values[kVariableOffset].integer), true, undefined(l)});
  }
  return out;
}

Result<std::optional<program::VarType>> Editor::class_struct_now(std::int64_t function) {
  // FunctionManager::class_struct's rules, read from this step's records.
  const auto escape = [](std::string_view name) {
    std::string out;
    for (const char c : name) {
      if (c == '/') out += '\\';
      out += c;
    }
    return out;
  };
  auto f = symbol(function);
  if (!f) return std::unexpected(f.error());
  const std::int64_t cls_id = parent_of(*f);
  if (cls_id == kGlobalNamespace) return std::optional<program::VarType>{};
  auto cls = symbol(cls_id);
  if (!cls) return std::unexpected(cls.error());
  if (static_cast<int>(cls->values[kType].integer) != class_type_) return std::optional<program::VarType>{};
  const std::string name = symbol_name(*cls);
  std::vector<Record> chain;
  for (std::int64_t at = parent_of(*cls); at != kGlobalNamespace && chain.size() < 64;) {
    auto ns = symbol(at);
    if (!ns) return std::unexpected(ns.error());
    chain.push_back(*ns);
    at = parent_of(*ns);
  }
  std::ranges::reverse(chain);
  std::string parent_path;
  for (const Record& ns : chain) {
    if (static_cast<int>(ns.values[kType].integer) != library_type_) parent_path += "/" + escape(symbol_name(ns));
  }
  const std::string class_path = parent_path + "/" + escape(name);
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  // The Preferred Root Namespace Category as this step has it: findPreferredDataType looks below
  // it first (the parent's path, then the class's), and a placeholder goes below it.
  std::optional<std::string> root;
  {
    auto option = writer_->get("Property Table", string_value("Program Information.Preferred Root Namespace Category"));
    if (!option) return std::unexpected(option.error());
    if (*option && !(**option).values.empty()) root = program::preferred_root_category_of((**option).values[0].bytes);
  }
  if (root) {
    // CategoryPath's elements: split at the unescaped delimiters, unescaped.
    std::vector<std::string> base;
    std::string part;
    for (std::size_t i = 1; i <= root->size(); ++i) {
      if (i == root->size() || ((*root)[i] == '/' && (*root)[i - 1] != '\\')) {
        if (!part.empty()) base.push_back(part);
        part.clear();
        continue;
      }
      if ((*root)[i] == '\\' && i + 1 < root->size() && (*root)[i + 1] == '/') continue;
      part += (*root)[i];
    }
    // getPathList(true): the namespaces below the innermost library.
    std::vector<std::string> names;
    for (const Record& ns : chain) {
      if (static_cast<int>(ns.values[kType].integer) == library_type_) {
        names.clear();
      } else {
        names.push_back(symbol_name(ns));
      }
    }
    for (int with_class = 0; with_class < 2; ++with_class) {
      std::vector<std::string> category = base;
      category.insert(category.end(), names.begin(), names.end());
      if (with_class != 0) category.push_back(name);
      auto at = type_at_path(category, name);
      if (!at) return std::unexpected(at.error());
      if (!*at || program::type_kind(**at) != program::TypeKind::Composite) continue;
      auto rec = writer_->get("Composite Data Types", long_value(**at));
      if (!rec) return std::unexpected(rec.error());
      if (*rec && (**rec).values[2].integer == 0) return std::optional<program::VarType>{program::VarType::stored(**at)};
    }
  }
  std::map<std::int64_t, std::pair<std::string, std::int64_t>> categories;  // id -> name, parent
  for (const auto& [key, id] : type_index_->categories) categories[id] = {key.second, key.first};
  const auto category_path = [&](std::int64_t category) {
    std::vector<std::string> parts;
    for (int depth = 0; category != 0 && depth < 64; ++depth) {
      const auto it = categories.find(category);
      if (it == categories.end()) break;
      parts.push_back(escape(it->second.first));
      category = it->second.second;
    }
    std::string out;
    for (auto it = parts.rbegin(); it != parts.rend(); ++it) out += "/" + *it;
    return out.empty() ? std::string("/") : out;
  };
  // findExistingClassStruct: structures of that name (conflicts too), shortest category first,
  // one in the parent's category preferred, then the class's.
  std::vector<std::pair<std::string, std::int64_t>> found;
  if (const auto it = type_index_->by_base.find(name); it != type_index_->by_base.end()) {
    for (const auto& [category, id] : it->second) {
      if (program::type_kind(id) != program::TypeKind::Composite) continue;
      auto rec = writer_->get("Composite Data Types", long_value(id));
      if (!rec) return std::unexpected(rec.error());
      if (!*rec || (**rec).values[2].integer != 0) continue;  // a union isn't one
      found.emplace_back(category_path(category), id);
    }
  }
  std::ranges::stable_sort(found, [](const auto& a, const auto& b) { return a.first.size() != b.first.size() ? a.first.size() < b.first.size() : a.first < b.first; });
  std::optional<std::int64_t> secondary;
  for (const auto& [cat, id] : found) {
    if (cat.ends_with(parent_path)) return std::optional<program::VarType>{program::VarType::stored(id)};
    if (!secondary && cat.ends_with(class_path)) secondary = id;
  }
  if (secondary) return std::optional<program::VarType>{program::VarType::stored(*secondary)};
  // createPlaceholderClassStruct: the parent's category, or the class's where the name's taken.
  const bool library = std::ranges::any_of(chain, [&](const Record& ns) { return static_cast<int>(ns.values[kType].integer) == library_type_; });
  const auto category = [&](bool with_class) {
    std::string c = root.value_or("");
    for (const Record& ns : chain) {
      if (static_cast<int>(ns.values[kType].integer) == library_type_) break;
      c += "/" + escape(symbol_name(ns));
    }
    if (with_class && !library) c += "/" + escape(name);
    return c.empty() ? std::string("/") : c;
  };
  const auto taken = [&](const std::string& cat) {
    const auto it = type_index_->by_base.find(name);
    if (it == type_index_->by_base.end()) return false;
    return std::ranges::any_of(it->second, [&](const auto& entry) {
      const auto named = type_index_->named.find({entry.first, name});
      return named != type_index_->named.end() && named->second == entry.second && category_path(entry.first) == cat;
    });
  };
  std::string cat = category(false);
  if (taken(cat)) {
    cat = category(true);
    if (taken(cat)) return std::optional<program::VarType>{};
  }
  return std::optional<program::VarType>{program::VarType::placeholder(cat, name)};
}

Result<std::vector<std::string>> Editor::function_child_names(std::int64_t id) {
  std::vector<std::string> out;
  auto children = writer_->keys_where(kSymbols, static_cast<int>(kParent), long_value(id));
  if (!children) return std::unexpected(children.error());
  for (const db::Value& child : *children) {
    auto r = symbol(child.integer);
    if (!r) return std::unexpected(r.error());
    const int type = static_cast<int>(r->values[kType].integer);
    if (type == parameter_type_) continue;
    if (type == local_type_) {
      auto storage = storage_of(*r);
      if (!storage) return std::unexpected(storage.error());
      out.push_back(variable_name(*r, *storage));
    } else {
      out.push_back(symbol_name(*r));
    }
  }
  return out;
}

Result<std::string> Editor::function_name(std::int64_t id) {
  auto r = symbol(id);
  if (!r) return std::unexpected(r.error());
  return symbol_name(*r);
}

Result<std::string> Editor::prototype_text(std::int64_t id, bool include_convention) {
  // FunctionDefinitionDataType(function, true).getPrototypeString: auto-parameters left out, an
  // unnamed one by its default name.
  auto edit = function_edit(id);
  if (!edit) return std::unexpected(edit.error());
  std::string out;
  if (include_convention && edit->noreturn) out += "noreturn ";
  out += type_text(edit->result.type) + " ";
  if (include_convention && edit->convention != "unknown") out += edit->convention + " ";
  out += edit->name + "(";
  std::vector<std::pair<std::size_t, const EditedVariable*>> formal;
  for (std::size_t i = 0; i < edit->params.size(); ++i) {
    if (!edit->params[i].automatic) formal.emplace_back(i, &edit->params[i]);
  }
  for (std::size_t i = 0; i < formal.size(); ++i) {
    const EditedVariable& p = *formal[i].second;
    out += type_text(p.type) + " " + (p.name.empty() ? "param_" + std::to_string(formal[i].first + 1) : p.name);
    if (i + 1 < formal.size() || edit->varargs) out += ", ";
  }
  if (edit->varargs) {
    out += "...";
  } else if (formal.empty()) {
    out += "void";
  }
  return out + ")";
}

Result<bool> Editor::equivalent(std::int64_t stored, const DataTypePtr& other) {
  if (other != nullptr && other->program_id == stored) return true;
  detail::Resolver resolver(*this);
  auto view = resolver.view_with_shallow_members(stored);
  if (!view) return std::unexpected(view.error());
  auto r = resolver.equivalent(*view, other, std::nullopt);
  resolver.cut_views();
  return r;
}

Result<bool> Editor::equivalent(const DataTypePtr& existing, const DataTypePtr& other) {
  detail::Resolver resolver(*this);
  auto r = resolver.equivalent(existing, other, std::nullopt);
  resolver.cut_views();
  return r;
}

// --- Variables -------------------------------------------------------------------------------

int Editor::ordinal_of(const Record& param) const { return static_cast<int>(param.values[kVariableOffset].integer); }

// FunctionVariables.renumberParameterOrdinals, which also writes what changed.
Result<void> Editor::renumber_parameters(FunctionVariables& variables) {
  for (std::size_t i = 0; i < variables.params.size(); ++i) {
    Record& p = variables.params[i];
    if (p.values[kVariableOffset].integer == static_cast<std::int64_t>(i)) continue;
    p.values[kVariableOffset] = int_value(static_cast<std::int32_t>(i));
    if (auto r = write_symbol(p); !r) return r;
  }
  return {};
}

// VariableSymbolDB.setStorageAndDataType.
Result<void> Editor::set_storage_and_type(Record& variable, const VariableStorage& storage, const TypeSpec& type) {
  auto id = resolve_type(type);
  if (!id) return std::unexpected(id.error());
  auto key = storage_key(storage);
  if (!key) return std::unexpected(key.error());
  variable.values[kAddress] = long_value(*key);
  variable.values[kDataType] = long_value(*id);
  return write_symbol(variable);
}

// SymbolManager.createVariableSymbol.
Result<Record> Editor::new_variable(std::string_view name, std::int64_t function, int type, int offset, const VariableStorage& storage, int source) {
  const bool param = type == parameter_type_;
  // adjustSourceTypeIfNecessary, whose second test isn't only for locals.
  if ((param && program::is_default_parameter_name(name)) || program::is_default_local_name(*program_, name, storage)) source = default_source_;
  std::string stored(name);
  if (source == default_source_) {
    stored.clear();
  } else {
    if (auto r = check_name(stored); !r) return std::unexpected(r.error());
    if (auto r = check_variable_name(function, stored, -1); !r) return std::unexpected(r.error());
  }
  auto key = storage_key(storage);
  if (!key) return std::unexpected(key.error());
  auto made = new_symbol(stored, function, *key, type, false, source);
  if (!made) return std::unexpected(made.error());
  made->values[kVariableOffset] = int_value(offset);
  if (auto r = write_symbol(*made); !r) return std::unexpected(r.error());
  if (auto r = add_label_history(*key, kHistoryAdd, variable_name(*made, storage)); !r) return std::unexpected(r.error());
  return *made;
}

// VariableSymbolDB.doGetName.
std::string Editor::variable_name(const Record& variable, const VariableStorage& storage) {
  const bool param = static_cast<int>(variable.values[kType].integer) == parameter_type_;
  const std::string& stored = variable.values[kName].bytes;
  const auto offset = variable.values[kVariableOffset].integer;
  if (param) {
    if (source_of(variable) == default_source_ || program::is_default_parameter_name(stored)) return "param_" + std::to_string(offset + 1);
    return stored;
  }
  if (source_of(variable) != default_source_) return stored;
  return program::default_local_name(*program_, storage, static_cast<int>(offset));
}

// SymbolType.allowsDuplicates: no two variables of a function share a name.
// SymbolTable.getSymbols(name, function): default names aren't stored, so they're looked for one by one.
Result<std::vector<Record>> Editor::symbols_in_function(std::int64_t function, std::string_view name) {
  const bool may_be_default = program::is_default_parameter_name(name) || name.starts_with("local_");
  auto ids = may_be_default ? writer_->keys_where(kSymbols, static_cast<int>(kParent), long_value(function))
                            : writer_->keys_where(kSymbols, static_cast<int>(kName), string_value(name));
  if (!ids) return std::unexpected(ids.error());
  std::vector<Record> out;
  for (const db::Value& id : *ids) {
    auto r = symbol(id.integer);
    if (!r) return std::unexpected(r.error());
    if (r->values[kParent].integer != function) continue;
    if (may_be_default) {
      const int type = static_cast<int>(r->values[kType].integer);
      std::string found;
      if (type == parameter_type_ || type == local_type_) {
        auto storage = storage_of(*r);
        if (!storage) return std::unexpected(storage.error());
        found = variable_name(*r, *storage);
      } else {
        found = symbol_name(*r);
      }
      if (found != name) continue;
    }
    out.push_back(std::move(*r));
  }
  return out;
}

Result<void> Editor::check_variable_name(std::int64_t parent, std::string_view name, std::int64_t except) {
  auto found = symbols_in_function(parent, name);
  if (!found) return std::unexpected(found.error());
  for (const Record& r : *found) {
    if (r.key.integer == except) continue;
    const int type = static_cast<int>(r.values[kType].integer);
    if (type == label_type_ || type == function_type_) continue;
    // SymbolManager.checkDuplicateSymbolName's DuplicateNameException.
    std::string kind = "?";
    const compat::Profile& prof = (*profile_);
    for (const compat::IdEntry& e : prof.symbol_types) {
      if (e.id != type) continue;
      for (const compat::NameEntry& d : prof.symbol_type_display) {
        if (d.name == e.name) kind = std::string(d.value);
      }
    }
    auto owner = symbol(parent);
    if (!owner) return std::unexpected(owner.error());
    return fail(Errc::InvalidArgument, "A " + kind + " symbol with name " + std::string(name) + " already exists in namespace " + symbol_name(*owner));
  }
  return {};
}

// VariableUtilities.getStackAttributes and resizeStackVarnode, shrinkVarnode, expandVarnode.
Result<VariableStorage> Editor::resize_storage(const VariableStorage& current, const TypeSpec& type, bool align, std::int64_t function) {
  if (is_float(type)) return current;
  // isValid counts <VOID>, which has nothing to resize.
  if (current.kind == VariableStorage::Kind::Void) return fail(Errc::InvalidArgument, "Storage can't be resized: <VOID>");
  if (!storage_valid(current)) return current;
  const int wanted = type_length(type), size = current.size();
  if (size == wanted) return current;
  if (size == 0 || current.is_hash() || current.varnodes.front().address.space->type == program::SpaceType::Unique) {
    return fail(Errc::InvalidArgument, "Storage can't be resized");
  }
  const bool complex = type.kind == TypeSpec::Kind::Array;
  const bool big_endian = program_->big_endian();
  const auto stack_varnode = [&](const program::Varnode& v, int new_size) -> Result<program::Varnode> {
    auto data = function_data(function);
    if (!data) return std::unexpected(data.error());
    const program::PrototypeModel* model = convention_of(*data);
    int stack_align = model != nullptr ? model->stack_parameter_alignment() : -1;
    if (stack_align < 0) stack_align = 1;
    const auto base = model != nullptr ? model->stack_parameter_offset() : std::nullopt;
    // A convention that names no alignment: Java divides by it, and the edit stops.
    if (stack_align == 0 && (base || (program_->stack_right_justified() && align))) return fail(Errc::InvalidArgument, "The calling convention gives no stack alignment to resize this by");
    int bias = 0;
    if (base) {
      bias = static_cast<int>(*base % stack_align);
      if (bias < 0) bias += stack_align;
    }
    const auto offset = static_cast<std::int32_t>(v.address.offset);
    std::int32_t moved = offset;
    if (program_->stack_right_justified() && align) {
      if ((offset + v.size - bias) % stack_align != 0) stack_align = 1;
      int misalign = (moved - bias) % stack_align;
      if (misalign < 0) misalign += stack_align;
      moved -= misalign;
      if (!complex) {
        const int excess = new_size % stack_align;
        if (excess != 0) moved += stack_align - excess;
      }
    }
    if (moved < 0 && moved + new_size - 1 >= 0) return fail(Errc::InvalidArgument, "Data type does not fit within variable stack constraints");
    return program::Varnode{{v.address.space, static_cast<std::uint64_t>(static_cast<std::int64_t>(moved))}, new_size};
  };
  VariableStorage out;
  out.kind = VariableStorage::Kind::Varnodes;
  if (wanted < size) {
    int total = 0;
    for (const program::Varnode& v : current.varnodes) {
      total += v.size;
      if (total < wanted) {
        out.varnodes.push_back(v);
        continue;
      }
      const int reduce = total - wanted;
      if (v.address.space->is_stack()) {
        auto resized = stack_varnode(v, v.size - reduce);
        if (!resized) return std::unexpected(resized.error());
        out.varnodes.push_back(*resized);
      } else {
        const bool reg = program_->registers().at(v.address.space, v.address.offset, v.size) != nullptr;
        const std::uint64_t shift = big_endian && (reg || !complex) ? static_cast<std::uint64_t>(reduce) : 0;
        out.varnodes.push_back({{v.address.space, v.address.offset + shift}, v.size - reduce});
      }
      break;
    }
    return out;
  }
  out.varnodes = current.varnodes;
  program::Varnode& last = out.varnodes.back();
  const int increase = wanted - size;
  if (last.address.space->is_stack()) {
    auto resized = stack_varnode(last, last.size + increase);
    if (!resized) return std::unexpected(resized.error());
    last = *resized;
    return out;
  }
  const int new_size = last.size + increase;
  Address at = last.address;
  if (const program::Register* reg = program_->registers().at(last.address.space, last.address.offset, last.size)) {
    const program::Register* wider = reg;
    while (wider->min_bytes() < new_size) {
      wider = wider->parent >= 0 ? &program_->registers().all()[static_cast<std::size_t>(wider->parent)] : nullptr;
      if (wider == nullptr) return fail(Errc::InvalidArgument, "Storage can't be expanded to " + std::to_string(wanted) + " bytes");
    }
    at = {wider->space, wider->offset};
    if (big_endian) {
      last = {{at.space, at.offset + static_cast<std::uint64_t>(wider->min_bytes() - new_size)}, new_size};
      return out;
    }
  }
  if (big_endian && !complex) {
    if (at.offset < static_cast<std::uint64_t>(increase)) return fail(Errc::InvalidArgument, "Storage can't be expanded below the start of " + at.space->name);
    at.offset -= static_cast<std::uint64_t>(increase);
  }
  last = {at, new_size};
  return out;
}

// VariableUtilities.checkStorage.
Result<VariableStorage> Editor::check_storage(VariableStorage storage, const TypeSpec& type, bool force, std::int64_t function) {
  if (!storage_valid(storage)) return storage;
  if (is_void(type)) {
    VariableStorage nothing;
    nothing.kind = VariableStorage::Kind::Void;
    return nothing;
  }
  const program::SpaceType space = storage.varnodes.front().address.space->type;
  if (space == program::SpaceType::Unique || space == program::SpaceType::Constant) return fail(Errc::InvalidArgument, "Invalid storage address specified");
  if (!force && storage.size() != type_length(type)) return resize_storage(storage, type, true, function);
  return storage;
}

// VariableUtilities.checkVariableConflict, with the variable's own first use.
Result<void> Editor::check_conflict(const FunctionVariables& variables, std::int64_t self, int first_use, const VariableStorage& storage, bool remove) {
  if (!storage_valid(storage)) return {};
  const auto check = [&](const Record& other, int other_first_use) -> Result<void> {
    if (other.key.integer == self || other_first_use != first_use) return {};
    auto theirs = storage_of(other);
    if (!theirs) return std::unexpected(theirs.error());
    if (!intersect(*theirs, storage)) return {};
    if (remove) return remove_variable(other.key.integer);
    return fail(Errc::InvalidArgument, "Variable storage conflict with " + symbol_name(other));
  };
  // What the convention assigns isn't stored, and moves up as parameters go, so each is asked
  // where it is when its turn comes.
  std::optional<std::int64_t> dynamic_function;
  if (!variables.params.empty() && first_use == 0) {
    const std::int64_t function = variables.params.front().values[kParent].integer;
    auto data = function_data(function);
    if (!data) return std::unexpected(data.error());
    if ((data->values[kFunctionFlags].integer & kCustomStorage) == 0) dynamic_function = function;
  }
  for (const Record& p : variables.params) {
    if (!dynamic_function) {
      if (auto r = check(p, 0); !r) return r;
      continue;
    }
    if (p.key.integer == self) continue;
    auto data = function_data(*dynamic_function);
    if (!data) return std::unexpected(data.error());
    auto layout = dynamic_layout(*dynamic_function, *data);
    if (!layout) return std::unexpected(layout.error());
    auto now = variables_of(*dynamic_function);
    if (!now) return std::unexpected(now.error());
    const auto at = std::ranges::find_if((*now)->params, [&](const Record& r) { return r.key.integer == p.key.integer; });
    const auto index = static_cast<std::size_t>(at - (*now)->params.begin());
    if (index >= layout->params.size() || !intersect(layout->params[index], storage)) continue;
    if (!remove) return fail(Errc::InvalidArgument, "Variable storage conflict with " + symbol_name(p));
    if (auto r = remove_variable(p.key.integer); !r) return r;
  }
  for (const Record& l : variables.locals) {
    if (auto r = check(l, static_cast<int>(l.values[kVariableOffset].integer)); !r) return r;
  }
  return {};
}

Result<bool> Editor::knows_calling_convention(std::string_view name) {
  if (const program::CallingConventions* all = conventions()) {
    for (const std::string& n : all->names()) {
      if (n == name) return true;
    }
  }
  if (writer_->find_table("Calling Conventions") == nullptr) return false;
  bool found = false;
  auto scanned = writer_->scan("Calling Conventions", [&](const Record& r) {
    found = r.values[0].bytes == name;
    return !found;
  });
  if (!scanned) return std::unexpected(scanned.error());
  return found;
}

const program::CallingConventions* Editor::conventions() {
  // An archive has no compiler spec here: the generic conventions are all it knows.
  if (program_ == nullptr) return nullptr;
  if (!conventions_) {
    auto loaded = program::CallingConventions::load(*program_, types());
    if (!loaded) return nullptr;
    conventions_ = std::make_unique<program::CallingConventions>(std::move(*loaded));
  }
  return conventions_.get();
}

const program::PrototypeModel* Editor::convention_of(const Record& data) {
  const program::CallingConventions* all = conventions();
  if (all == nullptr) return nullptr;
  auto name = convention_name(data);
  const program::PrototypeModel* found = name ? all->find(*name) : nullptr;
  return found != nullptr ? found : all->default_model();
}

Result<std::string> Editor::convention_name(const Record& data) {
  const int id = static_cast<int>(data.values[kConvention].integer) & 0xff;
  if (id == kUnknownConvention) return std::string("unknown");
  if (id == kDefaultConvention) return std::string("default");
  auto row = writer_->get("Calling Conventions", byte_value(id));
  if (!row) return std::unexpected(row.error());
  return row->has_value() ? (**row).values[0].bytes : std::string("unknown");
}

// getCallingConventionID(name, false).
Result<void> Editor::add_calling_convention_name(std::string_view name) {
  auto id = convention_id(name, false);
  if (!id) return std::unexpected(id.error());
  return {};
}

// DataTypeManagerDB.getCallingConventionID.
bool Editor::generic_calling_convention(std::string_view name) {
  // GenericCallingConvention.getGenericCallingConvention: a declaration name ("__stdcall") or the
  // value's own ("stdcall"), either ignoring case.
  static constexpr std::string_view kGeneric[] = {"stdcall", "cdecl", "fastcall", "thiscall", "vectorcall"};
  const auto same = [](std::string_view a, std::string_view b) {
    return a.size() == b.size() && std::ranges::equal(a, b, [](char x, char y) { return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y)); });
  };
  for (const std::string_view g : kGeneric) {
    if (same(name, g) || (name.size() == g.size() + 2 && name.starts_with("__") && same(name.substr(2), g))) return true;
  }
  return false;
}

Result<int> Editor::convention_id(std::string_view name, bool restrictive) {
  if (name == "unknown" || name.empty()) return kUnknownConvention;
  if (name == "default") return kDefaultConvention;
  constexpr std::string_view kTable = "Calling Conventions";
  std::optional<int> found;
  int next = kDefaultConvention + 1;
  auto scanned = writer_->scan(kTable, [&](const Record& r) {
    if (r.values[0].bytes == name) found = static_cast<int>(r.key.integer) & 0xff;
    next = std::max(next, (static_cast<int>(r.key.integer) & 0xff) + 1);
    return true;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (found) return *found;
  // DataTypeManagerDB's restrictive check: the compiler spec's, or a generic one.
  if (restrictive && (conventions() == nullptr || conventions()->find(name) == nullptr) && !generic_calling_convention(name)) {
    return fail(Errc::InvalidArgument, "Unknown calling convention name: " + std::string(name));
  }
  Record r;
  r.key = byte_value(next);
  r.values = {string_value(name)};
  if (auto w = writer_->put(kTable, r); !w) return std::unexpected(w.error());
  return next;
}

// --- Making and removing functions -----------------------------------------------------------

Result<void> Editor::paint_body(std::int64_t id, const std::vector<std::pair<Address, Address>>& body) {
  RangeMap map = scope_map();
  // NamespaceManager.setBody: the old body taken away, then none of the new may be another's
  // (overlapsNamespace, range by range); if some is, the old body goes back, and FunctionDB.setBody
  // says which range of another's it reached.
  auto old = body_of(id);
  if (!old) return std::unexpected(old.error());
  for (const auto& [first, last] : *old) {
    if (auto r = map.paint(first, last, std::nullopt); !r) return r;
  }
  for (const auto& [first, last] : body) {
    auto held = map.first_range_in(first, last);
    if (!held) return std::unexpected(held.error());
    if (!*held) continue;
    for (const auto& [was_first, was_last] : *old) {
      if (auto r = map.paint(was_first, was_last, long_value(id)); !r) return r;
    }
    return fail(Errc::InvalidArgument, overlapping_function(entry_of(id), (*held)->first, (*held)->second));
  }
  for (const auto& [first, last] : body) {
    if (auto r = map.paint(first, last, long_value(id)); !r) return r;
  }
  return {};
}

Result<std::int64_t> Editor::create_function(Address entry, const std::vector<std::pair<Address, Address>>& body, std::string_view name, std::int64_t parent, int source,
                                             std::optional<std::int64_t> thunked) {
  if (!entry.valid() || !entry.space->is_memory()) return fail(Errc::InvalidArgument, "Function entryPoint must be a memory address");
  if (std::ranges::none_of(body, [&](const auto& r) { return r.first <= entry && entry <= r.second; })) {
    return fail(Errc::InvalidArgument, "Function body must contain the entrypoint");
  }
  if (is_defined_data(entry)) return fail(Errc::InvalidArgument, "Function entryPoint may not be created on defined data");
  // overlapsNamespace, before anything's written.
  {
    RangeMap map = scope_map();
    for (const auto& [first, last] : body) {
      auto held = map.values_in(first, last);
      if (!held) return std::unexpected(held.error());
      if (!held->empty()) return fail(Errc::InvalidArgument, overlapping_function(entry));
    }
  }
  std::string text(name);
  if (text.empty() || is_reserved_name(text)) {
    source = default_source_;
    text.clear();
  }
  if (thunked) {
    auto target = symbol(*thunked);
    if (!target) return std::unexpected(target.error());
    if (symbol_name(*target) == text) {
      source = default_source_;
      text.clear();
    }
  }
  if (source == default_source_) {
    text.clear();
    parent = kGlobalNamespace;
  } else if (auto r = check_name(text); !r) {
    return std::unexpected(r.error());
  }
  auto key = address_key(entry);
  if (!key) return std::unexpected(key.error());
  auto here = symbols_at(*key);
  if (!here) return std::unexpected(here.error());
  // SymbolManager.createMemoryFunctionSymbol.
  const Record* primary = nullptr;
  const Record* matching = nullptr;
  for (const Record& r : *here) {
    if (is_primary(r)) primary = &r;
    if (static_cast<int>(r.values[kType].integer) == function_type_) return fail(Errc::InvalidArgument, "Function already exists at: " + entry.str());
    if (symbol_name(r) == text && r.values[kParent].integer == parent) matching = &r;
  }
  const Record* promote = source == default_source_ ? primary : matching;
  std::optional<Record> promoted;
  if (promote != nullptr) promoted = *promote;
  std::optional<Record> demote;
  if (primary != nullptr && (promote == nullptr || primary->key.integer != promote->key.integer)) demote = *primary;
  bool pinned = false;
  if (promoted) {
    text = symbol_name(*promoted);
    parent = promoted->values[kParent].integer;
    source = source_of(*promoted);
    pinned = (static_cast<int>(promoted->values[kFlags].integer) & kPinnedFlag) != 0;
    if (auto r = delete_symbol(*promoted); !r) return std::unexpected(r.error());
    // The label's going may have left another one primary.
    auto left = symbols_at(*key);
    if (!left) return std::unexpected(left.error());
    demote.reset();
    for (const Record& r : *left) {
      if (is_primary(r)) demote = r;
    }
  }
  if (demote) {
    demote->values[kPrimary] = null_of(FieldKind::Long);
    if (auto r = write_symbol(*demote); !r) return std::unexpected(r.error());
  }
  auto made = new_symbol(text, parent, *key, function_type_, true, source);
  if (!made) return std::unexpected(made.error());
  if (pinned) {
    made->values[kFlags].integer |= kPinnedFlag;
    if (auto r = write_symbol(*made); !r) return std::unexpected(r.error());
  }
  if (auto r = add_label_history(*key, kHistoryAdd, source == default_source_ ? program::default_function_name(*program_, entry) : text); !r) return std::unexpected(r.error());
  if (thunked) {
    Record link;
    link.key = made->key;
    link.values = {long_value(*thunked)};
    if (auto r = writer_->put(kThunkFunctions, link); !r) return std::unexpected(r.error());
  }
  Record data;
  data.key = made->key;
  data.values = {long_value(0),          int_value(kUnknownStackChange), int_value(0), int_value(0),
                 byte_value(default_source_ << kSignatureShift), byte_value(kUnknownConvention), null_of(FieldKind::String)};
  if (auto r = writer_->put(kFunctionData, data); !r) return std::unexpected(r.error());
  if (auto r = paint_body(made->key.integer, body); !r) return std::unexpected(r.error());
  return made->key.integer;
}

// FunctionManagerDB.removeVariableRefs.
Result<void> Editor::remove_variable_references(std::int64_t function, const std::vector<std::pair<Address, Address>>& body) {
  constexpr std::string_view kFromRefs = "FROM REFS";
  if (writer_->find_table(kFromRefs) == nullptr) return {};
  for (const auto& [first, last] : body) {
    auto first_key = program_->address_map().key_of(first);
    auto last_key = program_->address_map().key_of(last);
    if (!first_key || !last_key) continue;
    auto rec = writer_->get(kFromRefs, long_value(*first_key));
    if (!rec) return std::unexpected(rec.error());
    if (!rec->has_value()) rec = writer_->after(kFromRefs, long_value(*first_key));
    if (!rec) return std::unexpected(rec.error());
    while (rec->has_value() && (**rec).key.integer <= *last_key) {
      const std::int64_t key = (**rec).key.integer;
      if (auto r = release_variable_references(function, key); !r) return r;
      rec = writer_->after(kFromRefs, long_value(key));
      if (!rec) return std::unexpected(rec.error());
    }
  }
  return {};
}

// FunctionDB's symbol delete: FunctionSymbol.delete and doRemoveFunction.
Result<bool> Editor::remove_function(Address entry) {
  auto id = function_at(entry);
  if (!id) return std::unexpected(id.error());
  if (!id->has_value()) return false;
  return delete_function(**id);
}

Result<bool> Editor::delete_function(std::int64_t id) {
  auto r = symbol(id);
  if (!r) return std::unexpected(r.error());
  const Record record = *r;
  const std::string name = symbol_name(record);
  const std::int64_t parent = parent_of(record);
  // A label keeps its name, unless the namespace it's in is being deleted (FunctionSymbol.delete).
  bool restore = source_of(record) != default_source_;
  if (restore && parent != kGlobalNamespace) {
    auto space = writer_->get(kSymbols, long_value(parent));
    if (!space) return std::unexpected(space.error());
    restore = space->has_value();
  }
  const int source = source_of(record);
  const bool pinned = (static_cast<int>(record.values[kFlags].integer) & kPinnedFlag) != 0;
  const Address entry = program_->decode(record.values[kAddress].integer);
  // symbolMgr.removeChildren, which holds the variables and local labels.
  auto children = writer_->keys_where(kSymbols, static_cast<int>(kParent), record.key);
  if (!children) return std::unexpected(children.error());
  for (const db::Value& child : *children) {
    auto c = symbol(child.integer);
    if (!c) return std::unexpected(c.error());
    if (auto gone = delete_symbol(*c); !gone) return gone;
  }
  if (writer_->find_table(kThunkFunctions) != nullptr) {
    if (auto gone = writer_->erase(kThunkFunctions, record.key); !gone) return gone;
    auto thunks = writer_->keys_where(kThunkFunctions, 0, record.key);
    if (!thunks) return std::unexpected(thunks.error());
    if (!thunks->empty()) {
      auto done = delete_function(thunks->front().integer);
      if (!done) return done;
    }
  }
  if (auto done = set_call_fixup(id, std::nullopt); !done) return std::unexpected(done.error());
  auto body = body_of(id);
  if (!body) return std::unexpected(body.error());
  if (auto done = remove_variable_references(id, *body); !done) return std::unexpected(done.error());
  RangeMap map = scope_map();
  for (const auto& [first, last] : *body) {
    if (auto done = map.paint(first, last, std::nullopt); !done) return std::unexpected(done.error());
  }
  if (auto done = clear_function_tags(id); !done) return std::unexpected(done.error());
  if (auto gone = writer_->erase(kFunctionData, record.key); !gone) return gone;
  // SymbolDB.delete, with its history.
  auto gone = writer_->erase(kSymbols, record.key);
  if (!gone) return gone;
  if (auto h = add_label_history(record.values[kAddress].integer, kHistoryRemove, name); !h) return std::unexpected(h.error());
  if (restore) {
    auto label = create_label(entry, name, parent, source);
    if (!label) return std::unexpected(label.error());
    auto made = symbol(*label);
    if (!made) return std::unexpected(made.error());
    if (auto p = make_primary(*made); !p) return p;
    if (pinned) {
      auto fresh = symbol(*label);
      if (!fresh) return std::unexpected(fresh.error());
      fresh->values[kFlags].integer |= kPinnedFlag;
      if (auto w = write_symbol(*fresh); !w) return std::unexpected(w.error());
    }
    return true;
  }
  // SymbolManager.doRemoveSymbol: one of the labels left there is the address's own now.
  if (entry.space->is_memory()) {
    auto left = symbols_at(record.values[kAddress].integer);
    if (!left) return std::unexpected(left.error());
    if (!left->empty() && source_of(left->front()) != default_source_) {
      if (auto p = make_primary(left->back()); !p) return p;
    }
  }
  return true;
}

Result<void> Editor::set_function_body(std::int64_t id, const std::vector<std::pair<Address, Address>>& body) {
  auto record = symbol(id);
  if (!record) return std::unexpected(record.error());
  const Address entry = program_->decode(record->values[kAddress].integer);
  if (std::ranges::none_of(body, [&](const auto& r) { return r.first <= entry && entry <= r.second; })) {
    return fail(Errc::InvalidArgument, "body must contain the entry point");
  }
  auto old = body_of(id);
  if (!old) return std::unexpected(old.error());
  if (auto r = paint_body(id, body); !r) return r;
  // What left the body takes its stack and register references and local labels with it.
  std::vector<std::pair<Address, Address>> left;
  for (const auto& range : *old) {
    Address first = range.first;
    for (const auto& kept : body) {
      if (kept.first.space != first.space || kept.second < first || range.second < kept.first) continue;
      if (first < kept.first) left.emplace_back(first, Address{first.space, kept.first.offset - 1});
      first = {first.space, kept.second.offset + 1};
    }
    if (first <= range.second) left.emplace_back(first, range.second);
  }
  if (auto r = remove_variable_references(id, left); !r) return r;
  auto children = writer_->keys_where(kSymbols, static_cast<int>(kParent), long_value(id));
  if (!children) return std::unexpected(children.error());
  for (const db::Value& child : *children) {
    auto c = symbol(child.integer);
    if (!c) return std::unexpected(c.error());
    if (static_cast<int>(c->values[kType].integer) != label_type_) continue;
    const Address at = program_->decode(c->values[kAddress].integer);
    if (std::ranges::none_of(left, [&](const auto& r) { return r.first <= at && at <= r.second; })) continue;
    if (auto gone = delete_symbol(*c); !gone) return std::unexpected(gone.error());
  }
  return {};
}

Result<void> Editor::set_thunked(std::int64_t id, std::optional<std::int64_t> target) {
  if (!target) {
    if (auto r = writer_->erase(kThunkFunctions, long_value(id)); !r) return std::unexpected(r.error());
    return {};
  }
  auto end = thunk_end(*target);
  if (!end) return std::unexpected(end.error());
  if (*end == id) return fail(Errc::InvalidArgument, "Cannot create a thunk function which results in loop to itself");
  Record link;
  link.key = long_value(id);
  link.values = {long_value(*target)};
  return writer_->put(kThunkFunctions, link);
}

// --- Editing functions -----------------------------------------------------------------------

void Editor::function_changed(std::int64_t id, bool signature) {
  if (function_changes_ == nullptr) return;
  function_changes_->push_back({id, signature});
  if (writer_->find_table(kThunkFunctions) == nullptr) return;
  auto thunks = writer_->keys_where(kThunkFunctions, 0, long_value(id));
  if (!thunks) return;
  for (const db::Value& thunk : *thunks) function_changes_->push_back({thunk.integer, signature});
}

Result<void> Editor::set_function_flag(std::int64_t id, int flag, bool on) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  const int flags = static_cast<int>(data->values[kFunctionFlags].integer) & 0xff;
  if (((flags & flag) != 0) == on) return {};
  data->values[kFunctionFlags] = byte_value(on ? flags | flag : flags & ~flag);
  function_changed(*end, flag == kVarArg);
  return writer_->put(kFunctionData, *data);
}

Result<void> Editor::set_varargs(std::int64_t id, bool on) { return set_function_flag(id, kVarArg, on); }
Result<void> Editor::set_inline(std::int64_t id, bool on) { return set_function_flag(id, kInline, on); }
Result<void> Editor::set_noreturn(std::int64_t id, bool on) { return set_function_flag(id, kNoReturn, on); }

Result<void> Editor::set_stack_purge(std::int64_t id, int purge) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  if (data->values[kPurge].integer == purge) return {};
  data->values[kPurge] = int_value(purge);
  function_changed(*end, false);
  return writer_->put(kFunctionData, *data);
}

Result<void> Editor::set_local_size(std::int64_t id, int size) {
  if (size < 0) return fail(Errc::InvalidArgument, "invalid local size");
  auto data = function_data(id);
  if (!data) return std::unexpected(data.error());
  data->values[kLocalSize] = int_value(size);
  return writer_->put(kFunctionData, *data);
}

Result<void> Editor::set_return_offset(std::int64_t id, int offset) {
  auto data = function_data(id);
  if (!data) return std::unexpected(data.error());
  data->values[kReturnOffset] = int_value(offset);
  return writer_->put(kFunctionData, *data);
}

Result<void> Editor::set_signature_source(std::int64_t id, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  const int flags = static_cast<int>(data->values[kFunctionFlags].integer) & 0xff;
  data->values[kFunctionFlags] = byte_value((flags & ~kSignatureSource) | (source << kSignatureShift));
  return writer_->put(kFunctionData, *data);
}

int Editor::source_priority(int source) const {
  const auto& all = (*profile_).source_types;
  (void)all;
  if (source == default_source_) return 1;
  if (source == user_source_) return 4;
  return source == imported_source_ ? 3 : 2;
}

// FunctionDB.updateSignatureSourceAfterVariableChange.
Result<void> Editor::note_signature_source(std::int64_t id, int source, const TypeSpec& type) {
  function_changed(id, true);
  if (is_undefined(type)) return {};
  auto data = function_data(id);
  if (!data) return std::unexpected(data.error());
  const int stored = (static_cast<int>(data->values[kFunctionFlags].integer) & kSignatureSource) >> kSignatureShift;
  if (source_priority(source) <= source_priority(stored)) return {};
  return set_signature_source(id, source);
}

// Undefined.isUndefined: DEFAULT, an UndefinedN, or an array of either. A stored type is read as
// it is now, so one this step resolved (another program's undefined4, say) counts too.
bool Editor::is_undefined(const TypeSpec& type) {
  const auto plain = [](const compat::BuiltinType* b) {
    return b != nullptr && ((b->repr.starts_with("Undefined") && b->repr.ends_with("DataType")) || b->class_name.ends_with(".DefaultDataType"));
  };
  if (type.kind == TypeSpec::Kind::Builtin) return plain(type.builtin);
  if (type.kind != TypeSpec::Kind::Stored) return false;
  if (type.id == 0) return true;
  auto now = view_now(type.id);
  if (!now || *now == nullptr) return program::is_undefined_type(types(), type.id);
  const auto undefined = [&](const DataTypePtr& t) { return t != nullptr && (t->kind == DataType::Kind::Default || (t->kind == DataType::Kind::BuiltIn && plain(t->builtin))); };
  return undefined(*now) || ((*now)->kind == DataType::Kind::Array && undefined((*now)->target));
}

Result<TypeSpec> Editor::type_of(const Record& variable) {
  const db::Value& id = variable.values[kDataType];
  if (!id.null) return TypeSpec::stored(id.integer);
  auto storage = storage_of(variable);
  if (!storage) return std::unexpected(storage.error());
  return undefined_type(storage->size());
}

Result<void> Editor::set_return(std::int64_t id, const std::optional<TypeSpec>& type, VariableStorage storage, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  const bool custom = (data->values[kFunctionFlags].integer & kCustomStorage) != 0;
  if (!custom) storage = VariableStorage{};
  const bool void_ok = storage.kind == VariableStorage::Kind::Void || storage.kind == VariableStorage::Kind::Unassigned;
  auto checked = check_type(type, void_ok, 0);
  if (!checked) return std::unexpected(checked.error());
  if (is_void(*checked)) {
    storage = VariableStorage{};
    storage.kind = VariableStorage::Kind::Void;
  } else if (storage_valid(storage)) {
    auto fit = check_storage(storage, *checked, true, *end);
    if (!fit) return std::unexpected(fit.error());
    storage = *fit;
  }
  auto type_id = resolve_type(*checked);
  if (!type_id) return std::unexpected(type_id.error());
  data->values[kReturnType] = long_value(*type_id);
  data->values[kReturnStorage] = storage.kind == VariableStorage::Kind::Unassigned ? null_of(FieldKind::String) : string_value(program::serialize_storage(storage));
  if (auto r = writer_->put(kFunctionData, *data); !r) return r;
  return note_signature_source(*end, source, *checked);
}

Result<void> Editor::set_return_type(std::int64_t id, const TypeSpec& type, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  VariableStorage storage;
  if ((data->values[kFunctionFlags].integer & kCustomStorage) != 0) {
    const db::Value& text = data->values[kReturnStorage];
    if (!text.null) {
      storage = program::parse_storage(text.bytes, program_->addresses());
      if (is_void(type)) {
        storage = VariableStorage{.kind = VariableStorage::Kind::Void, .varnodes = {}};
      } else {
        auto fit = resize_storage(storage, type, true, *end);
        if (!fit) return std::unexpected(fit.error());
        storage = *fit;
      }
    }
  }
  return set_return(*end, type, storage, source);
}

Result<void> Editor::set_calling_convention(std::int64_t id, std::string_view name) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  auto fresh = convention_id(name);
  if (!fresh) return std::unexpected(fresh.error());
  if ((static_cast<int>(data->values[kConvention].integer) & 0xff) == *fresh) return {};
  data->values[kConvention] = byte_value(*fresh);
  if (auto r = writer_->put(kFunctionData, *data); !r) return r;
  const bool custom = (data->values[kFunctionFlags].integer & kCustomStorage) != 0;
  if (!custom) function_changed(*end, true);
  if (custom || name != "__thiscall") return {};
  // FunctionDB.createClassStructIfNeeded.
  auto record = symbol(*end);
  if (!record) return std::unexpected(record.error());
  if (const std::int64_t parent = parent_of(*record); parent != kGlobalNamespace) {
    auto ns = symbol(parent);
    if (!ns) return std::unexpected(ns.error());
    if (static_cast<int>(ns->values[kType].integer) == class_type_) {
      auto now = class_struct_now(*end);
      if (!now) return std::unexpected(now.error());
      const std::optional<program::VarType>& own = *now;
      if (own && own->kind == program::VarType::Kind::Placeholder) {
        DefinedType structure;
        structure.name = own->name;
        structure.description = "PlaceHolder Class Structure";
        std::string part;
        for (std::size_t i = 1; i < own->category.size(); ++i) {
          const char c = own->category[i];
          if (c == '\\' && i + 1 < own->category.size()) {
            part += own->category[++i];
          } else if (c == '/') {
            structure.category.push_back(std::exchange(part, {}));
          } else {
            part += c;
          }
        }
        if (!part.empty()) structure.category.push_back(std::move(part));
        if (auto made = resolve_type(TypeSpec::of(std::move(structure))); !made) return std::unexpected(made.error());
      }
    }
  }
  // FunctionVariables.removeExplicitThisParameter.
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  for (std::size_t i = 0; i < (*variables)->params.size(); ++i) {
    Record& p = (*variables)->params[i];
    auto type = type_of(p);
    if (!type) return std::unexpected(type.error());
    if (symbol_name(p) == kThisName && is_pointer(*type)) return remove_parameter(*end, static_cast<int>(i));
  }
  return {};
}

bool Editor::is_pointer(const TypeSpec& type) {
  if (type.kind == TypeSpec::Kind::Pointer) return true;
  return type.kind == TypeSpec::Kind::Stored && type.id != 0 && program::type_kind(type.id) == program::TypeKind::Pointer;
}

std::optional<TypeSpec> Editor::pointer_target(const TypeSpec& type) {
  if (type.kind == TypeSpec::Kind::Pointer) return type.target != nullptr ? std::optional(*type.target) : std::nullopt;
  if (type.kind != TypeSpec::Kind::Stored) return std::nullopt;
  const program::DataTypeRecord* record = types().find(type.id);
  return record != nullptr && record->target >= 0 ? std::optional(TypeSpec::stored(record->target)) : std::nullopt;
}

// ParameterDB.getDataType: Java's getPointer, at the storage's size if that isn't the usual one.
TypeSpec Editor::indirect_type(const TypeSpec& type, const VariableStorage& storage) {
  const int size = storage.size();
  return TypeSpec::pointer(type, size == types().organization().pointer_size ? 0 : size);
}

Result<void> Editor::set_custom_storage(std::int64_t id, bool custom) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  if (((data->values[kFunctionFlags].integer & kCustomStorage) != 0) == custom) return {};
  function_changed(*end, true);
  if (!custom) {
    // removeExplicitThisParameter, and removeExplicitReturnStoragePtrParameter with
    // revertIndirectParameter: what they stood for is the function's own again.
    const program::PrototypeModel* model = convention_of(*data);
    auto explicit_params = variables_of(*end);
    if (!explicit_params) return std::unexpected(explicit_params.error());
    if (model != nullptr && model->name() == "__thiscall") {
      for (std::size_t i = 0; i < (*explicit_params)->params.size(); ++i) {
        Record& p = (*explicit_params)->params[i];
        auto type = type_of(p);
        if (!type) return std::unexpected(type.error());
        if (symbol_name(p) != kThisName || !is_pointer(*type)) continue;
        if (auto r = remove_parameter(*end, static_cast<int>(i)); !r) return r;
        break;
      }
      explicit_params = variables_of(*end);
      if (!explicit_params) return std::unexpected(explicit_params.error());
    }
    for (std::size_t i = 0; i < (*explicit_params)->params.size(); ++i) {
      Record& p = (*explicit_params)->params[i];
      auto type = type_of(p);
      if (!type) return std::unexpected(type.error());
      if (symbol_name(p) != kReturnPointerName || !is_pointer(*type)) continue;
      const std::optional<TypeSpec> target = pointer_target(*type);
      if (auto r = remove_parameter(*end, static_cast<int>(i)); !r) return r;
      if (target) {
        if (auto r = set_return(*end, target, VariableStorage{}, user_source_); !r) return r;
      }
      break;
    }
    data = function_data(*end);
    if (!data) return std::unexpected(data.error());
  }
  auto layout = dynamic_layout(*end, *data);
  if (!layout) return std::unexpected(layout.error());
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  auto flag = set_function_flag(*end, kCustomStorage, custom);
  if (!flag) return flag;
  int ordinal = 0;
  // Auto-parameters become parameters of their own.
  if (custom) {
    for (const NewVariable& automatic : layout->autos) {
      auto made = insert_parameter(*end, ordinal, automatic, analysis_source_);
      if (!made) return std::unexpected(made.error());
      ++ordinal;
    }
  }
  auto now = variables_of(*end);
  if (!now) return std::unexpected(now.error());
  for (std::size_t i = 0; i < (*variables)->params.size(); ++i) {
    Record& p = (*now)->params[static_cast<std::size_t>(ordinal) + i];
    auto type = type_of(p);
    if (!type) return std::unexpected(type.error());
    // getDataType: what's forced indirect is a pointer, and stays one once it's explicit.
    if (custom && layout->params[i].forced_indirect) *type = indirect_type(*type, layout->params[i]);
    if (auto r = set_storage_and_type(p, custom ? layout->params[i] : VariableStorage{}, *type); !r) return r;
  }
  auto fresh = function_data(*end);
  if (!fresh) return std::unexpected(fresh.error());
  VariableStorage ret = custom ? layout->result : VariableStorage{};
  if (custom && ret.forced_indirect) {
    auto pointer = resolve_type(indirect_type(TypeSpec::stored(fresh->values[kReturnType].integer), ret));
    if (!pointer) return std::unexpected(pointer.error());
    fresh->values[kReturnType] = long_value(*pointer);
  }
  fresh->values[kReturnStorage] = ret.kind == VariableStorage::Kind::Unassigned ? null_of(FieldKind::String) : string_value(program::serialize_storage(ret));
  return writer_->put(kFunctionData, *fresh);
}

// FunctionVariables.updateParametersAndReturn: what the calling convention assigns.
Result<Editor::DynamicLayout> Editor::dynamic_layout(std::int64_t id, const Record& data) {
  DynamicLayout out;
  auto variables = variables_of(id);
  if (!variables) return std::unexpected(variables.error());
  const auto as_var = [&](std::int64_t type) {
    if (type == 0 || types().find(type) != nullptr) return program::VarType::stored(type);
    // One made in this step: its size and what sort of thing it is are all that's asked of it.
    program::VarType made = program::VarType::undefined(type_length(TypeSpec::stored(type)));
    if (const auto fresh = new_types_.find(type); fresh != new_types_.end() && fresh->second.builtin != nullptr) {
      made.metatype = fresh->second.builtin->metatype;
      made.aligned = types().builtin_metrics(fresh->second.builtin->class_name).aligned_length;
    }
    // A structure or union with nothing in it yet is zero-length (the parameter list skips it).
    if (program::type_kind(type) == program::TypeKind::Composite) {
      if (auto r = writer_->get("Composite Data Types", long_value(type)); r && r->has_value() && (**r).values.at(6).integer == 0 && (**r).values.at(4).integer == 0) {
        made.zero_length = true;
      }
    }
    return made;
  };
  std::vector<program::VarType> list;
  list.push_back(as_var(data.values[kReturnType].integer));
  for (const Record& p : (*variables)->params) {
    auto type = type_of(p);
    if (!type) return std::unexpected(type.error());
    list.push_back(as_var(type->id));
  }
  const program::PrototypeModel* model = convention_of(data);
  if (model == nullptr) return fail(Errc::NotFound, "no calling convention");
  const bool varargs = (data.values[kFunctionFlags].integer & kVarArg) != 0;
  const std::vector<VariableStorage> storage = model->storage_locations(list, varargs);
  out.result = storage.at(0);
  for (std::size_t i = 1; i < storage.size(); ++i) {
    if (storage[i].auto_param == VariableStorage::Auto::None) {
      out.params.push_back(storage[i]);
      continue;
    }
    NewVariable automatic;
    automatic.name = std::string(storage[i].auto_param == VariableStorage::Auto::This ? kThisName : kReturnPointerName);
    automatic.storage = storage[i];
    automatic.storage.auto_param = VariableStorage::Auto::None;
    auto pointed = storage[i].auto_param == VariableStorage::Auto::This ? TypeSpec::of(*void_builtin()) : TypeSpec::stored(data.values[kReturnType].integer);
    if (storage[i].auto_param == VariableStorage::Auto::This) {  // getAutoDataType
      auto own = class_struct_now(id);
      if (!own) return std::unexpected(own.error());
      if (*own && (*own)->kind == program::VarType::Kind::Stored) pointed = TypeSpec::stored((*own)->id);
    }
    automatic.type = TypeSpec::pointer(std::move(pointed));
    out.autos.push_back(std::move(automatic));
  }
  return out;
}

const compat::BuiltinType* Editor::void_builtin() const {
  for (const compat::BuiltinType& b : (*profile_).builtins) {
    if (b.name == "void") return &b;
  }
  return nullptr;
}

// FunctionVariables.insertParameter.
// FunctionStackFrame.isParameterOffset, and VariableUtilities.getBaseStackParamOffset.
bool Editor::is_parameter_offset(const Record& data, std::int64_t offset) {
  const program::PrototypeModel* model = convention_of(data);
  if (model == nullptr) return false;
  const std::int64_t base = model->stack_parameter_offset().value_or(model->stackshift());
  return program_->stack_grows_negative() ? offset >= base : offset < base;
}

Result<std::int64_t> Editor::insert_parameter(std::int64_t id, int ordinal, const NewVariable& variable, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  const bool custom = (data->values[kFunctionFlags].integer & kCustomStorage) != 0;
  int autos = 0;
  if (!custom) {
    auto layout = dynamic_layout(*end, *data);
    if (!layout) return std::unexpected(layout.error());
    autos = static_cast<int>(layout->autos.size());
    if (ordinal < autos) return fail(Errc::InvalidArgument, "Parameter may not be inserted before auto-parameter");
  }
  ordinal -= autos;
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  auto& params = (*variables)->params;
  if (ordinal < 0 || ordinal > static_cast<int>(params.size())) return fail(Errc::InvalidArgument, "Ordinal value is out of range");
  if (variable.storage.is_hash()) return fail(Errc::InvalidArgument, "Invalid parameter specified: UniqueVariable not allowed");
  if (custom && !variable.storage.varnodes.empty() && variable.storage.varnodes.back().address.space->is_stack() &&
      !is_parameter_offset(*data, static_cast<std::int32_t>(variable.storage.varnodes.back().address.offset))) {
    return fail(Errc::InvalidArgument, "Variable contains invalid stack parameter offset: " + variable.name);
  }
  auto type = check_type(variable.type, false, variable.storage.size());
  if (!type) return std::unexpected(type.error());
  VariableStorage storage;
  if (custom) {
    storage = variable.storage;
    if (storage_valid(storage) && storage.size() != type_length(*type)) {
      auto fit = resize_storage(storage, *type, true, *end);
      if (fit) storage = *fit;
    }
  }
  std::string name = variable.name;
  int param_source = source;
  if (name.empty() || source == default_source_ || program::is_default_parameter_name(name)) {
    name.clear();
    param_source = default_source_;
  }
  std::optional<Record> existing;
  if (storage.kind != VariableStorage::Kind::Unassigned) {
    for (const Record& old : params) {
      auto theirs = storage_of(old);
      if (!theirs) return std::unexpected(theirs.error());
      if (intersect(*theirs, storage)) {
        existing = old;
        break;
      }
    }
    if (auto r = check_conflict(**variables, existing ? existing->key.integer : -1, 0, storage, true); !r) return std::unexpected(r.error());
  }
  std::int64_t made_id = 0;
  if (existing) {
    // Replaces what it overlaps.
    ordinal = std::min(ordinal, static_cast<int>(params.size()) - 1);
    auto at = std::ranges::find_if(params, [&](const Record& r) { return r.key.integer == existing->key.integer; });
    Record moved = *at;
    params.erase(at);
    params.insert(params.begin() + ordinal, moved);
    if (auto r = renumber_parameters(**variables); !r) return std::unexpected(r.error());
    if (!name.empty()) {
      if (auto r = rename_symbol(moved.key.integer, name, param_source); !r) return std::unexpected(r.error());
    }
    auto fresh = symbol(moved.key.integer);
    if (!fresh) return std::unexpected(fresh.error());
    if (auto r = set_storage_and_type(*fresh, storage, *type); !r) return std::unexpected(r.error());
    made_id = moved.key.integer;
  } else {
    for (std::size_t i = static_cast<std::size_t>(ordinal); i < params.size(); ++i) {
      params[i].values[kVariableOffset] = int_value(static_cast<std::int32_t>(i) + 1);
      if (auto r = write_symbol(params[i]); !r) return std::unexpected(r.error());
    }
    auto made = new_variable(name, *end, parameter_type_, ordinal, storage, param_source);
    if (!made) return std::unexpected(made.error());
    if (auto r = set_storage_and_type(*made, storage, *type); !r) return std::unexpected(r.error());
    made_id = made->key.integer;
  }
  if (variable.comment) {
    auto fresh = symbol(made_id);
    if (!fresh) return std::unexpected(fresh.error());
    fresh->values[kComment] = string_value(*variable.comment);
    if (auto r = write_symbol(*fresh); !r) return std::unexpected(r.error());
  }
  if (auto r = note_signature_source(*end, source, *type); !r) return std::unexpected(r.error());
  return made_id;
}

Result<std::int64_t> Editor::add_parameter(std::int64_t id, const NewVariable& variable, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  int count = static_cast<int>((*variables)->params.size());
  if ((data->values[kFunctionFlags].integer & kCustomStorage) == 0) {
    auto layout = dynamic_layout(*end, *data);
    if (!layout) return std::unexpected(layout.error());
    count += static_cast<int>(layout->autos.size());
  }
  return insert_parameter(*end, count, variable, source);
}

Result<void> Editor::remove_parameter(std::int64_t id, int ordinal) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  if ((data->values[kFunctionFlags].integer & kCustomStorage) == 0) {
    auto layout = dynamic_layout(*end, *data);
    if (!layout) return std::unexpected(layout.error());
    if (ordinal < static_cast<int>(layout->autos.size())) return {};
    ordinal -= static_cast<int>(layout->autos.size());
  }
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  if (ordinal < 0 || ordinal >= static_cast<int>((*variables)->params.size())) return fail(Errc::InvalidArgument, "no parameter there");
  return remove_variable((*variables)->params[static_cast<std::size_t>(ordinal)].key.integer);
}

Result<void> Editor::move_parameter(std::int64_t id, int from, int to) {
  if (to < 0) return fail(Errc::InvalidArgument, "invalid toOrdinal specified");
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  int autos = 0;
  if ((data->values[kFunctionFlags].integer & kCustomStorage) == 0) {
    auto layout = dynamic_layout(*end, *data);
    if (!layout) return std::unexpected(layout.error());
    autos = static_cast<int>(layout->autos.size());
    if (from < autos) return fail(Errc::InvalidArgument, "Auto-parameter may not be moved");
    if (to < autos) return fail(Errc::InvalidArgument, "Parameter may not be moved before an auto-parameter");
    from -= autos;
    to -= autos;
  }
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  auto& params = (*variables)->params;
  // moveParameter compares a parameter's own ordinal, autos counted, with `to`, autos not: with an
  // auto-parameter in front, a move of one place on stays where it is.
  if (from < 0 || from >= static_cast<int>(params.size()) || from + autos == to) return {};
  Record moved = params[static_cast<std::size_t>(from)];
  params.erase(params.begin() + from);
  params.insert(to >= static_cast<int>(params.size()) ? params.end() : params.begin() + to, std::move(moved));
  function_changed(*end, true);
  return renumber_parameters(**variables);
}

// SymbolDB.delete for a variable, with VariableDB's callback renumbering what's left.
Result<void> Editor::remove_variable(std::int64_t symbol_id) {
  auto r = symbol(symbol_id);
  if (!r) return std::unexpected(r.error());
  const std::int64_t function = r->values[kParent].integer;
  const bool param = static_cast<int>(r->values[kType].integer) == parameter_type_;
  auto gone = writer_->erase(kSymbols, r->key);
  if (!gone) return std::unexpected(gone.error());
  if (!param) return {};
  function_changed(function, true);
  auto variables = variables_of(function);
  if (!variables) return std::unexpected(variables.error());
  return renumber_parameters(**variables);
}

// FunctionVariables.addLocalVariable.
Result<std::int64_t> Editor::add_local(std::int64_t id, const NewVariable& variable, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto type = check_type(variable.type, false, variable.storage.size());
  if (!type) return std::unexpected(type.error());
  VariableStorage storage = variable.storage;
  if (storage_valid(storage) && storage.size() != type_length(*type)) {
    auto fit = resize_storage(storage, *type, true, *end);
    if (fit) storage = *fit;
  }
  std::string name = variable.name;
  if (name.empty() || program::is_default_parameter_name(name)) {
    name.clear();
    source = default_source_;
  }
  const int first_use = storage.is_stack() ? 0 : variable.first_use;
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  std::optional<Record> existing;
  for (const Record& old : (*variables)->locals) {
    if (static_cast<int>(old.values[kVariableOffset].integer) != first_use) continue;
    auto theirs = storage_of(old);
    if (!theirs) return std::unexpected(theirs.error());
    if (intersect(*theirs, storage)) {
      existing = old;
      break;
    }
  }
  if (auto r = check_conflict(**variables, existing ? existing->key.integer : -1, first_use, storage, true); !r) return std::unexpected(r.error());
  std::int64_t made_id = 0;
  if (existing) {
    if (!name.empty()) {
      if (auto r = rename_symbol(existing->key.integer, name, source); !r) return std::unexpected(r.error());
    }
    auto fresh = symbol(existing->key.integer);
    if (!fresh) return std::unexpected(fresh.error());
    if (auto r = set_storage_and_type(*fresh, storage, *type); !r) return std::unexpected(r.error());
    made_id = existing->key.integer;
  } else {
    auto made = new_variable(name, *end, local_type_, first_use, storage, source);
    if (!made) return std::unexpected(made.error());
    if (auto r = set_storage_and_type(*made, storage, *type); !r) return std::unexpected(r.error());
    made_id = made->key.integer;
  }
  if (variable.comment) {
    auto fresh = symbol(made_id);
    if (!fresh) return std::unexpected(fresh.error());
    fresh->values[kComment] = string_value(*variable.comment);
    if (auto r = write_symbol(*fresh); !r) return std::unexpected(r.error());
  }
  return made_id;
}

// VariableDB.setDataType(type, alignStack, force, source), and the Parameter's dynamic path.
Result<void> Editor::retype_variable(std::int64_t symbol_id, const TypeSpec& type, bool force, int source) {
  auto r = symbol(symbol_id);
  if (!r) return std::unexpected(r.error());
  const std::int64_t function = r->values[kParent].integer;
  auto data = function_data(function);
  if (!data) return std::unexpected(data.error());
  const bool param = static_cast<int>(r->values[kType].integer) == parameter_type_;
  const bool custom = (data->values[kFunctionFlags].integer & kCustomStorage) != 0;
  auto storage = storage_of(*r);
  if (!storage) return std::unexpected(storage.error());
  auto checked = check_type(type, false, storage->size());
  if (!checked) return std::unexpected(checked.error());
  VariableStorage fresh;
  if (!param || custom) {
    auto fit = resize_storage(*storage, *checked, true, function);
    if (fit) {
      auto check = check_storage(*fit, *checked, force, function);
      if (!check) return std::unexpected(check.error());
      auto variables = variables_of(function);
      if (!variables) return std::unexpected(variables.error());
      const int first_use = param ? 0 : static_cast<int>(r->values[kVariableOffset].integer);
      if (auto c = check_conflict(**variables, symbol_id, first_use, *check, force); !c) {
        if (!force) return c;
      } else {
        fresh = *check;
      }
    } else if (!force) {
      return std::unexpected(fit.error());
    }
  }
  auto now = symbol(symbol_id);
  if (!now) return std::unexpected(now.error());
  if (auto w = set_storage_and_type(*now, fresh, *checked); !w) return w;
  if (param) return note_signature_source(function, source, *checked);
  return {};
}

Result<void> Editor::retype_variable(std::int64_t symbol_id, const TypeSpec& type, VariableStorage storage, bool force, int source) {
  auto r = symbol(symbol_id);
  if (!r) return std::unexpected(r.error());
  const std::int64_t function = r->values[kParent].integer;
  auto data = function_data(function);
  if (!data) return std::unexpected(data.error());
  const bool param = static_cast<int>(r->values[kType].integer) == parameter_type_;
  const bool custom = (data->values[kFunctionFlags].integer & kCustomStorage) != 0;
  if (param && !custom) storage = VariableStorage{};
  auto current = storage_of(*r);
  if (!current) return std::unexpected(current.error());
  auto checked = check_type(type, false, current->size());
  if (!checked) return std::unexpected(checked.error());
  if (!param || custom) {
    auto check = check_storage(storage, *checked, force, function);
    if (!check) return std::unexpected(check.error());
    storage = *check;
    auto variables = variables_of(function);
    if (!variables) return std::unexpected(variables.error());
    const int first_use = param ? 0 : static_cast<int>(r->values[kVariableOffset].integer);
    if (auto c = check_conflict(**variables, symbol_id, first_use, storage, force); !c) return c;
  }
  auto now = symbol(symbol_id);
  if (!now) return std::unexpected(now.error());
  if (auto w = set_storage_and_type(*now, storage, *checked); !w) return w;
  if (param) return note_signature_source(function, source, *checked);
  return {};
}

Result<std::optional<std::string>> Editor::variable_comment(std::int64_t symbol_id) {
  auto r = symbol(symbol_id);
  if (!r) return std::unexpected(r.error());
  if (r->values[kComment].null) return std::nullopt;
  return r->values[kComment].bytes;
}

Result<void> Editor::set_variable_comment(std::int64_t symbol_id, std::optional<std::string> comment) {
  auto r = symbol(symbol_id);
  if (!r) return std::unexpected(r.error());
  r->values[kComment] = comment ? string_value(*comment) : null_of(FieldKind::String);
  return write_symbol(*r);
}

// FunctionDB.updateFunction and FunctionVariables.updateFunction.
Result<void> Editor::update_function(std::int64_t id, std::optional<std::string> convention, const std::optional<NewVariable>& result, std::vector<NewVariable> params,
                                     FunctionUpdate update, bool force, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  if (writer_row_ != nullptr) {
    auto current = function_data(*end);
    if (!current) return std::unexpected(current.error());
    const int stored = (static_cast<int>(current->values[kFunctionFlags].integer) & kSignatureSource) >> kSignatureShift;
    if (stored != default_source_ && stored != analysis_source_) {
      auto entry = symbol(*end);
      if (!entry) return std::unexpected(entry.error());
      auto now = function_edit(*end);
      if (!now) return std::unexpected(now.error());
      if (!may_replace(stored, "signature", program_->decode(entry->values[kAddress].integer), signature_text(*now), "")) return {};
    }
  }
  if (auto r = set_custom_storage(*end, update == FunctionUpdate::CustomStorage); !r) return r;
  if (convention) {
    if (auto r = set_calling_convention(*end, *convention); !r) return r;
  }
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  auto name = convention_name(*data);
  if (!name) return std::unexpected(name.error());
  const bool custom = update == FunctionUpdate::CustomStorage;
  auto current = variables_of(*end);
  if (!current) return std::unexpected(current.error());
  // The return, kept if none's given.
  std::optional<TypeSpec> return_type = result ? result->type : std::optional<TypeSpec>(TypeSpec::stored(data->values[kReturnType].integer));
  VariableStorage return_storage;
  if (result) {
    return_storage = result->storage;
  } else if (custom && !data->values[kReturnStorage].null) {
    return_storage = program::parse_storage(data->values[kReturnStorage].bytes, program_->addresses());
  }
  if (!custom) {
    // removeExplicitThisParameter and removeExplicitReturnStoragePtrParameter.
    bool this_removed = false;
    if (*name == "__thiscall") {
      const auto it = std::ranges::find_if(params, [&](const NewVariable& p) { return p.name == kThisName && p.type && is_pointer(*p.type); });
      if (it != params.end()) {
        params.erase(it);
        this_removed = true;
      }
    }
    const auto ret = std::ranges::find_if(params, [&](const NewVariable& p) { return p.name == kReturnPointerName && p.type && is_pointer(*p.type); });
    if (ret != params.end()) {
      if (ret->type->target != nullptr) return_type = *ret->type->target;
      params.erase(ret);
    }
    return_storage = VariableStorage{};
    if (update == FunctionUpdate::DynamicAllParams && !this_removed && *name == "__thiscall" && !params.empty() &&
        params.front().source == default_source_ && params.front().type && type_length(*params.front().type) == types().organization().pointer_size) {
      params.erase(params.begin());
    }
  }
  if (auto r = set_return(*end, return_type, return_storage, source); !r) return r;
  // Names can't clash, with each other or anything else in the function.
  std::set<std::string> others;
  auto children = writer_->keys_where(kSymbols, static_cast<int>(kParent), long_value(*end));
  if (!children) return std::unexpected(children.error());
  for (const db::Value& child : *children) {
    auto c = symbol(child.integer);
    if (!c) return std::unexpected(c.error());
    if (source_of(*c) != default_source_ && static_cast<int>(c->values[kType].integer) != parameter_type_) others.insert(symbol_name(*c));
  }
  for (std::size_t i = 0; i < params.size(); ++i) {
    NewVariable& p = params[i];
    if (p.storage.is_hash()) return fail(Errc::InvalidArgument, "Invalid parameter specified: UniqueVariable not allowed");
    if (!p.name.empty() && !program::is_default_parameter_name(p.name)) {
      for (std::size_t j = 0; j < params.size(); ++j) {
        if (j != i && params[j].name == p.name) return fail(Errc::InvalidArgument, "Duplicate parameter name '" + p.name + "'");
      }
      if (others.contains(p.name)) return fail(Errc::InvalidArgument, "Parameter name conflicts with a symbol within function named '" + p.name + "'");
    }
    auto type = check_type(p.type, false, std::min(1, p.storage.size()));
    if (!type) return std::unexpected(type.error());
    // getResolvedVariable: each in the program as it's checked, so a later one failing leaves it.
    auto resolved = resolve_type(*type);
    if (!resolved) return std::unexpected(resolved.error());
    p.type = TypeSpec::stored(*resolved);
    if (!custom) {
      p.storage = VariableStorage{};
    } else if (storage_valid(p.storage) && p.storage.size() != type_length(*type)) {
      auto fit = resize_storage(p.storage, *type, true, *end);
      if (fit) p.storage = *fit;
    }
  }
  if (custom) {
    for (std::size_t i = 0; i < params.size(); ++i) {
      for (std::size_t j = 0; j < params.size(); ++j) {
        if (i != j && intersect(params[i].storage, params[j].storage)) return fail(Errc::InvalidArgument, "Variable storage conflict between parameters");
      }
      auto now = variables_of(*end);
      if (!now) return std::unexpected(now.error());
      for (const Record& local : (*now)->locals) {
        if (local.values[kVariableOffset].integer != 0) continue;
        auto theirs = storage_of(local);
        if (!theirs) return std::unexpected(theirs.error());
        if (!intersect(*theirs, params[i].storage)) continue;
        if (!force) return fail(Errc::InvalidArgument, "Variable storage conflict with " + symbol_name(local));
        if (auto r = remove_variable(local.key.integer); !r) return r;
      }
    }
  }
  // Old parameters are reused in order, having let go of their names first.
  auto old = variables_of(*end);
  if (!old) return std::unexpected(old.error());
  auto& old_params = (*old)->params;
  for (Record& p : old_params) {
    if (source_of(p) != default_source_) {
      if (auto r = set_name_and_parent(p, "", *end, default_source_, false); !r) return r;
      auto fresh = symbol(p.key.integer);
      if (!fresh) return std::unexpected(fresh.error());
      p = *fresh;
    }
  }
  std::size_t index = 0;
  for (; index < old_params.size() && index < params.size(); ++index) {
    const NewVariable& p = params[index];
    const int param_source = p.source >= 0 ? p.source : source;
    if (!p.name.empty() && !program::is_default_parameter_name(p.name)) {
      if (auto r = rename_symbol(old_params[index].key.integer, p.name, param_source); !r) return r;
    }
    auto fresh = symbol(old_params[index].key.integer);
    if (!fresh) return std::unexpected(fresh.error());
    if (auto r = set_storage_and_type(*fresh, p.storage, *p.type); !r) return r;
    auto commented = symbol(old_params[index].key.integer);
    if (!commented) return std::unexpected(commented.error());
    commented->values[kComment] = p.comment ? string_value(*p.comment) : null_of(FieldKind::String);
    if (auto r = write_symbol(*commented); !r) return r;
  }
  for (std::size_t i = index; i < old_params.size(); ++i) {
    if (auto gone = writer_->erase(kSymbols, old_params[i].key); !gone) return std::unexpected(gone.error());
  }
  for (std::size_t i = index; i < params.size(); ++i) {
    const NewVariable& p = params[i];
    const int param_source = p.source >= 0 ? p.source : source;
    auto made = new_variable(p.name, *end, parameter_type_, static_cast<int>(i), p.storage, param_source);
    if (!made) return std::unexpected(made.error());
    if (auto r = set_storage_and_type(*made, p.storage, *p.type); !r) return r;
    if (p.comment) {
      auto commented = symbol(made->key.integer);
      if (!commented) return std::unexpected(commented.error());
      commented->values[kComment] = string_value(*p.comment);
      if (auto r = write_symbol(*commented); !r) return r;
    }
  }
  auto final_vars = variables_of(*end);
  if (!final_vars) return std::unexpected(final_vars.error());
  if (auto r = renumber_parameters(**final_vars); !r) return r;
  function_changed(*end, true);
  return set_signature_source(*end, source);
}

// FunctionStackFrame.createVariable.
Result<std::int64_t> Editor::create_stack_variable(std::int64_t id, std::string_view name, int offset, const std::optional<TypeSpec>& type, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto checked = check_type(type, false, 1);
  if (!checked) return std::unexpected(checked.error());
  NewVariable variable;
  variable.name = std::string(name);
  variable.type = *checked;
  variable.storage.kind = VariableStorage::Kind::Varnodes;
  variable.storage.varnodes.push_back({{program_->addresses().stack_space(), static_cast<std::uint64_t>(static_cast<std::int64_t>(offset))}, type_length(*checked)});
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  const bool negative = program_->stack_grows_negative();
  if (!is_parameter_offset(*data, offset)) return add_local(*end, variable, source);
  // A parameter: ordered among the others by its offset.
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  auto layout = dynamic_layout(*end, *data);
  if (!layout) return std::unexpected(layout.error());
  const bool custom = (data->values[kFunctionFlags].integer & kCustomStorage) != 0;
  const int autos = custom ? 0 : static_cast<int>(layout->autos.size());
  int ordinal = autos + static_cast<int>((*variables)->params.size());
  for (std::size_t i = 0; i < (*variables)->params.size(); ++i) {
    const VariableStorage storage = custom ? *storage_of((*variables)->params[i]) : layout->params.at(i);
    const auto at = storage.stack_offset();
    if (!at) continue;
    const bool before = negative ? offset <= *at : offset >= *at;
    if (before) {
      ordinal = autos + static_cast<int>(i);
      break;
    }
  }
  auto made = insert_parameter(*end, ordinal, variable, source);
  if (!made) return made;
  if (custom) return made;
  // Where the convention put it is what decides: a stack slot it wouldn't use needs custom storage.
  auto fresh_data = function_data(*end);
  if (!fresh_data) return std::unexpected(fresh_data.error());
  auto fresh = dynamic_layout(*end, *fresh_data);
  if (!fresh) return std::unexpected(fresh.error());
  const int stored = ordinal - autos;
  const auto placed = fresh->params.at(static_cast<std::size_t>(stored)).stack_offset();
  if (placed && *placed == offset) return made;
  if (auto r = set_custom_storage(*end, true); !r) return std::unexpected(r.error());
  // var.setDataType(var.getDataType(), new VariableStorage(offset, var.getLength()), true, source):
  // the parameter's type and length as the convention made it, a pointer where it's forced
  // indirect; by force, so what its storage overlaps (an array parameter it lands inside) is
  // removed (VariableUtilities.checkVariableConflict).
  const VariableStorage& dynamic = fresh->params.at(static_cast<std::size_t>(stored));
  TypeSpec as_made = *checked;
  VariableStorage storage = variable.storage;
  if (dynamic.forced_indirect) {
    as_made = indirect_type(*checked, dynamic);
    storage.varnodes.back().size = type_length(as_made);
  }
  if (auto r = retype_variable(*made, as_made, storage, true, source); !r) return std::unexpected(r.error());
  return made;
}

// FunctionStackFrame.clearVariable.
Result<void> Editor::clear_stack_variable(std::int64_t id, int offset) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  const auto holding = [&]() -> Result<std::optional<std::int64_t>> {
    auto now = function_data(*end);
    if (!now) return std::unexpected(now.error());
    auto layout = dynamic_layout(*end, *now);
    if (!layout) return std::unexpected(layout.error());
    auto variables = variables_of(*end);
    if (!variables) return std::unexpected(variables.error());
    const bool custom = (now->values[kFunctionFlags].integer & kCustomStorage) != 0;
    const auto in = [&](const VariableStorage& s) {
      if (!storage_valid(s) || !s.varnodes.back().address.space->is_stack()) return false;
      const auto at = static_cast<std::int32_t>(s.varnodes.back().address.offset);
      return at <= offset && offset < at + s.varnodes.back().size;
    };
    for (std::size_t i = 0; i < (*variables)->params.size(); ++i) {
      auto stored = storage_of((*variables)->params[i]);
      if (!stored) return std::unexpected(stored.error());
      if (in(custom ? *stored : layout->params.at(i))) return std::optional<std::int64_t>{(*variables)->params[i].key.integer};
    }
    for (const Record& l : (*variables)->locals) {
      auto stored = storage_of(l);
      if (!stored) return std::unexpected(stored.error());
      if (in(*stored)) return std::optional<std::int64_t>{l.key.integer};
    }
    return std::optional<std::int64_t>{};
  };
  auto found = holding();
  if (!found) return std::unexpected(found.error());
  if (!found->has_value()) return {};
  if (auto r = set_custom_storage(*end, true); !r) return r;
  return remove_variable(**found);
}

}  // namespace geryon::edit

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::Address;

namespace {

constexpr std::string_view kTags = "Function Tags";
constexpr std::string_view kTagMap = "Function Tag Map";
constexpr std::string_view kProperties = "Properties";
constexpr std::string_view kCallFixup = "CallFixup";

db::Schema columns_of(FieldKind kind, std::initializer_list<const char*> names) {
  db::Schema s;
  s.version = 0;
  s.key_name = "ID";
  for (const char* name : names) {
    db::Column c;
    c.name = name;
    c.type.kind = kind;
    c.type.code = static_cast<std::uint8_t>(kind);
    s.columns.push_back(std::move(c));
  }
  return s;
}

}  // namespace

Result<std::optional<std::string>> Editor::call_fixup(std::int64_t id) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto record = symbol(*end);
  if (!record) return std::unexpected(record.error());
  const std::string table = "Property Map - " + std::string(kCallFixup);
  if (writer_->find_table(table) == nullptr) return std::nullopt;
  auto row = writer_->get(table, long_value(record->values[kAddress].integer));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return std::nullopt;
  return (**row).values[0].bytes;
}

Result<void> Editor::set_call_fixup(std::int64_t id, std::optional<std::string> name) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto record = symbol(*end);
  if (!record) return std::unexpected(record.error());
  const std::string table = "Property Map - " + std::string(kCallFixup);
  const db::Value key = long_value(record->values[kAddress].integer);
  function_changed(*end, false);
  if (!name) {
    if (writer_->find_table(table) == nullptr) return {};
    auto gone = writer_->erase(table, key);
    if (!gone) return std::unexpected(gone.error());
    return {};
  }
  if (writer_->find_table(table) == nullptr) {
    db::Schema s;
    s.version = 0;
    s.key_name = "Address";
    db::Column c;
    c.name = "Value";
    c.type.kind = FieldKind::String;
    c.type.code = static_cast<std::uint8_t>(FieldKind::String);
    s.columns.push_back(std::move(c));
    if (auto r = writer_->create_table(table, std::move(s)); !r) return r;
    Record row;
    row.key = string_value(kCallFixup);
    row.values = {byte_value(static_cast<int>(program::PropertyValue::String)), null_of(FieldKind::String), int_value(0)};
    if (auto r = writer_->put(kProperties, row); !r) return r;
  }
  Record r;
  r.key = key;
  r.values = {string_value(*name)};
  return writer_->put(table, r);
}

Result<void> Editor::add_function_tag(std::int64_t id, std::string_view name) {
  if (writer_->find_table(kTags) == nullptr) {
    if (auto r = writer_->create_table(kTags, columns_of(FieldKind::String, {"Tag", "Comment"})); !r) return r;
  }
  std::optional<std::int64_t> tag;
  auto scanned = writer_->scan(kTags, [&](const Record& r) {
    if (r.values[0].bytes == name) tag = r.key.integer;
    return !tag;
  });
  if (!scanned) return scanned;
  if (!tag) {
    auto next = writer_->next_key(kTags);
    if (!next) return std::unexpected(next.error());
    Record r;
    r.key = long_value(*next);
    r.values = {string_value(name), string_value("")};
    if (auto w = writer_->put(kTags, r); !w) return w;
    tag = *next;
  }
  if (writer_->find_table(kTagMap) == nullptr) {
    if (auto r = writer_->create_table(kTagMap, columns_of(FieldKind::Long, {"Function ID", "Tag ID"}), {0}); !r) return r;
  }
  auto rows = writer_->keys_where(kTagMap, 0, long_value(id));
  if (!rows) return std::unexpected(rows.error());
  for (const db::Value& row : *rows) {
    auto r = writer_->get(kTagMap, row);
    if (!r) return std::unexpected(r.error());
    if (r->has_value() && (**r).values[1].integer == *tag) return {};
  }
  auto next = writer_->next_key(kTagMap);
  if (!next) return std::unexpected(next.error());
  Record r;
  r.key = long_value(*next);
  r.values = {long_value(id), long_value(*tag)};
  return writer_->put(kTagMap, r);
}

Result<void> Editor::remove_function_tag(std::int64_t id, std::string_view name) {
  if (writer_->find_table(kTagMap) == nullptr) return {};
  std::optional<std::int64_t> tag;
  auto scanned = writer_->scan(kTags, [&](const Record& r) {
    if (r.values[0].bytes == name) tag = r.key.integer;
    return !tag;
  });
  if (!scanned) return scanned;
  if (!tag) return {};
  auto rows = writer_->keys_where(kTagMap, 0, long_value(id));
  if (!rows) return std::unexpected(rows.error());
  for (const db::Value& row : *rows) {
    auto r = writer_->get(kTagMap, row);
    if (!r) return std::unexpected(r.error());
    if (!r->has_value() || (**r).values[1].integer != *tag) continue;
    auto gone = writer_->erase(kTagMap, row);
    if (!gone) return std::unexpected(gone.error());
  }
  return {};
}

namespace {

// The tag of a name's row key, if there's one (Function Tags is scanned: it has no index).
Result<std::optional<std::int64_t>> tag_named(db::Writer& w, std::string_view name) {
  std::optional<std::int64_t> tag;
  if (w.find_table(kTags) == nullptr) return tag;
  auto scanned = w.scan(kTags, [&](const Record& r) {
    if (r.values[0].bytes == name) tag = r.key.integer;
    return !tag;
  });
  if (!scanned) return std::unexpected(scanned.error());
  return tag;
}

}  // namespace

// FunctionTagManagerDB.createFunctionTag: one of that name is kept as it is.
Result<void> Editor::create_function_tag(std::string_view name, std::string_view comment) {
  if (writer_->find_table(kTags) == nullptr) {
    if (auto r = writer_->create_table(kTags, columns_of(FieldKind::String, {"Tag", "Comment"})); !r) return r;
  }
  auto tag = tag_named(*writer_, name);
  if (!tag) return std::unexpected(tag.error());
  if (*tag) return {};
  auto next = writer_->next_key(kTags);
  if (!next) return std::unexpected(next.error());
  Record r;
  r.key = long_value(*next);
  r.values = {string_value(name), string_value(comment)};
  return writer_->put(kTags, r);
}

// FunctionTagDB.setComment: written only when it changes.
Result<void> Editor::set_function_tag_comment(std::string_view name, std::string_view comment) {
  auto tag = tag_named(*writer_, name);
  if (!tag) return std::unexpected(tag.error());
  if (!*tag) return fail(Errc::NotFound, "no function tag " + std::string(name));
  auto row = writer_->get(kTags, long_value(**tag));
  if (!row) return std::unexpected(row.error());
  Record r = **row;
  if (!r.values[1].null && r.values[1].bytes == comment) return {};
  r.values[1] = string_value(comment);
  return writer_->put(kTags, r);
}

// FunctionTagDB.setName, but a name another tag has is refused, or with `merge` the tag's
// functions go to that one and the tag goes (Ghidra writes a second tag of the name).
Result<void> Editor::rename_function_tag(std::string_view name, std::string_view new_name, bool merge) {
  auto tag = tag_named(*writer_, name);
  if (!tag) return std::unexpected(tag.error());
  if (!*tag) return fail(Errc::NotFound, "no function tag " + std::string(name));
  if (name == new_name) return {};
  auto other = tag_named(*writer_, new_name);
  if (!other) return std::unexpected(other.error());
  if (!*other) {
    auto row = writer_->get(kTags, long_value(**tag));
    if (!row) return std::unexpected(row.error());
    Record r = **row;
    r.values[0] = string_value(new_name);
    return writer_->put(kTags, r);
  }
  if (!merge) return fail(Errc::InvalidArgument, "a function tag " + std::string(new_name) + " already exists");
  // Each function with the old tag gets the other (once); the old mappings and tag go.
  if (writer_->find_table(kTagMap) != nullptr) {
    std::vector<Record> mapped;
    std::set<std::int64_t> already;
    if (auto r = writer_->scan(kTagMap, [&](const Record& m) {
          if (m.values[1].integer == **tag) mapped.push_back(m);
          if (m.values[1].integer == **other) already.insert(m.values[0].integer);
          return true;
        });
        !r) {
      return r;
    }
    for (Record m : mapped) {
      if (already.contains(m.values[0].integer)) {
        if (auto gone = writer_->erase(kTagMap, m.key); !gone) return std::unexpected(gone.error());
        continue;
      }
      m.values[1] = long_value(**other);
      if (auto w = writer_->put(kTagMap, m); !w) return w;
    }
  }
  auto gone = writer_->erase(kTags, long_value(**tag));
  if (!gone) return std::unexpected(gone.error());
  return {};
}

// FunctionTagManagerDB.doDeleteTag: its mappings, then the tag.
Result<bool> Editor::delete_function_tag(std::string_view name) {
  auto tag = tag_named(*writer_, name);
  if (!tag) return std::unexpected(tag.error());
  if (!*tag) return false;
  if (writer_->find_table(kTagMap) != nullptr) {
    std::vector<db::Value> keys;
    if (auto r = writer_->scan(kTagMap, [&](const Record& m) {
          if (m.values[1].integer == **tag) keys.push_back(m.key);
          return true;
        });
        !r) {
      return std::unexpected(r.error());
    }
    for (const db::Value& k : keys) {
      if (auto gone = writer_->erase(kTagMap, k); !gone) return std::unexpected(gone.error());
    }
  }
  auto gone = writer_->erase(kTags, long_value(**tag));
  if (!gone) return std::unexpected(gone.error());
  return true;
}

Result<void> Editor::clear_function_tags(std::int64_t id) {
  if (writer_->find_table(kTagMap) == nullptr) return {};
  auto rows = writer_->keys_where(kTagMap, 0, long_value(id));
  if (!rows) return std::unexpected(rows.error());
  for (const db::Value& row : *rows) {
    auto gone = writer_->erase(kTagMap, row);
    if (!gone) return std::unexpected(gone.error());
  }
  return {};
}

bool Editor::is_defined_data(Address address) {
  auto key = program_->address_map().key_of(address);
  if (!key || writer_->find_table("Data") == nullptr) return false;
  auto r = writer_->get("Data", long_value(*key));
  return r && r->has_value();
}

// SymbolUtilities.isReservedDynamicLabelName: a default prefix and an address.
bool Editor::is_reserved_name(std::string_view name) const {
  std::vector<std::string_view> prefixes = {"UNK_", "DAT_", "LAB_", "SUB_", "EXT_", "FUN_", "OFF_"};
  std::string_view tail;
  for (const std::string_view prefix : prefixes) {
    if (name.starts_with(prefix)) tail = name.substr(prefix.size());
  }
  if (tail.empty()) {
    for (const compat::BuiltinType& b : (*profile_).builtins) {
      if (b.label_prefix.empty() || !name.starts_with(b.label_prefix) || name.size() <= b.label_prefix.size() + 1) continue;
      if (name[b.label_prefix.size()] == '_') tail = name.substr(b.label_prefix.size() + 1);
    }
  }
  if (tail.size() < 4) return false;
  return std::ranges::all_of(tail, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); });
}

}  // namespace geryon::edit
