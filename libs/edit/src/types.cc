// Data types as DataTypeManagerDB.resolve makes them: built-ins get a row the first time they're
// used, and pointers and arrays are rows of their own, shared by all who use them.

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <map>
#include <string>
#include <tuple>
#include <vector>

#include "geryon/base/java_int.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "function_records.hh"
#include "records.hh"
#include "type_resolve.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;

namespace {

constexpr std::string_view kBuiltins = "Built-in datatypes";
constexpr std::string_view kPointers = "Pointers";
constexpr std::string_view kArrays = "Arrays";
constexpr std::string_view kParentChild = "DT_PARENT_CHILD";
constexpr std::string_view kCategories = "Categories";
constexpr std::string_view kTypedefs = "Typedefs";
constexpr std::string_view kComposites = "Composite Data Types";
constexpr std::string_view kEnums = "Enumeration Data Types";
constexpr std::string_view kFunctionDefs = "Function Definitions";
constexpr int kKindShift = 56;  // DataTypeManagerDB.DATA_TYPE_KIND_SHIFT
constexpr std::int64_t kRootCategory = 0;

std::string trimmed(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())) != 0) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())) != 0) s.remove_suffix(1);
  return std::string(s);
}

// The C spellings of Ghidra's built-in names.
/// DataTypeUtilities.getCPrimitiveDataType: the built-in a C name is, its spaces made single.
std::optional<std::string_view> c_primitive(std::string_view text) {
  std::string name;
  for (const char c : text) {
    if (std::isspace(static_cast<unsigned char>(c)) != 0) {
      if (!name.empty() && name.back() != ' ') name += ' ';
    } else {
      name += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
  }
  while (!name.empty() && name.back() == ' ') name.pop_back();
  static constexpr std::pair<std::string_view, std::string_view> kNames[] = {
      {"char", "char"}, {"signed char", "char"}, {"unsigned char", "uchar"}, {"short", "short"}, {"short int", "short"}, {"signed short", "short"},
      {"signed short int", "short"}, {"unsigned short", "ushort"}, {"unsigned short int", "ushort"}, {"int", "int"}, {"signed", "int"}, {"signed int", "int"},
      {"unsigned", "uint"}, {"unsigned int", "uint"}, {"long", "long"}, {"long int", "long"}, {"signed long", "long"}, {"signed long int", "long"},
      {"unsigned long", "ulong"}, {"long long", "longlong"}, {"long long int", "longlong"}, {"signed long long", "longlong"},
      {"signed long long int", "longlong"}, {"unsigned long long", "ulonglong"}, {"unsigned long long int", "ulonglong"}, {"float", "float"},
      {"double", "double"}, {"long double", "longdouble"}};
  for (const auto& [c, builtin] : kNames) {
    if (c == name) return builtin;
  }
  return std::nullopt;
}

std::string_view builtin_alias(std::string_view name) {
  static constexpr std::pair<std::string_view, std::string_view> kAliases[] = {
      {"unsigned int", "uint"},        {"unsigned", "uint"},          {"signed int", "int"},
      {"unsigned char", "uchar"},      {"signed char", "schar"},      {"unsigned short", "ushort"},
      {"short int", "short"},          {"unsigned short int", "ushort"}, {"unsigned long", "ulong"},
      {"long int", "long"},            {"unsigned long int", "ulong"}, {"long long", "longlong"},
      {"long long int", "longlong"},   {"unsigned long long", "ulonglong"},
      {"unsigned long long int", "ulonglong"}, {"long double", "longdouble"}, {"_Bool", "bool"},
  };
  for (const auto& [c, ghidra] : kAliases) {
    if (c == name) return ghidra;
  }
  return name;
}

}  // namespace

TypeSpec TypeSpec::stored(std::int64_t id) {
  TypeSpec t;
  t.id = id;
  return t;
}

TypeSpec TypeSpec::of(const compat::BuiltinType& builtin) {
  TypeSpec t;
  t.kind = Kind::Builtin;
  t.builtin = &builtin;
  return t;
}

TypeSpec TypeSpec::pointer(TypeSpec target, int length) {
  TypeSpec t;
  t.kind = Kind::Pointer;
  t.target = std::make_shared<const TypeSpec>(std::move(target));
  t.count = length;
  return t;
}

TypeSpec TypeSpec::array(TypeSpec element, int count) {
  TypeSpec t;
  t.kind = Kind::Array;
  t.target = std::make_shared<const TypeSpec>(std::move(element));
  t.count = count;
  return t;
}

TypeSpec TypeSpec::of(DefinedType type) {
  TypeSpec t;
  t.kind = Kind::Defined;
  t.defined = std::make_shared<const DefinedType>(std::move(type));
  return t;
}

const program::DataTypeManager& Editor::types() {
  if (!types_) {
    if (program_ != nullptr) {
      auto loaded = program::DataTypeManager::load(*program_);
      if (loaded) types_ = std::move(*loaded);
    } else if (auto latest = writer_->database(); latest) {
      // An archive's, as FileDataTypeManager reads it.
      auto loaded = program::DataTypeManager::open_archive(**latest, *profile_, archive_name_);
      if (loaded) types_ = std::move(*loaded);
      // A program's type editor's copy: its own types say they're the program's.
      if (types_ && archive_kind_ == ArchiveKind::Program) types_->set_own_kind(static_cast<int>(ArchiveKind::Program));
    }
  }
  return *types_;
}

void Editor::forget_types() {
  types_.reset();
  type_index_.reset();
  conventions_.reset();
}

namespace {

/// The columns a table's records are indexed by in TypeIndex.
std::vector<int> index_columns(std::string_view table) {
  if (table == kBuiltins) return {0};
  if (table == kPointers) return {0, 2};
  if (table == kArrays) return {0, 1, 2};
  if (table == kCategories) return {0, 1};
  if (table == kTypedefs) return {2, 3};
  if (table == kComposites) return {0, 3};
  if (table == kEnums || table == kFunctionDefs) return {0, 2};
  return {};
}

}  // namespace

/// Adds a record to the index, where none has its name there yet (a scan's first wins).
void Editor::index_record(TypeIndex& index, std::string_view table, const Record& rec) {
  if (table == kBuiltins) {
    index.builtins.emplace(rec.values.at(0).bytes, rec.key.integer);
  } else if (table == kPointers) {
    // CategoryDB's map by name: of two the same, the later record is the one found.
    index.pointers[std::tuple{rec.values.at(0).integer, static_cast<int>(rec.values.at(2).integer), rec.values.at(1).integer}] = rec.key.integer;
  } else if (table == kArrays) {
    index.arrays[std::tuple{rec.values.at(0).integer, static_cast<int>(rec.values.at(1).integer), static_cast<int>(rec.values.at(2).integer), rec.values.at(3).integer}] =
        rec.key.integer;
  } else if (table == kCategories) {
    index.categories.emplace(std::pair{rec.values.at(1).integer, rec.values.at(0).bytes}, rec.key.integer);
    index.category_by_id.emplace(rec.key.integer, std::pair{rec.values.at(0).bytes, rec.values.at(1).integer});
  } else {
    // Name and category, by the column each table keeps them in.
    const std::vector<int> c = index_columns(table);  // name, then category
    const std::int64_t category = rec.values.at(static_cast<std::size_t>(c[1])).integer;
    const std::string& name = rec.values.at(static_cast<std::size_t>(c[0])).bytes;
    if (index.named.emplace(std::pair{category, name}, rec.key.integer).second) {
      const std::string_view base = program::without_conflict(name);
      index.by_base[std::string(base)].emplace_back(category, rec.key.integer);
      if (base.size() != name.size()) index.conflicts[{category, std::string(base)}].emplace_back(name, rec.key.integer);
    }
  }
}

Result<void> Editor::index_types() {
  if (type_index_) return {};
  TypeIndex index;
  for (const std::string_view table : {kBuiltins, kPointers, kArrays, kCategories, kTypedefs, kComposites, kEnums, kFunctionDefs}) {
    if (writer_->find_table(table) == nullptr) continue;
    auto r = writer_->scan(table, [&](const Record& rec) {
      index_record(index, table, rec);
      return true;
    });
    if (!r) return r;
  }
  type_index_ = std::move(index);
  return {};
}

bool Editor::update_type_index(const std::vector<db::RecordChange>& changes) {
  for (const db::RecordChange& c : changes) {
    const std::vector<int> columns = index_columns(c.table);
    if (columns.empty()) continue;
    // A deletion, or a change to what a record is indexed by, has a scan make it again.
    if (!c.after) return false;
    const auto same = [&](int i) {
      const db::Value &a = c.before->values.at(static_cast<std::size_t>(i)), &b = c.after->values.at(static_cast<std::size_t>(i));
      return a.null == b.null && a.integer == b.integer && a.bytes == b.bytes;
    };
    if (c.before && !std::ranges::all_of(columns, same)) return false;
    if (!c.before) index_record(*type_index_, c.table, *c.after);
  }
  return true;
}

Result<TypeSpec> Editor::builtin_type(std::string_view name) {
  for (const compat::BuiltinType& b : profile_->builtins) {
    if (b.name == name) return TypeSpec::of(b);
  }
  return fail(Errc::NotFound, "no built-in type called " + std::string(name));
}

Result<std::optional<std::int64_t>> Editor::type_at_path(const std::vector<std::string>& category, const std::string& name) {
  // The resolve index, which follows what a step makes.
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  std::int64_t at = kRootCategory;
  for (const std::string& part : category) {
    const auto it = type_index_->categories.find({at, part});
    if (it == type_index_->categories.end()) return std::optional<std::int64_t>{};
    at = it->second;
  }
  const auto it = type_index_->named.find({at, name});
  if (it == type_index_->named.end()) return std::optional<std::int64_t>{};
  return std::optional<std::int64_t>{it->second};
}

Result<TypeSpec> Editor::parse_type(std::string_view text) {
  std::string base = trimmed(text);
  std::size_t end = base.find_first_of("*[");
  const std::string suffix = end == std::string::npos ? std::string() : base.substr(end);
  base = trimmed(std::string_view(base).substr(0, end));
  for (const std::string_view word : {"const ", "volatile ", "struct ", "union ", "enum "}) {
    if (base.starts_with(word)) base = trimmed(std::string_view(base).substr(word.size()));
  }
  if (base.empty()) return fail(Errc::InvalidArgument, "that isn't a data type");
  const std::string_view wanted = builtin_alias(base);
  std::optional<TypeSpec> found;
  if (wanted == "undefined" || wanted == "/undefined") found = TypeSpec::stored(0);  // DataType.DEFAULT, by name or path
  // DataTypeParser.findDataType: C's names are the built-ins whatever the program holds
  // (getCPrimitiveDataType); a path is where it says; a name is the one type of that name, or
  // .conflicts of it all equivalent to the first, or failing them, the built-in so named.
  if (const auto primitive = c_primitive(base); !found && primitive) {
    for (const compat::BuiltinType& b : profile_->builtins) {
      if (b.name == *primitive) found = TypeSpec::of(b);
    }
  }
  if (!found && wanted.starts_with("/")) {
    if (const program::DataTypeRecord* t = types().listed_named(wanted)) found = TypeSpec::stored(t->id);
  } else if (!found) {
    const std::vector<const program::DataTypeRecord*> named = types().named_like(wanted);
    if (named.size() == 1) {
      found = TypeSpec::stored(named.front()->id);
    } else if (named.size() > 1) {
      // pickFromPossibleEquivalentDataTypes.
      detail::Resolver resolver(*this);
      auto first = resolver.view(named.front()->id);
      if (!first) return std::unexpected(first.error());
      for (const program::DataTypeRecord* t : named) {
        auto other = resolver.view(t->id);
        if (!other) return std::unexpected(other.error());
        auto same = resolver.equivalent(*first, *other, std::nullopt);
        if (!same) return std::unexpected(same.error());
        if (!*same) return fail(Errc::NotFound, "Unrecognized data type of \"" + std::string(wanted) + "\"");
      }
      found = TypeSpec::stored(named.front()->id);
    }
  }
  if (!found && type_fallback_) {
    // A type editor's copy: what it doesn't have yet, its original's manager may.
    auto brought = type_fallback_(wanted);
    if (!brought) return std::unexpected(brought.error());
    if (*brought) found = TypeSpec::stored(**brought);
  }
  if (!found) {
    // A built-in by its path in the root ("/int") as well as by its name.
    const std::string_view bare = wanted.starts_with("/") && wanted.find('/', 1) == std::string_view::npos ? wanted.substr(1) : wanted;
    for (const compat::BuiltinType& b : profile_->builtins) {
      if (b.name != wanted && b.name != bare) continue;
      found = TypeSpec::of(b);
      if (b.name.starts_with("pointer")) {  // resolve keeps these as a row of Pointers, not a built-in
        int bits = 0;
        std::from_chars(b.name.data() + 7, b.name.data() + b.name.size(), bits);
        found = TypeSpec{.kind = TypeSpec::Kind::Pointer, .target = nullptr, .count = bits / 8};
      }
      break;
    }
  }
  if (!found) return fail(Errc::NotFound, "no data type called " + std::string(wanted));
  TypeSpec out = *found;
  std::string_view rest = suffix;
  while (!rest.empty()) {
    if (std::isspace(static_cast<unsigned char>(rest.front())) != 0) {
      rest.remove_prefix(1);
    } else if (rest.front() == '*') {
      rest.remove_prefix(1);
      int bits = 0;
      const auto [end_of_number, ec] = std::from_chars(rest.data(), rest.data() + rest.size(), bits);
      if (ec == std::errc() && bits > 0) rest.remove_prefix(static_cast<std::size_t>(end_of_number - rest.data()));
      out = TypeSpec::pointer(std::move(out), bits / 8);
    } else if (rest.front() == '[') {
      // A run of dimensions reads as C's: byte[9][32] is nine byte[32]s, as Ghidra names it.
      std::vector<int> counts;
      while (!rest.empty() && rest.front() == '[') {
        rest.remove_prefix(1);
        int count = 0;
        const auto [end_of_number, ec] = std::from_chars(rest.data(), rest.data() + rest.size(), count);
        if (ec != std::errc() || count < 0 || end_of_number == rest.data() + rest.size() || *end_of_number != ']') {
          return fail(Errc::InvalidArgument, "that isn't an array size");
        }
        rest.remove_prefix(static_cast<std::size_t>(end_of_number - rest.data()) + 1);
        counts.push_back(count);
      }
      for (auto count = counts.rbegin(); count != counts.rend(); ++count) out = TypeSpec::array(std::move(out), *count);
    } else {
      return fail(Errc::InvalidArgument, "that isn't a data type");
    }
  }
  return out;
}

int Editor::type_length(const TypeSpec& type) {
  switch (type.kind) {
    case TypeSpec::Kind::Stored:
      if (const auto it = new_types_.find(type.id); it != new_types_.end()) return it->second.length;
      return type.id == 0 ? 1 : types().length(type.id);
    case TypeSpec::Kind::Builtin: return types().builtin_metrics(type.builtin->class_name).length;
    case TypeSpec::Kind::Pointer: return type.count != 0 ? type.count : types().organization().pointer_size;
    case TypeSpec::Kind::Array: {
      // ArrayDataType: as many as it holds of the element's aligned length.
      if (type.count == 0) return 1;  // "0-length datatype instance not supported"
      const TypeSpec& element = *type.target;
      int size = type_length(element);
      if (element.kind == TypeSpec::Kind::Stored && size > 0) size = id_aligned_length(element.id);
      if (element.kind == TypeSpec::Kind::Builtin) {
        const auto metrics = types().builtin_metrics(element.builtin->class_name);
        if (metrics.aligned_length > 0) size = metrics.aligned_length;
      }
      return java_int::mul(type.count, size);
    }
    case TypeSpec::Kind::Defined: {
      const DefinedType& d = *type.defined;
      if (d.what == DefinedType::What::Enum) return d.length;
      if (d.what == DefinedType::What::Typedef && d.target) return type_length(*d.target);
      return 1;
    }
  }
  return 0;
}

std::int64_t Editor::type_category(const TypeSpec& type) {
  switch (type.kind) {
    case TypeSpec::Kind::Stored: {
      if (const auto it = new_types_.find(type.id); it != new_types_.end()) return it->second.category;
      const program::DataTypeRecord* t = types().find(type.id);
      return t != nullptr ? t->category : kRootCategory;
    }
    case TypeSpec::Kind::Builtin: return kRootCategory;
    case TypeSpec::Kind::Pointer:
    case TypeSpec::Kind::Array: return type.target != nullptr ? type_category(*type.target) : kRootCategory;
    case TypeSpec::Kind::Defined: {
      auto id = category_id(type.defined->category);
      return id ? *id : kRootCategory;
    }
  }
  return kRootCategory;
}

Result<std::int64_t> Editor::category_id(const std::vector<std::string>& path) {
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  std::int64_t at = kRootCategory;
  for (const std::string& name : path) {
    if (const auto it = type_index_->categories.find({at, name}); it != type_index_->categories.end()) {
      at = it->second;
      continue;
    }
    auto key = writer_->next_key(kCategories);
    if (!key) return std::unexpected(key.error());
    if (*key == kRootCategory) key = kRootCategory + 1;  // CategoryDBAdapterV0.createCategory: 0 is the root's
    Record r;
    r.key = long_value(*key);
    r.values = {string_value(name), long_value(at)};
    if (auto w = writer_->put(kCategories, r); !w) return std::unexpected(w.error());
    type_index_->categories.emplace(std::pair{at, name}, *key);
    type_index_->category_by_id.emplace(*key, std::pair{name, at});
    at = *key;
  }
  return at;
}

int Editor::id_alignment(std::int64_t id) {
  if (const auto it = new_types_.find(id); it != new_types_.end()) return it->second.alignment;
  return types().alignment(id);
}

int Editor::id_aligned_length(std::int64_t id) {
  if (const auto it = new_types_.find(id); it != new_types_.end()) return it->second.aligned_length >= 0 ? it->second.aligned_length : it->second.length;
  return types().aligned_length(id);
}

Result<void> Editor::replace_component(program::Address at, const TypeSpec& type, std::optional<std::string> name, std::optional<std::string> comment) {
  constexpr std::string_view kComponents = "Component Data Types", kData = "Data";
  constexpr int kParent = 0, kOffset = 1, kType = 2, kName = 3, kComment = 4, kLength = 5, kOrdinal = 6;  // ComponentDBAdapterV0
  constexpr int kLastChange = 10;                                                                             // CompositeDBAdapter
  // The defined data holding the address: its start and its type.
  std::optional<std::pair<program::Address, std::int64_t>> holder;
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  // The data at the address, else the last one before it.
  auto row = writer_->before(kData, long_value(*key + 1));
  if (!row) return std::unexpected(row.error());
  if (row->has_value()) {
    const program::Address start = program_->decode((**row).key.integer);
    const int length = type_length(TypeSpec::stored((**row).values[0].integer));
    if (start.space == at.space && start.offset <= at.offset && at.offset < start.offset + static_cast<std::uint64_t>(std::max(length, 1))) {
      holder = std::pair{start, (**row).values[0].integer};
    }
  }
  if (!holder) return fail(Errc::NotFound, "no data holds that address");
  const std::int64_t composite = types().typedef_base(holder->second);
  if (program::type_kind(composite) != program::TypeKind::Composite) return fail(Errc::InvalidArgument, "the data there isn't a structure");
  const auto offset = static_cast<std::int64_t>(at.offset - holder->first.offset);
  // The last defined component containing the offset: of those the read types have, by ordinal,
  // the last to start at or before it, then its record as it is now.
  std::optional<Record> found;
  const auto contains = [&](const Record& c) {
    const std::int64_t start = c.values[kOffset].integer, length = c.values[kLength].integer;
    return start <= offset && offset < start + std::max<std::int64_t>(length, 1);
  };
  if (const program::DataTypeRecord* t = types().find(composite)) {
    for (auto it = t->components.rbegin(); it != t->components.rend() && !found; ++it) {
      if (it->offset > offset || offset >= it->offset + std::max(it->length, 1)) continue;
      auto row = writer_->get(kComponents, long_value(it->key));
      if (!row) return std::unexpected(row.error());
      if (row->has_value() && contains(**row)) found = **row;
    }
  }
  // What this step added isn't read yet.
  if (!found) {
    auto rows = writer_->keys_where(kComponents, kParent, long_value(composite));
    if (!rows) return std::unexpected(rows.error());
    for (const db::Value& key : *rows) {
      auto row = writer_->get(kComponents, key);
      if (!row) return std::unexpected(row.error());
      if (!row->has_value()) continue;
      const Record& c = **row;
      if (contains(c) && (!found || c.values[kOrdinal].integer > found->values[kOrdinal].integer)) found = c;
    }
  }
  if (!found) return fail(Errc::Unsupported, "only a defined component is replaced here");
  auto id = resolve_type(type);
  if (!id) return std::unexpected(id.error());
  const std::int64_t old_type = found->values[kType].integer;
  if (found->values[kOffset].integer != offset || found->values[kLength].integer != type_length(type) || old_type == 0 || *id == 0) {
    return fail(Errc::Unsupported, "only the same-size replacement of a whole component is ported");
  }
  Record updated = *found;
  updated.values[kType] = long_value(*id);
  updated.values[kName] = name ? string_value(*name) : null_of(db::FieldKind::String);
  updated.values[kComment] = comment ? string_value(*comment) : null_of(db::FieldKind::String);
  if (auto w = writer_->put(kComponents, updated); !w) return w;
  // oldDt.removeParent: the first record linking them.
  if (writer_->find_table(kParentChild) != nullptr) {
    auto links = writer_->keys_where(kParentChild, 1, long_value(old_type));
    if (!links) return std::unexpected(links.error());
    for (const db::Value& key : *links) {
      auto link = writer_->get(kParentChild, key);
      if (!link) return std::unexpected(link.error());
      if (link->has_value() && (**link).values[0].integer == composite) {
        if (auto gone = writer_->erase(kParentChild, key); !gone) return std::unexpected(gone.error());
        break;
      }
    }
  }
  if (auto r = parent_child(composite, *id, false); !r) return r;
  auto record = writer_->get(kComposites, long_value(composite));
  if (!record) return std::unexpected(record.error());
  if (record->has_value()) {
    Record r = **record;
    r.values[kLastChange] = long_value(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    if (auto w = writer_->put(kComposites, r); !w) return w;
  }
  return {};
}

Result<void> Editor::parent_child(std::int64_t parent, std::int64_t child, bool always) {
  if (writer_->find_table(kParentChild) == nullptr) return {};
  if (!always && (child <= 0 || static_cast<std::uint64_t>(child) >> kKindShift == 0)) return {};
  auto key = writer_->next_key(kParentChild);
  if (!key) return std::unexpected(key.error());
  Record r;
  r.key = long_value(*key);
  r.values = {long_value(parent), long_value(child)};
  return writer_->put(kParentChild, r);
}

Result<std::int64_t> Editor::resolve_type(const TypeSpec& type) {
  // DataTypeManager.resolve(dt, null): the program's own as itself, the rest with the default
  // handler.
  if (type.kind == TypeSpec::Kind::Stored) return type.id;
  return resolve_made([&](Resolver& r) { return r.of(type); }, ConflictHandler::Default);
}

Result<std::int64_t> Editor::resolve_type(const TypeSpec& type, ConflictHandler handler) {
  if (type.kind == TypeSpec::Kind::Stored) return type.id;
  return resolve_made([&](Resolver& r) { return r.of(type); }, handler);
}

Result<std::int64_t> Editor::resolve_local_type(const TypeSpec& type, ConflictHandler handler) {
  if (type.kind == TypeSpec::Kind::Stored) return type.id;
  return resolve_made(
      [&](Resolver& r) -> Result<DataTypePtr> {
        auto made = r.of(type);
        if (!made || *made == nullptr) return made;
        (*made)->source = SourceArchive{manager_id(), manager_name(), manager_kind(), std::nullopt, 0, false};
        (*made)->universal_id = detail::new_universal_id();
        return made;
      },
      handler);
}

bool Editor::is_void(const TypeSpec& type) {
  if (type.kind == TypeSpec::Kind::Stored) {
    if (const auto it = new_types_.find(type.id); it != new_types_.end()) return it->second.builtin != nullptr && it->second.builtin->name == "void";
  }
  return (type.kind == TypeSpec::Kind::Builtin && type.builtin->name == "void") ||
         (type.kind == TypeSpec::Kind::Stored && type.id != 0 && program::is_void_type(types(), type.id));
}

bool Editor::is_float(const TypeSpec& type) {
  if (type.kind == TypeSpec::Kind::Stored) {
    if (const auto it = new_types_.find(type.id); it != new_types_.end()) return it->second.builtin != nullptr && it->second.builtin->metatype == program::kMetaFloat;
  }
  return type.kind == TypeSpec::Kind::Stored ? type.id != 0 && types().metatype(types().typedef_base(type.id)) == program::kMetaFloat
                                             : type.kind == TypeSpec::Kind::Builtin && type.builtin->metatype == program::kMetaFloat;
}

// VariableUtilities.checkDataType.
Result<TypeSpec> Editor::check_type(const std::optional<TypeSpec>& given, bool void_ok, int default_size) {
  if (!given) return undefined_type(default_size);
  TypeSpec type = *given;
  const bool stored = type.kind == TypeSpec::Kind::Stored;
  const std::int64_t base = stored ? types().typedef_base(type.id) : 0;
  if (stored && type.id != 0 && program::type_kind(base) == program::TypeKind::BitField) return fail(Errc::InvalidArgument, "Bitfield not permitted");
  if (stored && type.id != 0 && program::type_kind(base) == program::TypeKind::FunctionDef) type = TypeSpec::pointer(std::move(type));
  if (is_void(type)) {
    if (!void_ok) return fail(Errc::InvalidArgument, "The void type is not permitted - allowed for function return use only");
    return type;
  }
  const int length = type_length(type);
  if (length <= 0) return fail(Errc::InvalidArgument, "Unsupported data type length (" + std::to_string(length) + ")");
  return type;
}

// Undefined.getUndefinedDataType.
TypeSpec Editor::undefined_type(int size) {
  const auto named = [&](std::string name) -> std::optional<TypeSpec> {
    for (const compat::BuiltinType& b : profile_->builtins) {
      if (b.name == name) return TypeSpec::of(b);
    }
    return std::nullopt;
  };
  if (size < 1) return TypeSpec::stored(0);
  if (size <= 8) {
    if (auto t = named("undefined" + std::to_string(size))) return *t;
  }
  return TypeSpec::array(*named("undefined1"), size);
}

}  // namespace geryon::edit
