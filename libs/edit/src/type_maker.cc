// DataTypeImpl's kinds as Java code builds them in a program's data type manager, as
// StructureDataType, UnionDataType, CompositeDataTypeImpl, EnumDataType, ArrayDataType,
// PointerDataType, TypedefDataType, FunctionDefinitionDataType, ParameterDefinitionImpl and
// BitFieldDataType make and edit them. A Java IllegalArgumentException is Errc::InvalidArgument,
// an InvalidDataTypeException Errc::Unsupported and an AssertException Errc::Internal.

#include "geryon/edit/type_maker.hh"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <limits>
#include <set>
#include <tuple>

#include "geryon/base/java_char.hh"
#include "geryon/base/java_int.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/address.hh"
#include "records.hh"
#include "type_layout.hh"
#include "type_resolve.hh"
#include "type_util.hh"

namespace geryon::edit {

using detail::Component;
using K = DataType::Kind;

namespace {

/// DataTypeUtilities.getConflictValue of a name: -1 for none, 0 for ".conflict", else its number.
int conflict_number(std::string_view name) {
  const std::string_view base = program::without_conflict(name);
  if (base.size() == name.size()) return -1;
  std::size_t p = name.rfind(".conflict") + 9;
  if (p < name.size() && name[p] == '_') ++p;
  if (p == name.size()) return 0;
  int value = 0;
  const auto [end, ec] = std::from_chars(name.data() + p, name.data() + name.size(), value);
  return ec == std::errc() && end == name.data() + name.size() ? value : -1;
}


constexpr std::int64_t kRootCategory = 0;
constexpr int kNoPacking = -1, kDefaultPacking = 0;
constexpr int kDefaultAlignment = 0, kMachineAlignment = -1;
constexpr int kMaxBitLength = 255;

std::int64_t now_ms() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

bool is_bitfield(const DataTypePtr& t) { return t != nullptr && t->kind == K::BitField; }
bool is_void(const DataType& t) { return t.kind == K::BuiltIn && t.builtin != nullptr && t.builtin->class_name == "ghidra.program.model.data.VoidDataType"; }

/// BitFieldDataType.getEffectiveBitSize and getMinimumStorageSize.
int effective_bits(int declared, int base_size) { return std::min(8 * base_size, declared); }
int minimum_storage(int bits, int bit_offset = 0) { return bits == 0 ? 1 : (bits + bit_offset % 8 + 7) / 8; }

/// BitOffsetComparator.getNormalizedBitfieldOffset.
int normalized_bit_offset(int byte_offset, int storage_size, int effective_bit_size, int bit_offset, bool big_endian) {
  int offset = 8 * byte_offset;
  if (effective_bit_size == 0) {
    effective_bit_size = 1;
    if (big_endian) {
      bit_offset |= 7;
    } else {
      bit_offset &= ~7;
    }
  }
  return big_endian ? offset + 8 * storage_size - effective_bit_size - bit_offset : offset + bit_offset;
}

/// Collections.binarySearch of the components with BitOffsetComparator.INSTANCE_BE or _LE, each
/// component's first and last bit given by `range` (none at all for one with no bits).
template <class Range>
int bit_search(const std::vector<Component>& components, int bit, const Range& range) {
  int low = 0, high = static_cast<int>(components.size()) - 1;
  while (low <= high) {
    const int mid = static_cast<int>(static_cast<unsigned>(low + high) >> 1);
    const auto [start, end] = range(components[static_cast<std::size_t>(mid)]);
    const int cmp = bit < start ? 1 : bit > end ? -1 : 0;
    if (cmp < 0) {
      low = mid + 1;
    } else if (cmp > 0) {
      high = mid - 1;
    } else {
      return mid;
    }
  }
  return -(low + 1);
}

/// Collections.binarySearch of the components with OrdinalComparator.
int ordinal_search(const std::vector<Component>& components, int ordinal) {
  int low = 0, high = static_cast<int>(components.size()) - 1;
  while (low <= high) {
    const int mid = static_cast<int>(static_cast<unsigned>(low + high) >> 1);
    const int at = components[static_cast<std::size_t>(mid)].ordinal;
    if (at < ordinal) {
      low = mid + 1;
    } else if (at > ordinal) {
      high = mid - 1;
    } else {
      return mid;
    }
  }
  return -(low + 1);
}

/// afterNonZeroComponentsAtOffset: past the zero-length components at the offset.
int after_zero_length_at(const std::vector<Component>& components, int index, int offset) {
  while (index < static_cast<int>(components.size())) {
    const Component& c = components[static_cast<std::size_t>(index)];
    if (c.offset != offset || c.length != 0) break;
    ++index;
  }
  return index;
}

/// advanceToLastComponentContainingOffset.
int last_containing(const std::vector<Component>& components, int index, int offset) {
  while (index < static_cast<int>(components.size()) - 1) {
    if (!detail::contains(components[static_cast<std::size_t>(index + 1)], offset)) break;
    ++index;
  }
  return index;
}

/// A component as DataTypeComponentImpl's constructor makes it: the field name cleaned up, a blank
/// comment none, a zero-length bit-field no length.
Component make_component(DataTypePtr type, int length, int ordinal, int offset, const std::optional<std::string>& name, const std::optional<std::string>& comment) {
  Component c;
  c.type = std::move(type);
  c.length = length;
  c.ordinal = ordinal;
  c.offset = offset;
  c.name = name ? detail::field_name(*name) : std::nullopt;
  c.comment = comment ? detail::comment_of(*comment) : std::nullopt;
  if (c.type != nullptr && c.type->kind == K::BitField && c.type->bit_size == 0) c.length = 0;  // isZeroBitFieldComponent
  return c;
}

void sync_flags(DataType& c) {
  c.empty = c.length == 0;
  c.not_yet_defined = c.num_components == 0 && c.packing < kDefaultPacking;
}

}  // namespace

TypeMaker::TypeMaker(Editor& editor) : e_(editor) { reset_views(); }

TypeMaker::~TypeMaker() { release(); }

void TypeMaker::reset_views() {
  for (std::unique_ptr<detail::Resolver>* lot : {&views_, &whole_}) {
    if (!*lot) continue;
    if (cut_stale_) {
      (*lot)->cut_views();
      lot->reset();
    } else if (drop_stale_) {
      // A view in a cycle (a type that refers back to itself) outlives its lot; release() cuts it.
      (*lot)->watch_views(dropped_);
      lot->reset();
      if (dropped_.size() >= prune_dropped_at_) {
        std::erase_if(dropped_, [](const std::weak_ptr<DataType>& w) { return w.expired(); });
        prune_dropped_at_ = std::max<std::size_t>(4096, dropped_.size() * 2);
      }
    } else {
      old_views_.push_back(std::move(*lot));
    }
  }
  views_ = std::make_unique<detail::Resolver>(e_);
  views_->set_shallow(shallow_);
}

void TypeMaker::shallow_views(bool shallow) {
  shallow_ = shallow;
  reset_views();
}

Result<DataTypePtr> TypeMaker::whole(std::int64_t id) {
  if (!shallow_) return stored(id);
  if (!whole_) whole_ = std::make_unique<detail::Resolver>(e_);
  return whole_->view(id);
}

void TypeMaker::release() {
  for (const DataTypePtr& t : made_) {
    t->target.reset();
    t->components.clear();
    t->parameters.clear();
  }
  made_.clear();
  parents_.clear();
  for (const std::weak_ptr<DataType>& w : dropped_) {
    if (const DataTypePtr t = w.lock()) {
      t->target.reset();
      t->components.clear();
      t->parameters.clear();
    }
  }
  dropped_.clear();
  prune_dropped_at_ = 4096;
  if (views_) views_->cut_views();
  if (whole_) whole_->cut_views();
  whole_.reset();
  for (const auto& r : old_views_) r->cut_views();
  old_views_.clear();
  views_ = std::make_unique<detail::Resolver>(e_);
  views_->set_shallow(shallow_);
}

DataTypePtr TypeMaker::made(K kind, Path category, std::string name) {
  // DataTypeImpl's constructor: made now, in the program's manager.
  auto out = std::make_shared<DataType>();
  out->kind = kind;
  out->category = std::move(category);
  out->name = std::move(name);
  out->last_change = now_ms();
  out->managed = true;
  made_.push_back(out);
  return out;
}

const compat::DataOrganization& TypeMaker::organization() { return e_.types().organization(); }

// Measures.

int TypeMaker::length(const DataType& t) {
  // BitFieldDataType.getLength: the bytes its bits take, not its base's.
  if (t.kind == K::BitField) return t.storage_size;
  if (t.measured) return *t.measured;
  if (t.program_id) return e_.type_length(TypeSpec::stored(*t.program_id));
  switch (t.kind) {
    case K::Default: return 1;
    case K::BuiltIn: return t.builtin != nullptr ? e_.types().builtin_metrics(t.builtin->class_name).length : -1;
    case K::Pointer: return t.length > 0 ? t.length : e_.types().organization().pointer_size;
    case K::Array: {
      // getElementLength: the dynamic one given, else the element's aligned length now.
      if (t.count == 0) return 1;  // "0-length datatype instance not supported"
      if (t.length >= 0) return java_int::mul(t.count, t.length);
      return java_int::mul(t.count, t.target != nullptr ? aligned_length(*t.target) : 1);
    }
    case K::Typedef: return t.target != nullptr ? length(*t.target) : 1;
    case K::Enum: return t.length;
    case K::Structure:
    case K::Union: return t.length == 0 ? 1 : t.length;  // "positive length required"
    case K::Function: return -1;
    case K::BitField: return t.storage_size;
  }
  return -1;
}

int TypeMaker::aligned_length(const DataType& t) {
  if (t.program_id) return e_.id_aligned_length(*t.program_id);
  if (t.kind == K::Typedef) return t.target != nullptr ? aligned_length(*t.target) : 1;
  if (t.kind == K::BuiltIn && t.builtin != nullptr) {
    const auto m = e_.types().builtin_metrics(t.builtin->class_name);
    return m.aligned_length > 0 ? m.aligned_length : m.length;
  }
  return length(t);
}

int TypeMaker::alignment(const DataType& t) {
  if (t.program_id) return e_.id_alignment(*t.program_id);
  const program::DataTypeManager& types = e_.types();
  switch (t.kind) {
    case K::Default: return types.size_alignment(1);
    case K::BuiltIn: return t.builtin != nullptr ? types.builtin_metrics(t.builtin->class_name).alignment : 1;
    case K::Pointer: return types.pointer_alignment(length(t));
    case K::Array:
    case K::Typedef:
      // DataTypeImpl.getAlignment: 1 for a negative length (an array whose int length wrapped).
      if (length(t) < 0) return 1;
      return t.target != nullptr ? alignment(*t.target) : 1;
    case K::Enum: return types.size_alignment(t.length);
    case K::Structure:
    case K::Union: return t.alignment;
    case K::Function: return 1;
    case K::BitField: return t.target != nullptr ? alignment(*t.target) : 1;
  }
  return 1;
}

bool TypeMaker::not_yet_defined(const DataType& t) { return t.is_composite() && t.num_components == 0 && t.packing < kDefaultPacking; }

bool TypeMaker::is_integer(const DataType& t) {
  return t.kind == K::BuiltIn && t.builtin != nullptr && compat::is_integer(*t.builtin);
}

bool TypeMaker::is_dynamic(const DataType& t) { return t.kind == K::BuiltIn && t.builtin != nullptr && e_.types().builtin_metrics(t.builtin->class_name).length < 0; }

std::string TypeMaker::name_of(const DataType& t) { return detail::java_name(&t); }

std::string TypeMaker::path_of(const DataType& t) { return detail::path_of(t); }

const DataTypePtr& TypeMaker::typedef_base(const DataTypePtr& t) {
  const DataTypePtr* at = &t;
  for (int i = 0; *at != nullptr && (*at)->kind == K::Typedef && i < 64; ++i) at = &(*at)->target;
  return *at;
}

// The program's manager.

Result<DataTypePtr> TypeMaker::stored(std::int64_t id) { return views_->view(id); }

Result<bool> TypeMaker::dwarf_conflict_uses_existing(const DataTypePtr& added, const DataTypePtr& existing) {
  auto r = views_->resolve_conflict(detail::Handler{ConflictHandler::Dwarf, false}, added, existing);
  if (!r) return std::unexpected(r.error());
  return *r == detail::ConflictResult::UseExisting;
}

Result<DataTypePtr> TypeMaker::find(const Path& category, const std::string& name) {
  if (auto r = e_.index_types(); !r) return std::unexpected(r.error());
  std::int64_t at = kRootCategory;
  for (const std::string& part : category) {
    const auto it = e_.type_index_->categories.find({at, part});
    if (it == e_.type_index_->categories.end()) return DataTypePtr{};
    at = it->second;
  }
  const std::optional<std::int64_t> id = find_id(at, name, 0);
  if (!id) return DataTypePtr{};
  return stored(*id);
}

std::optional<std::int64_t> TypeMaker::find_id(std::int64_t category, std::string_view name, int depth) {
  // CategoryDB.getDataType(name): a named type of the category (a built-in the program stores is
  // in the root too), or a pointer or array there, whose name is its target's and its length's
  // (or its element's and its count's).
  const Editor::TypeIndex& index = *e_.type_index_;
  if (const auto it = index.named.find({category, std::string(name)}); it != index.named.end()) return it->second;
  if (category == kRootCategory) {
    if (const auto it = index.builtins.find(std::string(name)); it != index.builtins.end()) return it->second;
  }
  if (depth > 64) return std::nullopt;
  // "X *" and "X *NN": a pointer to X, of the default length or NN bits.
  if (const std::size_t star = name.rfind(" *"); star != std::string_view::npos) {
    const std::string_view bits = name.substr(star + 2);
    if (std::ranges::all_of(bits, [](char c) { return c >= '0' && c <= '9'; })) {
      const int length = bits.empty() ? -1 : std::stoi(std::string(bits)) / 8;
      if (const auto target = find_id(category, name.substr(0, star), depth + 1)) {
        if (const auto it = index.pointers.find({*target, length, category}); it != index.pointers.end()) return it->second;
      }
    }
  }
  // "X[n]...": an array of n of what's named without its first trailing dimension.
  if (name.ends_with(']')) {
    std::size_t first = name.size();
    while (first > 0 && name[first - 1] == ']') {
      const std::size_t open = name.rfind('[', first - 1);
      if (open == std::string_view::npos || open + 1 >= first - 1 ||
          !std::all_of(name.begin() + static_cast<std::ptrdiff_t>(open + 1), name.begin() + static_cast<std::ptrdiff_t>(first - 1), [](char c) { return c >= '0' && c <= '9'; })) {
        break;
      }
      first = open;
    }
    if (first < name.size()) {
      const std::size_t close = name.find(']', first);
      const int count = std::stoi(std::string(name.substr(first + 1, close - first - 1)));
      const std::string element = std::string(name.substr(0, first)) + std::string(name.substr(close + 1));
      if (const auto target = find_id(category, element, depth + 1)) {
        if (const auto it = index.arrays.find({*target, count, -1, category}); it != index.arrays.end()) return it->second;
      }
    }
  }
  return std::nullopt;
}

Result<std::vector<DataTypePtr>> TypeMaker::by_base_name(const Path& category, const std::string& name) {
  std::vector<DataTypePtr> out;
  if (auto r = e_.index_types(); !r) return std::unexpected(r.error());
  const Editor::TypeIndex& index = *e_.type_index_;
  std::int64_t at = kRootCategory;
  for (const std::string& part : category) {
    const auto it = index.categories.find({at, part});
    if (it == index.categories.end()) return out;
    at = it->second;
  }
  const std::string base(program::without_conflict(name));
  if (const auto it = index.named.find({at, base}); it != index.named.end()) {
    auto t = stored(it->second);
    if (!t) return std::unexpected(t.error());
    out.push_back(*t);
  }
  // ConflictMap's inner HashMap of name to type, iterated as Java iterates it.
  if (const auto it = index.conflicts.find({at, base}); it != index.conflicts.end()) {
    std::vector<std::int32_t> hashes;
    for (const auto& [conflict_name, id] : it->second) hashes.push_back(java_char::string_hash(conflict_name));
    for (const std::size_t i : program::java_hash_set_order(hashes)) {
      auto t = stored(it->second[i].second);
      if (!t) return std::unexpected(t.error());
      out.push_back(*t);
    }
  }
  return out;
}

Result<DataTypePtr> TypeMaker::resolve(const DataTypePtr& type, ConflictHandler handler) {
  auto id = e_.resolve(type, handler);
  if (!id) return std::unexpected(id.error());
  reset_views();  // the program's types may have changed
  return stored(*id);
}

Result<std::vector<DataTypePtr>> TypeMaker::find_data_types(std::string_view name) {
  std::vector<DataTypePtr> out;
  if (std::ranges::all_of(name, [](char c) { return c == ' ' || (c >= '\t' && c <= '\r') || (c >= '\x1c' && c <= '\x1f'); })) return out;
  if (name == "undefined") {
    out.push_back(default_type());
    return out;
  }
  if (auto r = e_.index_types(); !r) return std::unexpected(r.error());
  const Editor::TypeIndex& index = *e_.type_index_;
  const std::string base(program::without_conflict(name));
  struct Found {
    int conflict = -1;
    std::string category;
    std::int64_t id = 0;
  };
  std::vector<Found> found;
  // The scan from a root typedef of the base name: each type whose name without .conflict is the
  // base (a built-in's is its name), ordered by the conflict's number and then the category path.
  bool spaced = false;  // a type of the base name and more after a space ("X *") sorts before X.conflict
  if (const auto it = index.builtins.find(base); it != index.builtins.end()) {
    found.push_back({-1, "/", it->second});
  }
  if (const auto it = index.builtins.lower_bound(base + " "); it != index.builtins.end() && it->first.starts_with(base + " ")) spaced = true;
  if (const auto it = index.by_base.find(base); it != index.by_base.end()) {
    for (const auto& [category, id] : it->second) {
      Found f{-1, e_.category_text(category), id};
      if (const auto n = index.named.find({category, base}); n == index.named.end() || n->second != id) {
        if (const auto c = index.conflicts.find({category, base}); c != index.conflicts.end()) {
          for (const auto& [conflict_name, conflict_id] : c->second) {
            if (conflict_id == id) f.conflict = conflict_number(conflict_name);
          }
        }
      }
      found.push_back(std::move(f));
    }
  }
  for (const Found& f : found) {
    if (f.conflict != -1) continue;
    const auto p = index.pointers.lower_bound({f.id, std::numeric_limits<int>::min(), std::numeric_limits<std::int64_t>::min()});
    if (p != index.pointers.end() && std::get<0>(p->first) == f.id) spaced = true;
  }
  if (spaced) std::erase_if(found, [](const Found& f) { return f.conflict != -1; });
  std::ranges::stable_sort(found, [](const Found& a, const Found& b) { return a.conflict != b.conflict ? a.conflict < b.conflict : a.category < b.category; });
  for (const Found& f : found) {
    auto t = stored(f.id);
    if (!t) return std::unexpected(t.error());
    out.push_back(*t);
  }
  return out;
}

DataTypePtr TypeMaker::find_builtin(std::string_view name) {
  if (name.empty()) return nullptr;
  if (name == "undefined") return default_type();
  // Of those of the name, the first by category path.
  const compat::BuiltinType* best = nullptr;
  for (const compat::BuiltinType& b : e_.profile().builtins) {
    if (b.name == name && (best == nullptr || b.category < best->category)) best = &b;
  }
  return best != nullptr ? builtin(best->class_name) : nullptr;
}

Result<void> TypeMaker::replace_stored_with(std::int64_t id, const DataTypePtr& type) {
  // replaceWith, the resolve cache's owner: the pointers its components put off are resolved
  // after (flushResolveQueue), before the views go with them.
  auto r = views_->replace_with(id, type);
  if (r) {
    if (auto f = views_->finish(id, detail::Handler{ConflictHandler::Default}); !f) r = std::unexpected(f.error());
  }
  reset_views();
  return r;
}

Result<void> TypeMaker::add_stored_enum_value(const DataType& stored_enum, const std::string& name, std::int64_t value,
                                              const std::optional<std::string>& comment) {
  // EnumDB.add: checkValue against what it holds, a name it hasn't, then the value's record.
  if (!stored_enum.program_id || stored_enum.kind != K::Enum) return fail(Errc::Internal, "not a stored enum");
  DataType check = stored_enum;
  check.program_id.reset();
  check.values = stored_enum.values;
  if (auto r = add_value(check, name, value); !r) return r;
  const std::int64_t id = *stored_enum.program_id;
  constexpr std::string_view kEnums = "Enumeration Data Types", kEnumValues = "Enumeration Values";
  auto row = e_.writer_->get(kEnums, detail::long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "no enum " + std::to_string(id));
  db::Record r = **row;
  r.values[7] = detail::long_value(now_ms());
  if (auto w = e_.writer_->put(kEnums, r); !w) return w;
  auto key = e_.writer_->next_key(kEnumValues);
  if (!key) return std::unexpected(key.error());
  db::Record v;
  v.key = detail::long_value(*key);
  // A blank comment is none (null in the db, to save space).
  const std::optional<std::string> kept = comment ? detail::comment_of(*comment) : std::nullopt;
  v.values = {detail::string_value(name), detail::long_value(value), detail::long_value(id),
              kept ? detail::string_value(*kept) : detail::null_of(db::FieldKind::String)};
  if (auto w = e_.writer_->put(kEnumValues, v); !w) return w;
  reset_views();
  return {};
}

// Built-ins.

DataTypePtr TypeMaker::builtin(std::string_view java_class) {
  const auto& builtins = e_.profile().builtins;
  std::string full(java_class);
  if (full.find('.') == std::string::npos) full = "ghidra.program.model.data." + full;
  const auto it = std::ranges::lower_bound(builtins, std::string_view(full), {}, &compat::BuiltinType::class_name);
  if (it == builtins.end() || it->class_name != full) return nullptr;
  auto out = std::make_shared<DataType>();
  out->kind = K::BuiltIn;
  out->builtin = &*it;
  out->name = std::string(it->name);
  out->source = detail::builtin_source();
  return out;
}

DataTypePtr TypeMaker::builtin_named(std::string_view name) {
  for (const compat::BuiltinType& b : e_.profile().builtins) {
    if (b.name == name && b.category == "/") {
      DataTypePtr out = builtin(b.class_name);
      out->managed = true;
      return out;
    }
  }
  return nullptr;
}

const DataTypePtr& TypeMaker::default_type() {
  static const DataTypePtr kDefault = std::make_shared<DataType>();
  return kDefault;
}

Result<DataTypePtr> TypeMaker::undefined(int size) {
  // Undefined.getUndefinedDataType.
  if (size < 1) return default_type();
  if (size <= 8) return builtin("Undefined" + std::to_string(size) + "DataType");
  return array(builtin("Undefined1DataType"), size, 1);
}

Result<DataTypePtr> TypeMaker::signed_integer(int size, bool program_sizes) {
  if (size < 1) return default_type();
  if (size == 16) return builtin("Integer16DataType");
  if (size > 8) return array(builtin("SignedByteDataType"), size, 1);
  if (program_sizes) {
    const compat::DataOrganization& org = e_.types().organization();
    const auto in_program = [&](std::string_view cls) {
      DataTypePtr t = builtin(cls);
      t->managed = true;
      return t;
    };
    if (size == org.int_size) return in_program("IntegerDataType");
    if (size == org.short_size) return in_program("ShortDataType");
    if (size == org.long_size) return in_program("LongDataType");
    if (size == org.long_long_size) return in_program("LongLongDataType");
  }
  static constexpr std::string_view kSigned[] = {"SignedByteDataType", "SignedWordDataType", "Integer3DataType", "SignedDWordDataType",
                                                 "Integer5DataType",   "Integer6DataType",   "Integer7DataType", "SignedQWordDataType"};
  return builtin(kSigned[size - 1]);
}

Result<DataTypePtr> TypeMaker::unsigned_integer(int size, bool program_sizes) {
  if (size < 1) return default_type();
  if (size == 16) return builtin("UnsignedInteger16DataType");
  if (size > 8) return undefined(size);
  if (program_sizes) {
    const compat::DataOrganization& org = e_.types().organization();
    const auto in_program = [&](std::string_view cls) {
      DataTypePtr t = builtin(cls);
      t->managed = true;
      return t;
    };
    if (size == org.int_size) return in_program("UnsignedIntegerDataType");
    if (size == org.short_size) return in_program("UnsignedShortDataType");
    if (size == org.long_size) return in_program("UnsignedLongDataType");
    if (size == org.long_long_size) return in_program("UnsignedLongLongDataType");
  }
  static constexpr std::string_view kUnsigned[] = {"ByteDataType",          "WordDataType",          "UnsignedInteger3DataType", "DWordDataType",
                                                   "UnsignedInteger5DataType", "UnsignedInteger6DataType", "UnsignedInteger7DataType", "QWordDataType"};
  return builtin(kUnsigned[size - 1]);
}

Result<DataTypePtr> TypeMaker::float_type(int size, bool program_sizes) {
  if (size < 1) return default_type();
  if (program_sizes) {
    const compat::DataOrganization& org = e_.types().organization();
    const auto in_program = [&](std::string_view cls) {
      DataTypePtr t = builtin(cls);
      t->managed = true;
      return t;
    };
    if (size == org.float_size) return in_program("FloatDataType");
    if (size == org.double_size) return in_program("DoubleDataType");
    if (size == org.long_double_size) return in_program("LongDoubleDataType");
  }
  // getFloatTypes: by each fixed-size type's own length.
  for (const std::string_view cls : {"Float2DataType", "Float4DataType", "Float8DataType", "Float10DataType", "Float16DataType"}) {
    DataTypePtr t = builtin(cls);
    if (t != nullptr && length(*t) == size) return t;
  }
  return undefined(size);
}

// Constructors.

DataTypePtr TypeMaker::structure(Path category, std::string name, int length) {
  DataTypePtr out = made(K::Structure, std::move(category), std::move(name));
  out->description = "";
  out->length = length;
  out->num_components = length;
  out->packing = kNoPacking;
  out->min_alignment = kDefaultAlignment;
  out->alignment = 1;
  sync_flags(*out);
  return out;
}

DataTypePtr TypeMaker::union_type(Path category, std::string name) {
  DataTypePtr out = made(K::Union, std::move(category), std::move(name));
  out->description = "";
  out->length = 0;
  out->packing = kNoPacking;
  out->min_alignment = kDefaultAlignment;
  out->alignment = 1;
  sync_flags(*out);
  return out;
}

DataTypePtr TypeMaker::enumeration(Path category, std::string name, int length) {
  DataTypePtr out = made(K::Enum, std::move(category), std::move(name));
  out->length = length;
  return out;
}

namespace {

/// DataTypeUtilities' typedef names that are built-ins (cTypedefBuiltInNameRemap).
std::string_view remapped_builtin(std::string_view name) {
  static constexpr std::pair<std::string_view, std::string_view> kRemap[] = {
      {"int8_t", "Int8TDataType"},        {"__int8_t", "Int8TDataType"},      {"__int8", "Int8TDataType"},       {"int_fast8_t", "Int8TDataType"},
      {"uint8_t", "UInt8TDataType"},      {"__uint8_t", "UInt8TDataType"},    {"__uint8", "UInt8TDataType"},     {"uint_fast8_t", "UInt8TDataType"},
      {"u_int8_t", "UInt8TDataType"},     {"int16_t", "Int16TDataType"},      {"__int16_t", "Int16TDataType"},   {"__int16", "Int16TDataType"},
      {"int_fast16_t", "Int16TDataType"}, {"_G_int16_t", "Int16TDataType"},   {"uint16_t", "UInt16TDataType"},   {"__uint16_t", "UInt16TDataType"},
      {"__uint16", "UInt16TDataType"},    {"uint_fast16_t", "UInt16TDataType"}, {"u_int16_t", "UInt16TDataType"}, {"_G_uint16_t", "UInt16TDataType"},
      {"int32_t", "Int32TDataType"},      {"__int32_t", "Int32TDataType"},    {"__int32", "Int32TDataType"},     {"int_fast32_t", "Int32TDataType"},
      {"_G_int32_t", "Int32TDataType"},   {"uint32_t", "UInt32TDataType"},    {"__uint32_t", "UInt32TDataType"}, {"__uint32", "UInt32TDataType"},
      {"uint_fast32_t", "UInt32TDataType"}, {"u_int32_t", "UInt32TDataType"}, {"_G_uint32_t", "UInt32TDataType"}, {"int64_t", "Int64TDataType"},
      {"__int64_t", "Int64TDataType"},    {"__int64", "Int64TDataType"},      {"int_fast64_t", "Int64TDataType"}, {"uint64_t", "UInt64TDataType"},
      {"__uint64_t", "UInt64TDataType"},  {"__uint64", "UInt64TDataType"},    {"uint_fast64_t", "UInt64TDataType"}, {"u_int64_t", "UInt64TDataType"},
      {"intptr_t", "PointerSizedIntegerDataType"}, {"__intptr_t", "PointerSizedIntegerDataType"}, {"uintptr_t", "UnsignedPointerSizedIntegerDataType"},
      {"__uintptr_t", "UnsignedPointerSizedIntegerDataType"}, {"wchar_t", "WideCharDataType"}, {"wchar", "WideCharDataType"},
      {"char16_t", "WideChar16DataType"}, {"char32_t", "WideChar32DataType"},
  };
  for (const auto& [n, cls] : kRemap) {
    if (n == name) return cls;
  }
  return {};
}

/// getValidReplacement: the built-in of the typedef's name, the same size, of the same signedness.
DataTypePtr valid_replacement(TypeMaker& maker, const DataType& td, bool enforce_size_match) {
  const std::string_view cls = remapped_builtin(td.name);
  if (cls.empty()) return nullptr;
  DataTypePtr r = maker.builtin(cls);
  if (r == nullptr) return nullptr;
  r->managed = true;
  if (enforce_size_match && maker.length(td) != maker.length(*r)) return nullptr;
  const DataTypePtr& base = TypeMaker::typedef_base(td.target);
  if (TypeMaker::is_integer(*r)) {
    if (base != nullptr && TypeMaker::is_integer(*base) && base->builtin->is_signed == r->builtin->is_signed) return r;
    return nullptr;
  }
  if (!r->builtin->charset.empty()) return r;  // DataTypeWithCharset
  return nullptr;
}

}  // namespace

Result<DataTypePtr> TypeMaker::typedef_replacement(const DataTypePtr& td, bool enforce_size_match) {
  DataTypePtr direct = valid_replacement(*this, *td, enforce_size_match);
  if (direct != nullptr && direct->name == td->name) return direct;
  const DataTypePtr& refd = td->target;
  if (refd != nullptr && refd->kind == DataType::Kind::Typedef) {
    auto inner = typedef_replacement(refd, enforce_size_match);
    if (!inner) return std::unexpected(inner.error());
    if (*inner != refd) return typedef_type(td->category, td->name, refd);
  }
  // directReplacement.equals(refDt): the same built-in.
  if (direct != nullptr && !(refd != nullptr && refd->kind == DataType::Kind::BuiltIn && refd->builtin == direct->builtin)) {
    return typedef_type(td->category, td->name, direct);
  }
  return td;
}

Result<DataTypePtr> TypeMaker::typedef_type(Path category, std::string name, const DataTypePtr& base) {
  // TypedefDataType's validate: its void test looks at the field not yet set, so void passes.
  if (is_bitfield(base)) return fail(Errc::InvalidArgument, "TypeDef data type may not be a bitfield: " + name_of(*base));
  DataTypePtr out = made(K::Typedef, std::move(category), std::move(name));
  out->target = base;
  add_parent(base, *out);
  return out;
}

Result<DataTypePtr> TypeMaker::pointer(const DataTypePtr& target, int length) {
  if (is_bitfield(target)) return fail(Errc::InvalidArgument, "Pointer reference data-type may not be a bitfield: " + name_of(*target));
  DataTypePtr out = made(K::Pointer, {}, {});
  out->target = target;
  out->length = length <= 0 ? -1 : length;
  return out;
}

Result<DataTypePtr> TypeMaker::array(const DataTypePtr& element, int count, int element_length) {
  if (count < 0) return fail(Errc::InvalidArgument, "Number of array elements may not be negative [" + std::to_string(count) + "]");
  const DataTypePtr& base = typedef_base(element) != nullptr ? typedef_base(element) : element;
  if (is_bitfield(base)) return fail(Errc::InvalidArgument, "Array data-type may not be a bitfield: " + name_of(*base));
  const bool dynamic = base != nullptr && is_dynamic(*base);
  if (!dynamic && (base == nullptr || length(*base) < 1)) {
    return fail(Errc::InvalidArgument, "Data type may not report a length less than 1: " + (base != nullptr ? name_of(*base) : std::string("null")));
  }
  if (dynamic && element_length < 0) return fail(Errc::InvalidArgument, "Must specify Array element-length for dynamic " + name_of(*base));
  DataTypePtr out = made(K::Array, {}, {});
  out->target = element;
  out->count = count;
  out->length = dynamic ? element_length : -1;  // a fixed-length element's is measured as it is now
  add_parent(element, *out);
  return out;
}

DataTypePtr TypeMaker::function(Path category, std::string name) { return made(K::Function, std::move(category), std::move(name)); }

// Parents.

namespace {

/// Whether a type can tell its parents of a change: a structure or union made here, or an array or
/// typedef made here of one. Anything else never changes size here, so it keeps no parents.
bool can_change(const DataType& t) {
  for (const DataType* at = &t; at != nullptr; at = at->target.get()) {
    if (!at->managed || at->program_id) return false;
    if (at->kind == K::Structure || at->kind == K::Union) return true;
    if (at->kind != K::Array && at->kind != K::Typedef) return false;
  }
  return false;
}

}  // namespace

void TypeMaker::add_parent(const DataTypePtr& child, DataType& parent) {
  // DataTypeImpl.addParent: appended, however often it's there already. Only a parent made here
  // (kept in made_ until release), never a view of a stored type, which may go first.
  if (child != nullptr && can_change(*child) && parent.managed && !parent.program_id) parents_[child.get()].push_back(&parent);
}

void TypeMaker::remove_parent(const DataTypePtr& child, const DataType& parent) {
  // DataTypeImpl.removeParent: the first time it's there.
  if (child == nullptr) return;
  const auto it = parents_.find(child.get());
  if (it == parents_.end()) return;
  const auto at = std::ranges::find(it->second, &parent);
  if (at != it->second.end()) it->second.erase(at);
}

void TypeMaker::notify_size_changed(const DataType& t) {
  const auto it = parents_.find(&t);
  if (it == parents_.end()) return;
  const std::vector<DataType*> parents = it->second;  // as the list was when the notice began
  for (DataType* p : parents) size_changed(*p, t);
}

void TypeMaker::notify_alignment_changed(const DataType& t) {
  const auto it = parents_.find(&t);
  if (it == parents_.end()) return;
  const std::vector<DataType*> parents = it->second;
  for (DataType* p : parents) alignment_changed(*p, t);
}

int TypeMaker::consume_bytes_after(DataType& s, std::size_t index, int bytes) {
  Component& c = s.components[index];
  const int length = c.length;
  const int next = c.offset + length;
  int available = 0;
  if (index + 1 == s.components.size()) {
    // The last one may grow the structure (doGrowStructure).
    available = s.length - next;
    if (bytes > available) {
      s.num_components += bytes - available;
      s.length += bytes - available;
      available = bytes;
    }
  } else {
    available = s.components[index + 1].offset - next;
  }
  const int taken = std::min(bytes, available);
  c.length = length + taken;
  return taken;
}

void TypeMaker::size_changed(DataType& p, const DataType& t) {
  if (t.kind == K::BitField) return;
  switch (p.kind) {
    case K::Structure: {
      // StructureDataType.dataTypeSizeChanged.
      if (p.packing >= kDefaultPacking) {
        repack_notify(p);
        return;
      }
      const int old_length = p.length;
      bool changed = false;
      for (std::size_t i = 0; i < p.components.size(); ++i) {
        const int current = p.components[i].length;
        if (p.components[i].type.get() != &t) continue;
        // getAvailableComponentSpace: to the next defined component, else without limit.
        const int available = i + 1 < p.components.size() ? p.components[i + 1].offset - p.components[i].offset : std::numeric_limits<int>::max();
        auto preferred = preferred_length(p, t, current, available);
        if (!preferred) continue;
        if (*preferred < current) {
          p.components[i].length = *preferred;
          shift(p, i + 1, current - *preferred, 0);
          changed = true;
        } else if (*preferred > current) {
          const int consumed = consume_bytes_after(p, i, *preferred - current);
          if (consumed > 0) {
            shift(p, i + 1, -consumed, 0);
            changed = true;
          }
        }
      }
      if (changed) {
        repack(p);
        if (old_length != p.length) notify_size_changed(p);
      }
      return;
    }
    case K::Union: {
      // UnionDataType.dataTypeSizeChanged.
      bool changed = false;
      for (Component& c : p.components) {
        if (c.type.get() != &t) continue;
        auto preferred = preferred_length(p, t, c.length);
        if (preferred && *preferred != c.length) {
          c.length = *preferred;
          changed = true;
        }
      }
      if (changed && !repack_notify(p) && p.packing >= kDefaultPacking) notify_alignment_changed(p);
      return;
    }
    case K::Array:
      // ArrayDataType.dataTypeSizeChanged (its element's length is measured as it is now).
      if (p.target.get() == &t && length(t) > 0) notify_size_changed(p);
      return;
    case K::Typedef:
      if (p.target.get() == &t) notify_size_changed(p);
      return;
    default:
      return;
  }
}

void TypeMaker::alignment_changed(DataType& p, const DataType& t) {
  switch (p.kind) {
    case K::Structure:
      // StructureDataType.dataTypeAlignmentChanged.
      if (p.packing >= kDefaultPacking) repack_notify(p);
      return;
    case K::Union: {
      // UnionDataType.dataTypeAlignmentChanged.
      if (p.packing < kDefaultPacking || t.kind == K::BitField) return;
      const bool holds = std::ranges::any_of(p.components, [&](const Component& c) { return c.type.get() == &t; });
      if (holds && !repack_notify(p) && p.packing >= kDefaultPacking) notify_alignment_changed(p);
      return;
    }
    case K::Array:
    case K::Typedef:
      if (p.target.get() == &t) notify_alignment_changed(p);
      return;
    default:
      return;
  }
}

bool TypeMaker::repack_notify(DataType& c) {
  // repack(true): the length and alignment it had (getAlignment's cached one) against the repack's.
  const int old_length = c.length, old_alignment = c.alignment;
  std::vector<std::tuple<int, int, int>> laid;
  if (c.kind == K::Structure) {
    laid.reserve(c.components.size());
    for (const Component& m : c.components) laid.emplace_back(m.offset, m.length, m.ordinal);
  }
  const int old_count = c.num_components;
  repack(c);
  bool changed = old_length != c.length || old_alignment != c.alignment;
  if (c.kind == K::Structure && !changed) {
    changed = old_count != c.num_components || laid.size() != c.components.size();
    for (std::size_t i = 0; !changed && i < laid.size(); ++i) {
      const Component& m = c.components[i];
      changed = laid[i] != std::tuple<int, int, int>{m.offset, m.length, m.ordinal};
    }
  }
  if (changed) {
    if (old_length != c.length) {
      notify_size_changed(c);
    } else if (old_alignment != c.alignment) {
      notify_alignment_changed(c);
    }
  }
  return changed;
}

// Composites.

int TypeMaker::non_packed_alignment(const DataType& c) const {
  if (c.min_alignment == kDefaultAlignment) return 1;
  if (c.min_alignment == kMachineAlignment) return e_.types().organization().machine_alignment;
  return c.min_alignment;
}

Result<DataTypePtr> TypeMaker::validate_component(const DataType& c, const DataTypePtr& type) {
  // CompositeDataTypeImpl.validateDataType.
  if (type == nullptr || type->kind == K::Default) {
    if (c.packing >= kDefaultPacking || c.kind == K::Union) return builtin("Undefined1DataType");
    return default_type();
  }
  if (is_dynamic(*type)) {
    // Dynamic types that can't take a length (the resources and media ones) aren't allowed: the
    // strings and LEB128s can (canSpecifyLength).
    const std::string_view repr = type->builtin->repr;
    if (repr != "AbstractStringDataType" && repr != "AbstractLeb128DataType") return fail(Errc::InvalidArgument, "The \"" + name_of(*type) + "\" data type is not allowed in a composite data type.");
    return type;
  }
  if (type->kind != K::BitField && length(*type) <= 0) {
    return fail(Errc::InvalidArgument, "The \"" + name_of(*type) + "\" data type is not allowed in a composite data type.");
  }
  return type;
}

Result<void> TypeMaker::check_ancestry(const DataType& c, const DataTypePtr& type) {
  // DataTypeUtilities.checkAncestry: the composite isn't the type or held by it (through typedefs,
  // arrays and other composites, not pointers).
  std::vector<const DataType*> stack{type.get()};
  std::vector<const DataType*> seen;
  while (!stack.empty()) {
    const DataType* t = stack.back();
    stack.pop_back();
    if (t == nullptr || std::ranges::find(seen, t) != seen.end()) continue;
    seen.push_back(t);
    if (t == &c) return fail(Errc::InvalidArgument, "Data type " + c.name + " can't contain itself");
    if (t->kind == K::Typedef || t->kind == K::Array || t->kind == K::BitField) stack.push_back(t->target.get());
    if (t->is_composite()) {
      for (const Component& m : t->components) stack.push_back(m.type.get());
    }
  }
  return {};
}

Result<int> TypeMaker::preferred_length(const DataType& c, const DataType& type, int length, int max_length) {
  // CompositeDataTypeImpl.getPreferredComponentLength, then DataTypeComponentImpl's.
  if (detail::uses_zero_length(type)) return 0;
  const bool dynamic = is_dynamic(type);
  if (!dynamic) {
    // Each branch leaves `length` as it measured it, as Java's does, for DataTypeComponentImpl's.
    if (c.packing >= kDefaultPacking) {
      length = aligned_length(type);
      if (length > 0) return length;
    } else if (c.kind == K::Union) {
      length = this->length(type);
      if (length > 0) return length;
    } else if (max_length >= 0) {
      length = std::min(this->length(type), max_length);
      if (length > 0) return length;
    }
  }
  if (dynamic) return length;
  const int dt_length = this->length(type);
  if (length <= 0) {
    length = dt_length;
  } else if (dt_length >= 0 && dt_length < length) {
    length = dt_length;
  }
  if (length <= 0) return fail(Errc::InvalidArgument, "Positive length must be specified for " + name_of(type) + " component");
  return length;
}

Result<DataTypePtr> TypeMaker::bitfield(const DataTypePtr& base, int bit_size, int bit_offset) {
  // new BitFieldDataType(base, bitSize, bitOffset).
  if (base == nullptr) return fail(Errc::Unsupported, "Unsupported base data type for bitfield: null");
  const DataTypePtr& primitive = typedef_base(base);
  if (primitive == nullptr || (primitive->kind != K::Enum && !is_integer(*primitive))) {
    return fail(Errc::Unsupported, "Unsupported base data type for bitfield: " + name_of(*base));
  }
  if (bit_size < 0 || bit_size > kMaxBitLength) return fail(Errc::Unsupported, "unsupported bit size: " + std::to_string(bit_size));
  if (bit_offset < 0 || bit_offset > 7) return fail(Errc::Unsupported, "unsupported minimal bit offset: " + std::to_string(bit_offset));
  auto out = std::make_shared<DataType>();
  out->kind = K::BitField;
  out->managed = true;
  out->target = base;
  out->bit_size = bit_size;
  out->bit_offset = bit_offset;
  out->storage_size = minimum_storage(effective_bits(bit_size, length(*base)), bit_offset);
  made_.push_back(out);
  return out;
}

void TypeMaker::shift(DataType& s, std::size_t index, int delta_ordinal, int delta_offset) {
  // shiftOffsets.
  if (delta_offset == 0 && delta_ordinal == 0) return;
  for (std::size_t i = index; i < s.components.size(); ++i) {
    s.components[i].offset += delta_offset;
    s.components[i].ordinal += delta_ordinal;
  }
  s.length += delta_offset;
  s.num_components += delta_ordinal;
}

Component TypeMaker::undefined_component(const DataType& s, int offset, int missing_index) {
  // generateUndefinedComponent.
  const int index = -missing_index - 1;
  int ordinal = offset;
  if (index > 0) {
    const Component& before = s.components[static_cast<std::size_t>(index - 1)];
    ordinal = before.ordinal + offset - detail::end_offset(before);
    if (before.length == 0) ordinal += 1;
  }
  return make_component(default_type(), 1, ordinal, offset, std::nullopt, std::nullopt);
}

std::vector<Component> TypeMaker::components_containing(const DataType& s, int offset) {
  std::vector<Component> out;
  if (offset > s.length || offset < 0) return out;
  int index = detail::search(s.components, offset);
  bool sized = false;
  if (index >= 0) {
    for (index = detail::first_containing(s.components, index, offset); index < static_cast<int>(s.components.size()); ++index) {
      const Component& c = s.components[static_cast<std::size_t>(index)];
      if (!detail::contains(c, offset)) break;
      sized |= c.length != 0;
      out.push_back(c);
    }
    index = -index - 1;
  }
  if (!sized && offset != s.length && s.packing < kDefaultPacking) out.push_back(undefined_component(s, offset, index));
  return out;
}

std::optional<Component> TypeMaker::component_containing(const DataType& s, int offset) {
  if (offset > s.length || offset < 0) return std::nullopt;
  int index = detail::search(s.components, offset);
  if (index >= 0) {
    // indexOfFirstNonZeroLenComponentContainingOffset.
    index = detail::first_containing(s.components, index, offset);
    while (s.components[static_cast<std::size_t>(index)].length == 0 && index < static_cast<int>(s.components.size()) - 1) {
      if (!detail::contains(s.components[static_cast<std::size_t>(index + 1)], offset)) break;
      ++index;
    }
    if (s.components[static_cast<std::size_t>(index)].length != 0) return s.components[static_cast<std::size_t>(index)];
    index = -index - 1;
  }
  if (offset != s.length && s.packing < kDefaultPacking) return undefined_component(s, offset, index);
  return std::nullopt;
}

std::optional<Component> TypeMaker::component(const DataType& s, int ordinal) {
  // getComponent(ordinal): the defined one, else the undefined byte it is.
  if (ordinal < 0 || ordinal >= s.num_components) return std::nullopt;
  int index = ordinal_search(s.components, ordinal);
  if (index >= 0) return s.components[static_cast<std::size_t>(index)];
  index = -index - 1;
  int offset = ordinal;
  if (index > 0) {
    const Component& before = s.components[static_cast<std::size_t>(index - 1)];
    offset = detail::end_offset(before) + ordinal - before.ordinal;
    if (before.length == 0) --offset;
  }
  return make_component(default_type(), 1, ordinal, offset, std::nullopt, std::nullopt);
}

std::optional<Component> TypeMaker::component_at(const DataType& s, int offset) {
  // Structure.getComponentAt: what contains the offset, on past bit-fields that start before it.
  std::optional<Component> c = component_containing(s, offset);
  while (c && is_bitfield(c->type) && c->offset < offset && c->ordinal < s.num_components - 1) c = component(s, c->ordinal + 1);
  if (c && c->offset == offset) return c;
  return std::nullopt;
}

void TypeMaker::append_description(DataType& t, const std::string& text, std::string_view separator) {
  if (text.empty()) return;
  std::string prev = t.description.value_or("");
  if (!prev.empty()) prev += separator;
  t.description = prev + text;
}

Result<void> TypeMaker::insert_at_offset(DataType& s, int offset, DataTypePtr type, int length, const std::optional<std::string>& name,
                                         const std::optional<std::string>& comment) {
  if (offset < 0) return fail(Errc::InvalidArgument, "Offset cannot be negative.");
  if (is_bitfield(type)) {
    if (length <= 0) length = this->length(*type);
    auto r = insert_bitfield_at(s, offset, length, type->bit_offset, type->target, type->bit_size, name, comment);
    if (!r && r.error().code == Errc::Unsupported) return fail(Errc::Internal, r.error().message);
    return r;
  }
  auto valid = validate_component(s, type);
  if (!valid) return std::unexpected(valid.error());
  type = *valid;
  if (auto r = check_ancestry(s, type); !r) return r;
  auto preferred = preferred_length(s, *type, length);
  if (!preferred) return std::unexpected(preferred.error());
  length = *preferred;
  const bool packed = s.packing >= kDefaultPacking;
  if (offset > s.length && !packed) {
    s.num_components += offset - s.length;
    s.length = offset;
  }
  // After any zero-length components at the offset, before any that have a length.
  int index = detail::search(s.components, offset);
  int additional_shift = 0;
  if (index >= 0) {
    index = detail::first_containing(s.components, index, offset);
    index = after_zero_length_at(s.components, index, offset);
    if (length != 0 && index < static_cast<int>(s.components.size())) additional_shift = offset - s.components[static_cast<std::size_t>(index)].offset;
  } else {
    index = -index - 1;
  }
  int ordinal = offset;
  if (index > 0) {
    const Component& before = s.components[static_cast<std::size_t>(index - 1)];
    ordinal = before.ordinal;
    if (before.offset == offset) {
      ordinal += 1;
    } else {
      ordinal += offset - detail::end_offset(before);
    }
  }
  if (type == default_type()) {
    shift(s, static_cast<std::size_t>(index), 1 + additional_shift, 1 + additional_shift);
    sync_flags(s);
    return {};
  }
  preferred = preferred_length(s, *type, length);
  if (!preferred) return std::unexpected(preferred.error());
  length = *preferred;
  Component c = make_component(type, length, ordinal, offset, name, comment);
  add_parent(type, s);
  shift(s, static_cast<std::size_t>(index), 1 + additional_shift, length + additional_shift);
  s.components.insert(s.components.begin() + index, std::move(c));
  repack(s);
  notify_size_changed(s);
  return {};
}

Result<void> TypeMaker::insert(DataType& c, int ordinal, DataTypePtr type, int length, const std::optional<std::string>& name,
                               const std::optional<std::string>& comment) {
  if (c.kind == K::Union) {
    // UnionDB.insert.
    auto valid = validate_component(c, type);
    if (!valid) return std::unexpected(valid.error());
    type = union_bitfield(*valid);
    if (auto r = check_ancestry(c, type); !r) return r;
    auto preferred = preferred_length(c, *type, length);
    if (!preferred) return std::unexpected(preferred.error());
    if (ordinal < 0 || ordinal > static_cast<int>(c.components.size())) return fail(Errc::Internal, "Index " + std::to_string(ordinal) + " out of bounds");
    for (std::size_t i = static_cast<std::size_t>(ordinal); i < c.components.size(); ++i) c.components[i].ordinal += 1;
    c.components.insert(c.components.begin() + ordinal, make_component(type, *preferred, ordinal, 0, name, comment));
    add_parent(type, c);
    repack_notify(c);
    return {};
  }
  // StructureDataType.insert.
  if (ordinal < 0 || ordinal > c.num_components) return fail(Errc::Internal, "Index " + std::to_string(ordinal) + " out of bounds");
  if (ordinal == c.num_components) return add(c, std::move(type), length, name, comment);
  auto valid = validate_component(c, type);
  if (!valid) return std::unexpected(valid.error());
  type = *valid;
  if (auto r = check_ancestry(c, type); !r) return r;
  const bool packed = c.packing >= kDefaultPacking;
  int idx;
  if (packed) {
    idx = ordinal;
  } else {
    idx = detail::search_ordinal(c.components, ordinal);
    if (idx > 0) {
      const Component& existing = c.components[static_cast<std::size_t>(idx)];
      const Component& previous = c.components[static_cast<std::size_t>(idx - 1)];
      if (is_bitfield(existing.type) && detail::end_offset(previous) == existing.offset) shift(c, static_cast<std::size_t>(idx), 0, 1);
    }
  }
  if (idx < 0) idx = -idx - 1;
  if (type == default_type()) {
    shift(c, static_cast<std::size_t>(idx), 1, 1);
    sync_flags(c);
    return {};
  }
  auto preferred = preferred_length(c, *type, length);
  if (!preferred) return std::unexpected(preferred.error());
  const int offset = component(c, ordinal).value_or(Component{}).offset;
  Component made = make_component(type, *preferred, ordinal, offset, name, comment);
  add_parent(type, c);
  shift(c, static_cast<std::size_t>(idx), 1, made.length);
  c.components.insert(c.components.begin() + idx, std::move(made));
  repack(c);
  notify_size_changed(c);
  return {};
}

void TypeMaker::delete_with_shift(DataType& s, std::size_t index, bool no_offset_shift) {
  // doDeleteWithComponentShift.
  const Component removed = s.components[index];
  s.components.erase(s.components.begin() + static_cast<std::ptrdiff_t>(index));
  remove_parent(removed.type, s);
  if (s.packing >= kDefaultPacking) return;
  const int amount = no_offset_shift || is_bitfield(removed.type) ? 0 : removed.length;
  shift(s, index, -1, -amount);
}

Result<void> TypeMaker::delete_component(DataType& c, int ordinal) {
  if (c.kind == K::Union) {
    if (ordinal < 0 || ordinal >= static_cast<int>(c.components.size())) return fail(Errc::Internal, "Index " + std::to_string(ordinal) + " out of bounds");
    const DataTypePtr removed = c.components[static_cast<std::size_t>(ordinal)].type;
    c.components.erase(c.components.begin() + ordinal);
    remove_parent(removed, c);
    for (std::size_t i = static_cast<std::size_t>(ordinal); i < c.components.size(); ++i) c.components[i].ordinal -= 1;
    repack_notify(c);
    return {};
  }
  if (ordinal < 0 || ordinal >= c.num_components) return fail(Errc::Internal, "Index " + std::to_string(ordinal) + " out of bounds");
  int idx = c.packing >= kDefaultPacking ? ordinal : detail::search_ordinal(c.components, ordinal);
  if (idx >= 0) {
    delete_with_shift(c, static_cast<std::size_t>(idx), false);
  } else {
    shift(c, static_cast<std::size_t>(-idx - 1), -1, -1);
  }
  repack(c);
  notify_size_changed(c);
  return {};
}

Result<void> TypeMaker::delete_at_offset(DataType& s, int offset) {
  if (offset < 0) return fail(Errc::InvalidArgument, "Offset cannot be negative.");
  if (offset > s.length) return {};
  int index = detail::search(s.components, offset);
  if (index < 0) {
    if (offset == s.length) return {};
    shift(s, static_cast<std::size_t>(-index - 1), -1, -1);
  } else {
    index = detail::last_containing(s.components, index, offset);
    while (detail::contains(s.components[static_cast<std::size_t>(index)], offset)) {
      delete_with_shift(s, static_cast<std::size_t>(index), false);
      if (--index < 0) break;
    }
  }
  repack(s);
  notify_size_changed(s);
  return {};
}

void TypeMaker::delete_all(DataType& s) {
  for (const Component& m : s.components) remove_parent(m.type, s);
  s.components.clear();
  s.length = 0;
  s.num_components = 0;
  sync_flags(s);
  notify_size_changed(s);
}

Result<void> TypeMaker::clear_component(DataType& s, int ordinal) {
  if (s.packing >= kDefaultPacking) return delete_component(s, ordinal);
  if (ordinal < 0 || ordinal >= s.num_components) return fail(Errc::Internal, "Index " + std::to_string(ordinal) + " out of bounds");
  const int idx = detail::search_ordinal(s.components, ordinal);
  if (idx >= 0) {
    const int length = s.components[static_cast<std::size_t>(idx)].length;
    const DataTypePtr removed = s.components[static_cast<std::size_t>(idx)].type;
    s.components.erase(s.components.begin() + idx);
    remove_parent(removed, s);
    if (length > 1) shift(s, static_cast<std::size_t>(idx), length - 1, 0);
    repack(s);  // repack(false), and no notice: clearComponent gives none
  }
  return {};
}

Result<void> TypeMaker::grow(DataType& s, int amount) {
  if (amount < 0) return fail(Errc::InvalidArgument, "Invalid growth amount: " + std::to_string(amount));
  if (amount == 0 || s.packing >= kDefaultPacking) return {};
  s.num_components += amount;
  s.length += amount;
  repack(s);
  notify_size_changed(s);
  return {};
}

void TypeMaker::set_min_alignment(DataType& c, int alignment) {
  // setStoredMinimumAlignment.
  if (c.min_alignment == alignment) return;
  c.min_alignment = alignment;
  repack_notify(c);
}

void TypeMaker::set_machine_aligned(DataType& c) { set_min_alignment(c, kMachineAlignment); }

void TypeMaker::set_default_aligned(DataType& c) { set_min_alignment(c, kDefaultAlignment); }

Result<void> TypeMaker::set_explicit_min_alignment(DataType& c, int alignment) {
  if (alignment <= 0) return fail(Errc::InvalidArgument, "explicit minimum alignment must be positive: " + std::to_string(alignment));
  set_min_alignment(c, alignment);
  return {};
}

void TypeMaker::set_packing(DataType& c, int packing) {
  // setStoredPackingValue: to or from no packing, the default alignment.
  if (packing == c.packing) return;
  if (c.packing == kNoPacking || packing == kNoPacking) c.min_alignment = kDefaultAlignment;
  c.packing = packing;
  repack_notify(c);
}

Result<void> TypeMaker::set_explicit_packing(DataType& c, int packing) {
  if (packing <= 0) return fail(Errc::InvalidArgument, "explicit packing value must be positive: " + std::to_string(packing));
  set_packing(c, packing);
  return {};
}

Result<void> TypeMaker::insert_bitfield_at(DataType& s, int byte_offset, int byte_width, int bit_offset, const DataTypePtr& base, int bit_size,
                                           const std::optional<std::string>& name, const std::optional<std::string>& comment) {
  if (byte_offset < 0 || bit_size < 0) return fail(Errc::InvalidArgument, "Negative values not permitted when defining bitfield");
  if (byte_width <= 0) return fail(Errc::InvalidArgument, "Invalid byteWidth");
  if (auto check = bitfield(base, 0, 0); !check) return std::unexpected(check.error());  // checkBaseDataType
  const int effective = effective_bits(bit_size, length(*base));
  if (byte_width < minimum_storage(effective + bit_offset)) return fail(Errc::InvalidArgument, "Bitfield does not fit within specified constraints");
  const bool big_endian = e_.types().organization().big_endian;
  const auto range = [&](const Component& c) -> std::pair<int, int> {
    if (is_bitfield(c.type)) {
      const int bits = effective_bits(c.type->bit_size, this->length(*c.type->target));
      const int start_bit = normalized_bit_offset(c.offset, c.length, bits, c.type->bit_offset, big_endian);
      return {start_bit, start_bit + bits - 1};
    }
    return {8 * c.offset, 8 * c.offset + 8 * c.length - 1};
  };
  bool conflict = false;
  int additional_shift = 0;
  const int start_bit = normalized_bit_offset(byte_offset, byte_width, effective, bit_offset, big_endian);
  int start = bit_search(s.components, start_bit, range);
  if (start < 0) {
    start = -start - 1;
  } else {
    conflict = true;
    const Component& c = s.components[static_cast<std::size_t>(start)];
    const bool zero_bits = is_bitfield(c.type) && c.type->bit_size == 0;
    if (bit_size == 0 || zero_bits) conflict = c.offset != start_bit / 8;
    if (conflict) additional_shift = byte_offset - c.offset;
  }
  int ordinal = start < static_cast<int>(s.components.size()) ? s.components[static_cast<std::size_t>(start)].ordinal : start;
  if (s.packing >= kDefaultPacking) {
    // A packed structure takes it at the ordinal (insertBitField), laid out by the packer.
    auto bits = bitfield(base, effective, 0);
    if (!bits) return std::unexpected(bits.error());
    s.components.insert(s.components.begin() + std::min<int>(ordinal, static_cast<int>(s.components.size())),
                        make_component(*bits, (*bits)->storage_size, ordinal, 0, name, comment));
    for (std::size_t i = static_cast<std::size_t>(ordinal) + 1; i < s.components.size(); ++i) ++s.components[i].ordinal;
    repack(s);
    notify_size_changed(s);  // insertBitField's insert
  }
  int end = start;
  if (start < static_cast<int>(s.components.size())) {
    int end_bit = start_bit;
    if (effective != 0) end_bit += effective - 1;
    end = bit_search(s.components, end_bit, range);
    if (end < 0) {
      end = -end - 1;
    } else if (effective != 0) {
      conflict = true;
    }
  }
  if (start != end) conflict = true;
  if (conflict) shift(s, static_cast<std::size_t>(start), 1, byte_width + additional_shift);
  if (byte_offset + byte_width > s.length) s.length = byte_offset + byte_width;
  // Minimal storage: the bytes the bits touch.
  const int storage_bit_offset = bit_offset % 8;
  const int revised = big_endian ? byte_offset + byte_width - ((effective + bit_offset + 7) / 8) : byte_offset + bit_offset / 8;
  auto bits = bitfield(base, bit_size, storage_bit_offset);
  if (!bits) return std::unexpected(bits.error());
  s.components.insert(s.components.begin() + start, make_component(*bits, (*bits)->storage_size, ordinal, revised, name, comment));
  repack(s);  // adjustNonPackedComponents
  notify_size_changed(s);
  return {};
}

Result<std::optional<std::size_t>> TypeMaker::replace(DataType& s, int ordinal, DataTypePtr type, int length, const std::optional<std::string>& name,
                                                      const std::optional<std::string>& comment) {
  if (ordinal < 0 || ordinal >= s.num_components) return fail(Errc::InvalidArgument, "Index " + std::to_string(ordinal) + " out of bounds");
  auto valid = validate_component(s, type);
  if (!valid) return std::unexpected(valid.error());
  type = *valid;
  if (auto r = check_ancestry(s, type); !r) return std::unexpected(r.error());
  auto preferred = preferred_length(s, *type, length);
  if (!preferred) return std::unexpected(preferred.error());
  length = *preferred;
  const bool packed = s.packing >= kDefaultPacking;
  std::vector<Component> replaced;
  int offset = 0;
  int index = packed ? ordinal : ordinal_search(s.components, ordinal);
  if (index >= 0) {
    const Component& orig = s.components[static_cast<std::size_t>(index)];
    offset = orig.offset;
    if (packed || length == 0) {
      replaced.push_back(orig);
    } else if (orig.length == 0) {
      return fail(Errc::InvalidArgument, "Zero-length component may only be replaced with another zero-length component");
    } else if (is_bitfield(orig.type)) {
      // Every bit-field that overlaps it goes too.
      const int min_offset = orig.offset, max_offset = detail::end_offset(orig);
      replaced.push_back(orig);
      for (int i = index - 1; i >= 0; --i) {
        const Component& c = s.components[static_cast<std::size_t>(i)];
        if (c.length == 0 || !detail::contains(c, min_offset)) break;
        replaced.insert(replaced.begin(), c);
      }
      for (int i = index + 1; i < static_cast<int>(s.components.size()); ++i) {
        const Component& c = s.components[static_cast<std::size_t>(i)];
        if (c.length == 0 || !detail::contains(c, max_offset)) break;
        replaced.push_back(c);
      }
    } else {
      replaced.push_back(orig);
    }
  } else {
    // An undefined component (non-packed only).
    index = -index - 1;
    offset = ordinal;
    if (index > 0) {
      const Component& before = s.components[static_cast<std::size_t>(index - 1)];
      offset = detail::end_offset(before) + ordinal - before.ordinal;
      if (before.length == 0) --offset;
    }
    if (type == default_type()) return std::optional<std::size_t>{};
    replaced.push_back(make_component(default_type(), 1, ordinal, offset, std::nullopt, std::nullopt));
  }
  return replace_components(s, std::move(replaced), type, offset, length, name, comment);
}

Result<std::optional<std::size_t>> TypeMaker::replace_at_offset(DataType& s, int offset, DataTypePtr type, int length, const std::optional<std::string>& name,
                                                                const std::optional<std::string>& comment) {
  if (offset < 0) return fail(Errc::InvalidArgument, "Offset cannot be negative.");
  if (offset >= s.length) return fail(Errc::InvalidArgument, "Offset " + std::to_string(offset) + " is beyond end of structure (" + std::to_string(s.length) + ").");
  auto valid = validate_component(s, type);
  if (!valid) return std::unexpected(valid.error());
  type = *valid;
  if (auto r = check_ancestry(s, type); !r) return std::unexpected(r.error());
  const bool packed = s.packing >= kDefaultPacking;
  std::vector<Component> replaced;
  int index = detail::search(s.components, offset);
  if (index >= 0) {
    index = last_containing(s.components, index, offset);
    const Component& orig = s.components[static_cast<std::size_t>(index)];
    if (orig.length == 0) {
      // Only zero-length ones there: packed, an insert after them; else the undefined byte after them.
      if (packed) {
        if (auto r = insert(s, index + 1, type, length, name, comment); !r) return std::unexpected(r.error());
        return std::optional<std::size_t>{static_cast<std::size_t>(index + 1)};
      }
      replaced.push_back(make_component(default_type(), 1, orig.ordinal + 1, offset, std::nullopt, std::nullopt));
    } else if (is_bitfield(orig.type)) {
      replaced.push_back(orig);
      for (int i = index - 1; i >= 0; --i) {
        const Component& c = s.components[static_cast<std::size_t>(i)];
        if (c.length == 0 || !detail::contains(c, offset)) break;
        replaced.insert(replaced.begin(), c);
      }
    } else {
      replaced.push_back(orig);
    }
  } else {
    index = -index - 1;
    // Padding in a packed structure: an insert at the ordinal there.
    if (packed) {
      if (auto r = insert(s, index, type, length, name, comment); !r) return std::unexpected(r.error());
      return std::optional<std::size_t>{static_cast<std::size_t>(index)};
    }
    int ordinal = offset;
    if (index > 0) {
      const Component& before = s.components[static_cast<std::size_t>(index - 1)];
      ordinal = before.ordinal + offset - detail::end_offset(before);
    }
    if (type == default_type()) return std::optional<std::size_t>{};
    replaced.push_back(make_component(default_type(), 1, ordinal, offset, std::nullopt, std::nullopt));
  }
  auto preferred = preferred_length(s, *type, length);
  if (!preferred) return std::unexpected(preferred.error());
  return replace_components(s, std::move(replaced), type, offset, *preferred, name, comment);
}

Result<std::optional<std::size_t>> TypeMaker::replace_components(DataType& s, std::vector<Component> replaced, DataTypePtr type, int offset, int length,
                                                                 const std::optional<std::string>& name, const std::optional<std::string>& comment) {
  const bool packed = s.packing >= kDefaultPacking;
  const Component& old = replaced.front();
  // doComponentReplacement's quick update: one defined component, the same length and offset.
  if (replaced.size() == 1 && old.type != default_type() && type != default_type() && length == old.length && offset == old.offset &&
      (!packed || alignment(*type) == alignment(*old.type))) {
    const int index = packed ? old.ordinal : ordinal_search(s.components, old.ordinal);
    // DataTypeComponentImpl.update: the new type isn't made a parent, nor the old one let go.
    Component& c = s.components[static_cast<std::size_t>(index)];
    c.type = type;
    c.name = name ? detail::field_name(*name) : std::nullopt;
    c.comment = comment ? detail::comment_of(*comment) : std::nullopt;
    return std::optional<std::size_t>{static_cast<std::size_t>(index)};
  }
  // replaceComponents.
  const bool clear_only = type == default_type();
  if (clear_only) length = 0;
  const Component first = replaced.front(), last = replaced.back();
  const int min_offset = first.offset, max_offset = detail::end_offset(last);
  if (offset < min_offset || offset > max_offset) return fail(Errc::Internal, "newOffset not contained within origComponents");
  const int leading = offset - min_offset;
  int new_ordinal = first.ordinal;
  if (!packed) new_ordinal += leading;
  const int orig_length = last.length != 0 ? max_offset - min_offset + 1 : 0;
  if (!clear_only && !packed) {
    // checkUndefinedSpaceAvailabilityAfter.
    const int needed = length - orig_length + leading;
    if (needed > 0) {
      int available = 0;
      const int after = last.ordinal + 1;
      if (after < s.num_components) {
        int idx = ordinal_search(s.components, after);
        if (idx < 0) {
          idx = -idx - 1;
          available = idx >= static_cast<int>(s.components.size()) ? s.num_components - after : s.components[static_cast<std::size_t>(idx)].ordinal - after;
        }
      }
      if (available < needed) {
        const int last_defined = s.components.empty() ? 0 : s.components.back().ordinal;
        if (last.ordinal == last_defined) {
          s.num_components += needed - available;  // growStructure
          s.length += needed - available;
        } else {
          char hex[16];
          std::snprintf(hex, sizeof hex, "%x", offset);
          return fail(Errc::InvalidArgument, "Not enough undefined bytes to fit " + path_of(*type) + " in structure " + s.path() + " at offset 0x" + hex + "." +
                                                 " It needs " + std::to_string(needed - available) + " more byte(s) to be able to fit.");
        }
      }
    }
  }
  int index = packed ? new_ordinal : ordinal_search(s.components, first.ordinal);
  if (index < 0) {
    index = -index - 1;  // an undefined component replaced
  } else {
    s.components.erase(s.components.begin() + index, s.components.begin() + index + static_cast<int>(replaced.size()));
    for (const Component& r : replaced) remove_parent(r.type, s);  // doDelete
  }
  std::optional<std::size_t> out;
  if (!clear_only) {
    s.components.insert(s.components.begin() + index, make_component(type, length, new_ordinal, offset, name, comment));
    add_parent(type, s);
    out = static_cast<std::size_t>(index);
  }
  if (!packed) {
    const int delta = -static_cast<int>(replaced.size()) + orig_length - length;
    for (std::size_t i = static_cast<std::size_t>(index) + 1; i < s.components.size(); ++i) s.components[i].ordinal += delta;
  }
  repack(s);
  notify_size_changed(s);  // doComponentReplacement
  return out;
}

Result<void> TypeMaker::add(DataType& c, DataTypePtr type, int length, const std::optional<std::string>& name, const std::optional<std::string>& comment) {
  if (c.kind == K::Union) {
    if (auto r = add_to_union(c, std::move(type), length, name, comment); !r) return std::unexpected(r.error());
    repack_notify(c);
    return {};
  }
  if (auto r = add_to_structure(c, std::move(type), length, name, comment, true); !r) return std::unexpected(r.error());
  return {};
}

DataTypePtr TypeMaker::union_bitfield(const DataTypePtr& type) {
  // UnionDB.adjustBitField: its effective bits, at offset 0 (or a big-endian's low bits).
  if (!is_bitfield(type)) return type;
  const int effective = effective_bits(type->bit_size, this->length(*type->target));
  int storage_bit_offset = 0;
  if (e_.types().organization().big_endian) storage_bit_offset = type->bit_size == 0 ? 7 : 8 * minimum_storage(effective) - effective;
  if (effective != std::min(type->bit_size, 8 * type->storage_size) || storage_bit_offset != type->bit_offset) {
    if (auto b = bitfield(type->target, effective, storage_bit_offset)) return *b;
  }
  return type;
}

Result<std::size_t> TypeMaker::add_to_union(DataType& u, DataTypePtr type, int length, const std::optional<std::string>& name,
                                            const std::optional<std::string>& comment) {
  // UnionDataType.doAdd, with adjustBitField.
  auto valid = validate_component(u, type);
  if (!valid) return std::unexpected(valid.error());
  type = union_bitfield(*valid);
  if (auto r = check_ancestry(u, type); !r) return std::unexpected(r.error());
  auto preferred = preferred_length(u, *type, length);
  if (!preferred) return std::unexpected(preferred.error());
  u.components.push_back(make_component(type, *preferred, static_cast<int>(u.components.size()), 0, name, comment));
  add_parent(type, u);
  return u.components.size() - 1;
}

Result<std::size_t> TypeMaker::add_to_structure(DataType& s, DataTypePtr type, int length, const std::optional<std::string>& name,
                                                const std::optional<std::string>& comment, bool pack) {
  // StructureDataType.doAdd.
  auto valid = validate_component(s, type);
  if (!valid) return std::unexpected(valid.error());
  type = *valid;
  if (auto r = check_ancestry(s, type); !r) return std::unexpected(r.error());
  const bool packed = s.packing >= kDefaultPacking;
  int growth = 1;
  std::size_t index = s.components.size();
  if (type != default_type()) {
    auto preferred = preferred_length(s, *type, length);
    if (!preferred) return std::unexpected(preferred.error());
    s.components.push_back(make_component(type, *preferred, s.num_components, s.length, name, comment));
    add_parent(type, s);
    growth = *preferred;
  }
  if (growth != 0 && !packed && length > 0) growth = length;
  ++s.num_components;
  s.length += growth;
  if (pack && packed) repack(s);
  sync_flags(s);
  if (pack) notify_size_changed(s);  // doAdd's packAndNotify
  return index;
}

Result<void> TypeMaker::add_bitfield(DataType& c, const DataTypePtr& base, int bit_size, const std::optional<std::string>& name, const std::optional<std::string>& comment) {
  auto bits = bitfield(base, bit_size, 0);
  if (!bits) return std::unexpected(bits.error());
  return add(c, *bits, (*bits)->storage_size, name, comment);
}

void TypeMaker::set_default_packing(DataType& c) {
  // setStoredPackingValue(DEFAULT_PACKING): leaving no packing resets the minimum alignment.
  if (c.packing == kDefaultPacking) return;
  if (c.packing == kNoPacking) c.min_alignment = kDefaultAlignment;
  c.packing = kDefaultPacking;
  repack_notify(c);
}

void TypeMaker::set_packing_enabled(DataType& c, bool enabled) {
  if (enabled == (c.packing >= kDefaultPacking)) return;
  set_packing(c, enabled ? kDefaultPacking : kNoPacking);
}

Result<void> TypeMaker::delete_components(DataType& c, const std::vector<int>& ordinals) {
  const std::set<int> sorted(ordinals.begin(), ordinals.end());
  if (sorted.empty()) return {};
  if (sorted.size() == 1) return delete_component(c, *sorted.begin());
  if (c.kind == K::Union) {
    // Those given go (any not there is passed over), the rest close up.
    std::vector<Component> kept;
    int adjustment = 0;
    for (Component& m : c.components) {
      if (sorted.contains(m.ordinal)) {
        --adjustment;
        remove_parent(m.type, c);
        continue;
      }
      m.ordinal += adjustment;
      kept.push_back(std::move(m));
    }
    c.components = std::move(kept);
    repack_notify(c);
    return {};
  }
  if (*sorted.begin() < 0 || *sorted.rbegin() >= c.num_components) {
    return fail(Errc::InvalidArgument, std::to_string(sorted.size()) + " ordinals specified");
  }
  const bool packed = c.packing >= kDefaultPacking;
  const auto higher = [&](int ordinal) -> std::optional<int> {
    const auto it = sorted.upper_bound(ordinal);
    return it == sorted.end() ? std::nullopt : std::optional<int>(*it);
  };
  std::optional<int> next = *sorted.begin();
  int ordinal_adjustment = 0, offset_adjustment = 0, last_defined = -1;
  bool bitfield_removed = false;
  std::vector<Component> kept;
  kept.reserve(c.components.size());
  for (Component& m : c.components) {
    const int ordinal = m.ordinal;
    if (!packed && next && *next < ordinal) {
      // The undefined bytes given since the last defined component.
      const auto from = sorted.lower_bound(last_defined + 1), to = sorted.lower_bound(ordinal);
      const int removed = static_cast<int>(std::distance(from, to));
      if (removed > 0) {
        ordinal_adjustment -= removed;
        offset_adjustment -= removed;
        next = higher(*std::prev(to));
      }
    }
    if (next && *next == ordinal) {
      remove_parent(m.type, c);
      // A bit-field's room is worked out by the repack.
      if (is_bitfield(m.type)) {
        bitfield_removed = true;
      } else {
        offset_adjustment -= m.length;
      }
      --ordinal_adjustment;
      last_defined = ordinal;
      next = higher(ordinal);
    } else {
      if (ordinal_adjustment != 0) {
        m.ordinal += ordinal_adjustment;
        m.offset += offset_adjustment;
      }
      kept.push_back(std::move(m));
      last_defined = ordinal;
    }
  }
  if (!packed) {
    // And those after the last defined component.
    const int removed = static_cast<int>(std::distance(sorted.lower_bound(last_defined + 1), sorted.lower_bound(c.num_components)));
    ordinal_adjustment -= removed;
    offset_adjustment -= removed;
  }
  c.components = std::move(kept);
  c.num_components += ordinal_adjustment;
  if (packed) {
    repack_notify(c);
    return {};
  }
  c.length += offset_adjustment;
  if (bitfield_removed) {
    repack(c);
  } else {
    sync_flags(c);
  }
  notify_size_changed(c);
  return {};
}

Result<void> TypeMaker::insert_bitfield(DataType& c, int ordinal, int byte_width, int bit_offset, const DataTypePtr& base, int bit_size,
                                        const std::optional<std::string>& name, const std::optional<std::string>& comment) {
  const int count = c.kind == K::Union ? static_cast<int>(c.components.size()) : c.num_components;
  if (ordinal < 0 || ordinal > count) return fail(Errc::InvalidArgument, "Index " + std::to_string(ordinal) + " out of bounds for length " + std::to_string(count));
  if (c.kind != K::Union && c.packing < kDefaultPacking) {
    int offset = c.length;
    if (ordinal < c.num_components) offset = component(c, ordinal)->offset;
    return insert_bitfield_at(c, offset, byte_width, bit_offset, base, bit_size, name, comment);
  }
  // new BitFieldDBDataType(base, bitSize, 0), inserted as long as its storage.
  auto bits = bitfield(base, bit_size, 0);
  if (!bits) return std::unexpected(bits.error());
  return insert(c, ordinal, *bits, (*bits)->storage_size, name, comment);
}

Result<void> TypeMaker::set_length(DataType& s, int length) {
  if (length < 0) return fail(Errc::InvalidArgument, "Invalid length: " + std::to_string(length));
  if (length == s.length || s.packing >= kDefaultPacking) return {};
  if (length < s.length) {
    // The first defined component to go: the first that holds the new end, past the zero-length
    // ones there, or the first after it.
    int index = detail::search(s.components, length);
    if (index < 0) {
      index = -index - 1;
    } else {
      index = detail::first_containing(s.components, index, length);
      index = after_zero_length_at(s.components, index, length);
    }
    if (index >= 0 && index < static_cast<int>(s.components.size())) {
      for (std::size_t i = static_cast<std::size_t>(index); i < s.components.size(); ++i) remove_parent(s.components[i].type, s);
      s.components.erase(s.components.begin() + index, s.components.end());
    }
  } else {
    s.num_components += length - s.length;
  }
  s.length = length;
  repack(s);
  notify_size_changed(s);
  return {};
}

void TypeMaker::repack(DataType& c) {
  if (c.kind == K::Union) {
    repack_union(c);
  } else {
    repack_structure(c);
  }
  sync_flags(c);
}

void TypeMaker::repack_union(DataType& u) {
  const compat::DataOrganization& org = e_.types().organization();
  const bool packed = u.packing >= kDefaultPacking;
  int length = 0;
  for (const Component& c : u.components) {
    int l = c.length;
    if (packed && is_bitfield(c.type)) {
      // getBitFieldAllocation.
      const DataType& b = *c.type;
      const int base_size = this->length(*b.target);
      if (org.bitfield_ms_convention) {
        l = base_size;
      } else if (std::min(b.bit_size, 8 * base_size) == 0) {
        l = 0;
      } else {
        l = base_size;
        if (u.packing > 0 && l > u.packing) l = detail::least_common_multiple(b.storage_size, u.packing);
      }
    }
    length = std::max(length, l);
  }
  int align = 1;
  if (packed) {
    // CompositeAlignmentHelper.getAlignment of a union.
    int lcm = 1;
    for (const Component& c : u.components) {
      // getPackedAlignment: a bit-field of no bits counts for nothing (but in MSVC's way).
      if (is_bitfield(c.type) && c.type->bit_size == 0 && !org.bitfield_ms_convention) continue;
      const int a = detail::packed_alignment(is_bitfield(c.type) ? alignment(*c.type->target) : alignment(*c.type), u.packing);
      if (a != 0) lcm = detail::least_common_multiple(lcm, a);
    }
    const int minimum = u.min_alignment < 0 ? org.machine_alignment : u.min_alignment;
    if (minimum != 0 && lcm % minimum != 0) lcm = detail::least_common_multiple(lcm, minimum);
    align = org.absolute_max_alignment == 0 || lcm < org.absolute_max_alignment ? lcm : org.absolute_max_alignment;
    length = detail::aligned_offset(align, length);
  } else {
    align = non_packed_alignment(u);
  }
  u.length = length;
  u.alignment = align;
  u.num_components = static_cast<int>(u.components.size());
}

void TypeMaker::repack_structure(DataType& s) {
  if (s.packing < kDefaultPacking) {
    // adjustNonPackedComponents: the undefined bytes between the components counted.
    int count = 0, current = 0;
    for (Component& c : s.components) {
      if (c.offset > current) count += c.offset - current;
      current = c.offset + c.length;
      c.ordinal = count++;
    }
    count += s.length - current;
    s.num_components = count;
    s.alignment = non_packed_alignment(s);
    return;
  }
  // AlignedStructurePacker.pack.
  const compat::DataOrganization& org = e_.types().organization();
  for (Component& c : s.components) {
    if (c.type == default_type()) c.type = builtin("Undefined1DataType");
  }
  std::vector<detail::Packed> items(s.components.size());
  for (std::size_t i = 0; i < s.components.size(); ++i) {
    const Component& c = s.components[i];
    detail::Packed& p = items[i];
    p.offset = c.offset;
    p.length = c.length;
    p.ordinal = c.ordinal;
    if (is_bitfield(c.type)) {
      p.bitfield = true;
      p.base_size = this->length(*c.type->target);
      p.base_alignment = alignment(*c.type->target);
      p.bits = std::min(8 * p.base_size, c.type->bit_size);
      p.bit_offset = c.type->bit_offset;
    } else {
      p.alignment = alignment(*c.type);
      p.size = c.type->zero_length() ? 0 : aligned_length(*c.type);
      if (p.size < 0) p.size = c.length;
    }
  }
  detail::Packer packer(s.packing, org);
  for (std::size_t i = 0; i < items.size(); ++i) packer.add(items[i], i + 1 == items.size());
  auto [length, align] = packer.result();
  if (s.min_alignment != kDefaultAlignment) {
    align = std::max(align, s.min_alignment == kMachineAlignment ? org.machine_alignment : s.min_alignment);
    if (length != 0) length = detail::aligned_offset(align, length);
  }
  for (std::size_t i = 0; i < items.size(); ++i) {
    Component& c = s.components[i];
    const detail::Packed& p = items[i];
    c.offset = p.offset;
    c.length = p.length;
    c.ordinal = p.ordinal;
    if (p.bitfield) {
      // A bit-field moved within its storage is a new BitFieldDataType.
      const DataType& b = *c.type;
      if (b.bit_offset != p.bit_offset || (p.zero() && b.storage_size != 1)) {
        if (auto moved = bitfield(b.target, b.bit_size, p.bit_offset)) c.type = *moved;
      }
    }
  }
  s.length = length;
  s.alignment = align;
  s.num_components = static_cast<int>(s.components.size());
}

Result<bool> TypeMaker::data_type_replaced(DataType& c, std::int64_t self, std::int64_t old_id, const DataTypePtr& replacement) {
  // StructureDB.dataTypeReplaced and UnionDB.dataTypeReplaced.
  const bool is_union = c.kind == K::Union;
  const bool packed = c.packing >= kDefaultPacking;
  const auto is_old = [&](const DataTypePtr& t) { return t != nullptr && t->program_id && *t->program_id == old_id; };
  // validateDataType, resolve (or clone), checkAncestry: a replacement the composite can't hold
  // (or that holds it) is DEFAULT, or undefined1 in a union or a packed structure.
  DataTypePtr with;
  if (auto valid = validate_component(c, replacement)) {
    with = *valid;
    std::vector<const DataType*> stack{with.get()}, seen;
    while (!stack.empty()) {
      const DataType* t = stack.back();
      stack.pop_back();
      if (t == nullptr || std::ranges::find(seen, t) != seen.end()) continue;
      seen.push_back(t);
      if (t == &c || (t->program_id && *t->program_id == self)) {
        with.reset();
        break;
      }
      if (t->kind == K::Typedef || t->kind == K::Array || t->kind == K::BitField) stack.push_back(t->target.get());
      if (t->is_composite()) {
        for (const Component& m : t->components) stack.push_back(m.type.get());
      }
    }
  }
  if (with == nullptr) with = packed || is_union ? builtin("Undefined1DataType") : default_type();
  bool changed = false;
  for (std::size_t i = c.components.size(); i-- > 0;) {
    Component& m = c.components[i];
    if (m.type != nullptr && m.type->kind == K::BitField) {
      // updateBitFieldDataType: a valid base the bit-field's bits fit in.
      if (!is_old(m.type->target)) continue;
      if (effective_bits(m.type->bit_size, length(*m.type->target)) > 8 * length(*with)) continue;
      auto bits = bitfield(with, m.type->bit_size, m.type->bit_offset);
      if (!bits) continue;
      m.type = *bits;
      changed = true;
      continue;
    }
    if (!is_old(m.type)) continue;
    changed = true;
    if (is_union) {
      // getPreferredComponentLength of the replacement as given, not as it became.
      auto preferred = preferred_length(c, replacement != nullptr ? *replacement : *default_type(), m.length);
      if (!preferred) return std::unexpected(preferred.error());
      m.length = *preferred;
      m.type = with;
      continue;
    }
    // setComponentDataType: a structure that isn't packed fits the member to the replacement,
    // giving bytes back as undefined ones or taking those after it (growing, at its end).
    m.type = with;
    if (packed) continue;
    const int old_length = m.length;
    const int available = i + 1 < c.components.size() ? c.components[i + 1].offset - m.offset : std::numeric_limits<int>::max();
    auto preferred = preferred_length(c, *with, old_length, available);
    if (!preferred) return std::unexpected(preferred.error());
    if (*preferred < old_length) {
      m.length = *preferred;
      shift(c, i + 1, old_length - *preferred, 0);
    } else if (*preferred > old_length) {
      // consumeBytesAfter.
      const int wanted = *preferred - old_length;
      const int next = m.offset + old_length;
      int room = 0;
      if (i + 1 == c.components.size()) {
        room = c.length - next;
        if (wanted > room) {
          c.length += wanted - room;  // doGrowStructure
          room = wanted;
        }
      } else {
        room = c.components[i + 1].offset - next;
      }
      const int consumed = std::min(wanted, room);
      m.length = old_length + consumed;
      if (consumed > 0) shift(c, i + 1, -consumed, 0);
    }
  }
  if (changed) repack(c);
  return changed;
}

Result<DataTypePtr> TypeMaker::copy(const DataType& c) {
  // copy(dtm): new StructureDataType or UnionDataType of the same path, its description, then
  // replaceWith.
  if (c.kind == K::Union) {
    DataTypePtr out = union_type(c.category, c.name);
    out->description = c.description.value_or("");
    out->packing = c.packing;
    out->min_alignment = c.min_alignment;
    for (const Component& m : c.components) {
      if (auto r = add_to_union(*out, m.type, m.length, m.name, m.comment); !r) return std::unexpected(r.error());
    }
    repack(*out);
    return out;
  }
  DataTypePtr out = structure(c.category, c.name, c.length);
  out->description = c.description.value_or("");
  out->length = 0;
  out->num_components = 0;
  out->packing = c.packing;
  out->min_alignment = c.min_alignment;
  if (c.packing >= kDefaultPacking) {
    // doReplaceWithPacked: added in turn.
    for (const Component& m : c.components) {
      const int l = is_dynamic(*m.type) ? m.length : -1;
      if (auto r = add_to_structure(*out, m.type, l, m.name, m.comment, false); !r) return std::unexpected(r.error());
    }
  } else if (!not_yet_defined(c)) {
    // doReplaceWithNonPacked: each where it was, as long as there's room; structLength is
    // isZeroLength() ? 0 : getLength().
    out->length = c.zero_length() ? 0 : c.length;
    out->num_components = out->length;
    for (std::size_t i = 0; i < c.components.size(); ++i) {
      const Component& m = c.components[i];
      int l = m.length;
      if (!is_bitfield(m.type) && !is_dynamic(*m.type)) {
        const int max_offset = i + 1 < c.components.size() ? c.components[i + 1].offset : out->length;
        auto preferred = preferred_length(*out, *m.type, -1, max_offset - m.offset);
        if (!preferred) return std::unexpected(preferred.error());
        l = *preferred;
      }
      Component copied = make_component(m.type, l, m.ordinal, m.offset, m.name, m.comment);
      out->components.push_back(std::move(copied));
      add_parent(m.type, *out);
    }
  }
  repack(*out);
  return out;
}

Result<void> TypeMaker::replace_with(DataType& s, const DataType& other) {
  // StructureDataType.replaceWith: cleared, the other's stored packing and minimum alignment,
  // then its components as copy() takes them, and a repack.
  if (s.kind != K::Structure || other.kind != K::Structure) return fail(Errc::InvalidArgument, "replaceWith: not a structure");
  for (const Component& m : s.components) remove_parent(m.type, s);
  s.components.clear();
  s.length = 0;
  s.num_components = 0;
  s.packing = other.packing;
  s.min_alignment = other.min_alignment;
  if (other.packing >= kDefaultPacking) {
    for (const Component& m : other.components) {
      const int l = is_dynamic(*m.type) ? m.length : -1;
      if (auto r = add_to_structure(s, m.type, l, m.name, m.comment, false); !r) return std::unexpected(r.error());
    }
  } else if (!not_yet_defined(other)) {
    s.length = other.zero_length() ? 0 : other.length;
    s.num_components = s.length;
    for (std::size_t i = 0; i < other.components.size(); ++i) {
      const Component& m = other.components[i];
      int l = m.length;
      if (!is_bitfield(m.type) && !is_dynamic(*m.type)) {
        const int max_offset = i + 1 < other.components.size() ? other.components[i + 1].offset : s.length;
        auto preferred = preferred_length(s, *m.type, -1, max_offset - m.offset);
        if (!preferred) return std::unexpected(preferred.error());
        l = *preferred;
      }
      s.components.push_back(make_component(m.type, l, m.ordinal, m.offset, m.name, m.comment));
      add_parent(m.type, s);
    }
  }
  repack(s);
  notify_size_changed(s);  // "simplified assumption to force parents to update"
  return {};
}

// Enums.

Result<void> TypeMaker::add_value(DataType& e, const std::string& name, std::int64_t value, const std::optional<std::string>& comment) {
  // EnumDataType.add: checkValue under its signedness now, then a name it hasn't.
  if (e.length != 8) {
    const int bits = e.length * 8;
    std::optional<std::int64_t> lowest, highest;
    for (const DataType::EnumValue& v : e.values) {
      lowest = lowest ? std::min(*lowest, v.value) : v.value;
      highest = highest ? std::max(*highest, v.value) : v.value;
    }
    const std::int64_t max_signed = (std::int64_t{1} << (bits - 1)) - 1;
    // computeSignedness: UNSIGNED past the signed range, SIGNED with a negative, else NONE.
    const bool is_unsigned = highest && *highest > max_signed && *lowest >= 0;
    const bool is_signed = lowest && *lowest < 0 && !(highest && *highest > max_signed);
    const std::int64_t min = is_unsigned ? 0 : -(std::int64_t{1} << (bits - 1));
    const std::int64_t max = is_signed ? max_signed : (std::int64_t{1} << bits) - 1;
    if (value < min || value > max) {
      return fail(Errc::InvalidArgument, "Attempted to add a value outside the range for this enum: (" + std::to_string(min) + ", " + std::to_string(max) +
                                             "): " + std::to_string(value));
    }
  }
  if (value_of(e, name)) return fail(Errc::InvalidArgument, name + " already exists in this enum");
  DataType::EnumValue v{name, value, comment ? detail::comment_of(*comment) : std::nullopt};
  // getNames' order: by value, then by name.
  const auto at = std::ranges::upper_bound(e.values, v, [](const DataType::EnumValue& a, const DataType::EnumValue& b) {
    return a.value != b.value ? a.value < b.value : a.name < b.name;
  });
  e.values.insert(at, std::move(v));
  return {};
}

std::optional<std::int64_t> TypeMaker::value_of(const DataType& e, const std::string& name) {
  for (const DataType::EnumValue& v : e.values) {
    if (v.name == name) return v.value;
  }
  return std::nullopt;
}

// Function definitions.

Result<DataTypePtr> TypeMaker::checked_parameter_type(const DataTypePtr& type, bool void_ok) {
  // VariableUtilities.checkDataType.
  if (type == nullptr) return default_type();
  if (is_bitfield(type)) return fail(Errc::InvalidArgument, "Bitfield not permitted");
  if (is_dynamic(*type)) return fail(Errc::InvalidArgument, "Dynamic and Factory data types are not permitted: " + name_of(*type));
  const DataTypePtr& base = typedef_base(type);
  DataTypePtr out = type;
  if (base != nullptr && base->kind == K::Function) {
    auto p = pointer(type, -1);
    if (!p) return p;
    out = *p;
  } else if (base != nullptr && base->kind == K::Array && base->count == 0) {
    auto p = pointer(base->target, -1);
    if (!p) return p;
    out = *p;
  }
  if (base != nullptr && is_void(*base)) {
    if (!void_ok) return fail(Errc::InvalidArgument, "The void type is not permitted - allowed for function return use only");
    return out;
  }
  const int l = length(*out);
  if (l <= 0) return fail(Errc::InvalidArgument, "Unsupported data type length (" + std::to_string(l) + "): " + name_of(*out));
  return out;
}

Result<void> TypeMaker::set_return(DataType& f, const DataTypePtr& type) {
  auto checked = checked_parameter_type(type, true);
  if (!checked) return std::unexpected(checked.error());
  f.target = *checked == default_type() ? nullptr : *checked;
  return {};
}

Result<DataType::Parameter> TypeMaker::parameter(std::optional<std::string> name, const DataTypePtr& type, std::optional<std::string> comment) {
  auto checked = checked_parameter_type(type, false);
  if (!checked) return std::unexpected(checked.error());
  DataType::Parameter p;
  p.type = *checked;
  p.name = std::move(name);
  p.comment = std::move(comment);
  return p;
}

void TypeMaker::set_arguments(DataType& f, std::vector<DataType::Parameter> params) {
  // Each a new ParameterDefinitionImpl of getName ("" for none) and its type cloned.
  for (DataType::Parameter& p : params) p.name = p.name.value_or("");
  f.parameters = std::move(params);
}

}  // namespace geryon::edit
