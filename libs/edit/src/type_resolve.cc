// DataTypeManagerDB.resolve of a type from outside the program: the built-in, no-source and
// with-source paths, the conflict handlers, the types it makes, and what it puts off until the
// outermost resolve ends (processResolveQueue, then the conflict queue).

#include "type_resolve.hh"

#include "geryon/edit/type_maker.hh"
#include "type_util.hh"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <chrono>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <random>

#include "cparser/model.hh"
#include "geryon/base/java_char.hh"
#include "geryon/base/java_int.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/address.hh"
#include "geryon/program/data_types.hh"
#include "records.hh"
#include "type_layout.hh"

namespace geryon::edit::detail {

using db::Record;
using program::TypeKind;
using cparser::equals_ignore_conflict;

std::int64_t new_universal_id() {
  static std::mt19937_64 random{std::random_device{}()};
  return static_cast<std::int64_t>(random() >> 1);
}

namespace {

constexpr std::string_view kBuiltins = "Built-in datatypes", kPointers = "Pointers", kArrays = "Arrays", kTypedefs = "Typedefs",
                           kComposites = "Composite Data Types", kComponents = "Component Data Types", kEnums = "Enumeration Data Types",
                           kEnumValues = "Enumeration Values", kFunctionDefs = "Function Definitions", kParameters = "Function Parameters",
                           kCategories = "Categories", kArchives = "Data Type Archive IDs", kSettings = "Default Settings",
                           kSettingNames = "Default Settings Names";
constexpr int kKindShift = 56;
constexpr std::int64_t kNullId = -1, kDefaultId = 0, kBadId = -2;
constexpr std::int64_t kLocalArchive = 0, kBuiltinArchive = 1;
constexpr std::int64_t kRootCategory = 0;
constexpr std::int64_t kComponentKind = 2;  // DataTypeManagerDB.COMPONENT

std::int64_t type_key(TypeKind kind, std::int64_t key) {
  return static_cast<std::int64_t>((static_cast<std::uint64_t>(kind) << kKindShift) | static_cast<std::uint64_t>(key));
}

std::int64_t now_ms() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

db::Value text_or_null(const std::optional<std::string>& s) { return s ? string_value(*s) : null_of(FieldKind::String); }

/// DataTypeUtilities.isSameDataType: the same universal id from the same source archive.
bool same_type(const DataType* a, const DataType* b) {
  if (a == nullptr || b == nullptr || a->universal_id == 0 || b->universal_id == 0 || a->universal_id != b->universal_id) return false;
  if (!a->source || !b->source) return false;
  return a->source->id == b->source->id;
}

/// DataTypeUtilities.isSameKindDataType, with Java's test of the second type twice for arrays.
bool same_kind(const DataType* a, const DataType* b) {
  for (int depth = 0; depth < 64; ++depth) {
    if (a == b) return true;
    if (a == nullptr || b == nullptr) return false;
    if (a->kind == DataType::Kind::Typedef) a = a->target.get();
    if (b != nullptr && b->kind == DataType::Kind::Typedef) b = b->target.get();
    if (a == nullptr || b == nullptr) return a == b;
    if (a->kind == DataType::Kind::Pointer && b->kind == DataType::Kind::Pointer) {
      a = a->target.get();
      b = b->target.get();
    } else if (b->kind == DataType::Kind::Array) {
      // `dataType2 instanceof Array a1 && dataType2 instanceof Array a2`: both become b's element.
      a = b->target.get();
      b = b->target.get();
    } else if (a->kind == DataType::Kind::Enum) {
      return b->kind == DataType::Kind::Enum;
    } else if (a->kind == DataType::Kind::Structure) {
      return b->kind == DataType::Kind::Structure;
    } else if (a->kind == DataType::Kind::Union) {
      return b->kind == DataType::Kind::Union;
    } else if (a->kind == DataType::Kind::BuiltIn) {
      // isSameKindBuiltInDataType: the same class, or built-ins of one kind.
      return b->kind == DataType::Kind::BuiltIn && a->builtin != nullptr && b->builtin != nullptr && a->builtin->repr == b->builtin->repr;
    } else {
      return false;
    }
  }
  return false;
}

std::int32_t java_hash(std::string_view s) { return java_char::string_hash(s); }

}  // namespace

SourceArchive builtin_source() { return SourceArchive{kBuiltinArchive, "BuiltInTypes", ArchiveKind::BuiltIn, std::nullopt, 0, false}; }

Handler Handler::next() const {
  switch (kind) {
    case ConflictHandler::Default:
    case ConflictHandler::Replace: return Handler{kind, true};
    default: return *this;
  }
}

bool Handler::should_update() const {
  if (subsequent) return false;
  return kind == ConflictHandler::Default || kind == ConflictHandler::Replace;
}

Resolver::Resolver(Editor& editor) : e_(editor) {}

Resolver::~Resolver() = default;

Handler Resolver::dependency() const {
  // DataTypeManagerDB.getDependencyConflictHandler: the current handler's subsequent one, or the
  // default outside a resolve (a replaceWith of its own).
  return current_ ? current_->next() : Handler{};
}

TypeMaker& Resolver::maker() {
  if (!maker_) maker_ = std::make_unique<TypeMaker>(e_);
  return *maker_;
}

// --- The program's own types, as DataTypeDB has them ---------------------------------------------

std::vector<std::string> Resolver::category_path(std::int64_t id) {
  // The editor's type index has the categories by id, as their records are now.
  if (auto r = e_.index_types(); !r) return {};
  const auto& categories = e_.type_index_->category_by_id;
  std::vector<std::string> parts;
  for (int depth = 0; id != kRootCategory && depth < 256; ++depth) {
    const auto it = categories.find(id);
    if (it == categories.end()) break;
    parts.push_back(it->second.first);
    id = it->second.second;
  }
  std::ranges::reverse(parts);
  return parts;
}

Result<std::int64_t> Resolver::category_of(const std::vector<std::string>& path) {
  auto id = e_.category_id(path);
  if (!id) return id;
  // What category_id made has its records; read them again when next asked.
  categories_read_ = false;
  categories_.clear();
  return id;
}

Resolver::EquivalenceKey Resolver::equivalence_key(std::int64_t existing, const DataType& other) {
  return other.program_id ? EquivalenceKey{existing, *other.program_id, nullptr} : EquivalenceKey{existing, -1, &other};
}

void Resolver::changed(std::int64_t id) {
  // A view is what the records were: a change to one type stales every view that holds it, so all
  // go (Java's DB objects read their records as they are now). The equivalence cache stays, as
  // Java's does.
  (void)id;
  for (auto& [key, view] : views_) old_views_.push_back(std::move(view));
  views_.clear();
  view_depth_.clear();
}

void Resolver::watch_views(std::vector<std::weak_ptr<DataType>>& out) const {
  for (const auto& [id, view] : views_) {
    if (view != nullptr) out.emplace_back(view);
  }
  for (const DataTypePtr& view : old_views_) {
    if (view != nullptr) out.emplace_back(view);
  }
}

void Resolver::cut_views() {
  const auto cut = [](const DataTypePtr& t) {
    if (t == nullptr) return;
    t->target.reset();
    t->components.clear();
    t->parameters.clear();
  };
  for (const auto& [id, view] : views_) cut(view);
  for (const DataTypePtr& view : old_views_) cut(view);
  views_.clear();
  view_depth_.clear();
  old_views_.clear();
}

/// Whether the type of this id has its record (one deleted hasn't).
bool Resolver::stored_now(std::int64_t id) {
  std::string_view table;
  switch (program::type_kind(id)) {
    case TypeKind::Builtin: table = kBuiltins; break;
    case TypeKind::Composite: table = kComposites; break;
    case TypeKind::FunctionDef: table = kFunctionDefs; break;
    case TypeKind::Enum: table = kEnums; break;
    case TypeKind::Typedef: table = kTypedefs; break;
    case TypeKind::Pointer: table = kPointers; break;
    case TypeKind::Array: table = kArrays; break;
    default: return true;
  }
  if (e_.writer_->find_table(table) == nullptr) return false;
  auto r = e_.writer_->get(table, long_value(id));
  return !r || r->has_value();
}

/// A type deleted while something held it, as Editor::keep_deleted_types kept it.
DataTypePtr Resolver::deleted_type(std::int64_t id) {
  if (e_.deleted_types_.empty()) return nullptr;
  const auto it = e_.deleted_types_.find(id);
  if (it == e_.deleted_types_.end()) return nullptr;
  if (stored_now(id)) {
    // Its key taken again by a type made since.
    e_.deleted_types_.erase(it);
    return nullptr;
  }
  return it->second;
}

Result<DataTypePtr> Resolver::view_with_shallow_members(std::int64_t id) {
  const bool was_shallow = shallow_;
  const std::int64_t was_top = whole_top_;
  shallow_ = true;
  whole_top_ = id;
  auto v = view(id);
  shallow_ = was_shallow;
  whole_top_ = was_top;
  return v;
}

Result<DataTypePtr> Resolver::view_shallow(std::int64_t id) {
  const bool was_shallow = shallow_;
  const std::int64_t was_top = whole_top_;
  shallow_ = true;
  whole_top_ = -1;
  auto v = view(id);
  shallow_ = was_shallow;
  whole_top_ = was_top;
  return v;
}

Result<std::vector<Record>> Resolver::rows_where(std::string_view table, int column, std::int64_t value) {
  std::vector<Record> rows;
  if (e_.writer_->find_table(table) == nullptr) return rows;
  auto keys = e_.writer_->keys_where(table, column, long_value(value));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    auto r = e_.writer_->get(table, key);
    if (!r) return std::unexpected(r.error());
    if (*r) rows.push_back(**r);
  }
  return rows;
}

Result<void> Resolver::load_members(std::int64_t id, DataType& out) {
  if (out.is_composite()) {
    auto members = rows_where(kComponents, 0, id);
    if (!members) return std::unexpected(members.error());
    std::ranges::stable_sort(*members, {}, [](const Record& m) { return m.values.at(6).integer; });
    out.components.clear();
    for (const Record& m : *members) {  // parent, offset, type, name, comment, size, ordinal
      auto member = view(m.values.at(2).integer);
      if (!member) return std::unexpected(member.error());
      out.components.push_back({*member, static_cast<int>(m.values.at(1).integer), static_cast<int>(m.values.at(6).integer),
                                static_cast<int>(m.values.at(5).integer), m.values.at(3).null ? std::nullopt : std::optional<std::string>(m.values.at(3).bytes),
                                m.values.at(4).null ? std::nullopt : std::optional<std::string>(m.values.at(4).bytes), m.key.integer});
    }
    return {};
  }
  if (out.kind != DataType::Kind::Function) return {};
  auto r = e_.writer_->get(kFunctionDefs, long_value(id));
  if (!r) return std::unexpected(r.error());
  if (!*r) return fail(Errc::NotFound, "no data type " + std::to_string(id));
  out.target.reset();
  out.parameters.clear();
  if (const std::int64_t ret = (**r).values.at(3).integer; ret != kDefaultId) {
    auto result = view(ret);
    if (!result) return std::unexpected(result.error());
    out.target = *result;
  }
  auto params = rows_where(kParameters, 0, id);
  if (!params) return std::unexpected(params.error());
  std::ranges::stable_sort(*params, {}, [](const Record& p) { return p.values.at(4).integer; });
  for (const Record& p : *params) {  // parent, type, name, comment, ordinal, length
    DataType::Parameter param;
    if (p.values.at(1).integer != kDefaultId) {
      auto pt = view(p.values.at(1).integer);
      if (!pt) return std::unexpected(pt.error());
      param.type = *pt;
    }
    param.name = p.values.at(2).null ? std::nullopt : std::optional<std::string>(p.values.at(2).bytes);
    param.comment = p.values.at(3).null ? std::nullopt : std::optional<std::string>(p.values.at(3).bytes);
    out.parameters.push_back(std::move(param));
  }
  return {};
}

Result<void> Resolver::deepen(std::int64_t id, const DataTypePtr& out, int& depth) {
  // Marked first: a type that reaches itself is met again as whole.
  const int was = depth;
  depth = 2;
  if (was == 0) {
    if (auto r = load_members(id, *out); !r) return r;
  }
  std::vector<std::int64_t> reached;
  if (out->target && out->target->program_id) reached.push_back(*out->target->program_id);
  for (const DataType::Component& c : out->components) {
    if (c.type && c.type->program_id) reached.push_back(*c.type->program_id);
  }
  for (const DataType::Parameter& p : out->parameters) {
    if (p.type && p.type->program_id) reached.push_back(*p.type->program_id);
  }
  for (const std::int64_t r : reached) {
    if (auto v = view(r); !v) return std::unexpected(v.error());
  }
  return {};
}

Result<DataTypePtr> Resolver::view(std::int64_t id) {
  if (id == kNullId) return DataTypePtr{};
  if (const auto it = views_.find(id); it != views_.end()) {
    // Read as far as this asks, in place.
    const DataTypePtr v = it->second;
    int& depth = view_depth_[id];
    if (shallow_ && id != whole_top_) return v;
    if (shallow_) {
      if (depth == 0) {
        depth = 1;
        if (auto r = load_members(id, *v); !r) return std::unexpected(r.error());
      }
      return v;
    }
    if (depth < 2) {
      if (auto r = deepen(id, v, depth); !r) return std::unexpected(r.error());
    }
    return v;
  }
  if (DataTypePtr gone = deleted_type(id)) {
    // A copy: cutting this lot's views mustn't cut what's kept. What it holds is read by id, as a
    // deleted DB object's components and pointers read theirs, here as this view reads them.
    auto copy = std::make_shared<DataType>(*gone);
    views_[id] = copy;
    view_depth_[id] = shallow_ ? 1 : 2;
    const auto live = [&](DataTypePtr& t) -> Result<void> {
      if (t == nullptr || !t->program_id) return {};
      auto v = view(*t->program_id);
      if (!v) return std::unexpected(v.error());
      if (*v != nullptr) t = *v;
      return {};
    };
    if (auto r = live(copy->target); !r) return std::unexpected(r.error());
    for (DataType::Component& c : copy->components) {
      if (auto r = live(c.type); !r) return std::unexpected(r.error());
    }
    for (DataType::Parameter& p : copy->parameters) {
      if (auto r = live(p.type); !r) return std::unexpected(r.error());
    }
    return copy;
  }
  auto out = std::make_shared<DataType>();
  views_[id] = out;
  // Its members are read below where this mode reads them.
  view_depth_[id] = !shallow_ ? 2 : id == whole_top_ ? 1 : 0;
  out->program_id = id;
  if (id == kDefaultId || id == kBadId) return out;
  const auto get = [&](std::string_view table) -> Result<Record> {
    auto r = e_.writer_->get(table, long_value(id));
    if (!r) return std::unexpected(r.error());
    if (!*r) return fail(Errc::NotFound, "no data type " + std::to_string(id));
    return **r;
  };
  const auto source = [&](std::int64_t archive) -> Result<std::optional<SourceArchive>> {
    if (archive == kBuiltinArchive) return builtin_source();
    if (archive == kLocalArchive) {
      return SourceArchive{e_.manager_id(), e_.manager_name(), e_.manager_kind(), std::nullopt, 0, false};
    }
    auto r = e_.writer_->get(kArchives, long_value(archive));
    if (!r) return std::unexpected(r.error());
    SourceArchive s{archive, {}, ArchiveKind::File, std::nullopt, 0, false};
    if (*r) {
      const auto& v = (**r).values;  // domain file id, name, type, sync time, dirty
      s.domain_file_id = v[0].null ? std::nullopt : std::optional<std::string>(v[0].bytes);
      s.name = v[1].bytes;
      s.kind = static_cast<ArchiveKind>(v[2].integer);
      s.last_sync = v[3].integer;
      s.dirty = v[4].integer != 0;
    }
    return std::optional<SourceArchive>{s};
  };
  const auto ids_where = [&](std::string_view table, int column, std::int64_t value) -> Result<std::vector<Record>> {
    std::vector<Record> rows;
    if (e_.writer_->find_table(table) == nullptr) return rows;
    auto keys = e_.writer_->keys_where(table, column, long_value(value));
    if (!keys) return std::unexpected(keys.error());
    for (const db::Value& key : *keys) {
      auto r = e_.writer_->get(table, key);
      if (!r) return std::unexpected(r.error());
      if (*r) rows.push_back(**r);
    }
    return rows;
  };
  const TypeKind kind = program::type_kind(id);
  if (kind == TypeKind::BitField) {
    // BitFieldDBDataType's id: bit size, bit offset, the base's kind and index.
    const auto v = static_cast<std::uint64_t>(id);
    out->kind = DataType::Kind::BitField;
    out->bit_size = static_cast<int>(v & 0xff);
    out->bit_offset = static_cast<int>((v >> 8) & 0xff);
    const std::uint64_t field = (v >> 16) & 0xff;
    const int base_kind = static_cast<int>(field >> 5) & 3;
    const std::uint64_t index = (v >> 24) & 0xffffffffU;
    if (base_kind != 0 && index != 0xffffffffU) {
      const TypeKind table = base_kind == 1 ? TypeKind::Typedef : base_kind == 2 ? TypeKind::Enum : TypeKind::Builtin;
      const std::int64_t base_id = table == TypeKind::Builtin ? static_cast<std::int64_t>(index) : type_key(table, static_cast<std::int64_t>(index));
      // getTypeDef, getEnum and getIntegerType: one that's gone (its bit-field kept, as a
      // replacement that can't be a base keeps it), or a typedef that's no longer of an enum or an
      // integer, is none, and then int.
      auto valid = e_.bitfield_base(id);
      if (!valid) return std::unexpected(valid.error());
      if (*valid) {
        auto base = view(base_id);
        if (!base) return base;
        out->target = *base;
      } else {
        out->target = maker().builtin("IntegerDataType");
      }
    }
    if (out->target == nullptr) out->target = maker().builtin("IntegerDataType");  // none named: int
    // new BitFieldDBDataType(base, bitSize, bitOffset): the bytes its bits need from its offset;
    // the id's extra-storage bit is unused, as getBitFieldDataType leaves it.
    const int effective = std::min(8 * maker().length(*out->target), out->bit_size);
    out->storage_size = effective == 0 ? 1 : (effective + out->bit_offset % 8 + 7) / 8;
    return out;
  }
  switch (kind) {
    case TypeKind::Builtin: {
      auto r = get(kBuiltins);
      if (!r) return std::unexpected(r.error());
      out->kind = DataType::Kind::BuiltIn;
      out->name = r->values.at(0).bytes;
      out->category = category_path(r->values.at(2).integer);
      const auto& builtins = e_.profile().builtins;
      const std::string_view cls = compat::translated_class(r->values.at(1).bytes);
      const auto it = std::ranges::lower_bound(builtins, cls, {}, &compat::BuiltinType::class_name);
      if (it != builtins.end() && it->class_name == cls) out->builtin = &*it;
      out->source = builtin_source();
      break;
    }
    case TypeKind::Pointer: {
      auto r = get(kPointers);
      if (!r) return std::unexpected(r.error());
      out->kind = DataType::Kind::Pointer;
      out->length = static_cast<int>(static_cast<std::int8_t>(r->values.at(2).integer));
      auto target = view(r->values.at(0).integer);
      if (!target) return target;
      out->target = *target;
      break;
    }
    case TypeKind::Array: {
      auto r = get(kArrays);
      if (!r) return std::unexpected(r.error());
      out->kind = DataType::Kind::Array;
      out->count = static_cast<int>(r->values.at(1).integer);
      out->length = static_cast<int>(r->values.at(2).integer);
      auto element = view(r->values.at(0).integer);
      if (!element) return element;
      out->target = *element;
      break;
    }
    case TypeKind::Typedef: {
      auto r = get(kTypedefs);
      if (!r) return std::unexpected(r.error());
      const auto& v = r->values;  // base, flags, name, category, archive, universal id, sync, last change
      out->kind = DataType::Kind::Typedef;
      out->auto_named = (v.at(1).integer & 1) != 0;
      out->name = v.at(2).bytes;
      out->category = category_path(v.at(3).integer);
      auto s = source(v.at(4).integer);
      if (!s) return std::unexpected(s.error());
      out->source = *s;
      out->universal_id = v.at(5).integer;
      out->last_change_in_source = v.at(6).integer;
      out->last_change = v.at(7).integer;
      auto settings = ids_where(kSettings, 0, id);
      if (!settings) return std::unexpected(settings.error());
      for (const Record& setting : *settings) {  // association, name index, long, string
        auto name = e_.writer_->get(kSettingNames, long_value(setting.values.at(1).integer));
        if (!name) return std::unexpected(name.error());
        if (!*name) continue;
        const std::string& n = (**name).values.at(0).bytes;
        if (n == "ptr_type") out->pointer_type = static_cast<int>(setting.values.at(2).integer);
        if (n == "offset_mask") out->offset_mask = setting.values.at(2).integer;
        if (n == "component_offset") out->component_offset = setting.values.at(2).integer;
        // A string's record has its text (and a long of -1); a long's none.
        if (!setting.values.at(3).null) {
          out->settings.emplace_back(n, setting.values.at(3).bytes);
        } else {
          out->settings.emplace_back(n, setting.values.at(2).integer);
        }
      }
      auto base = view(v.at(0).integer);
      if (!base) return base;
      out->target = *base;
      break;
    }
    case TypeKind::Enum: {
      auto r = get(kEnums);
      if (!r) return std::unexpected(r.error());
      const auto& v = r->values;  // name, comment, category, size, archive, universal id, sync, last change
      out->kind = DataType::Kind::Enum;
      out->name = v.at(0).bytes;
      out->description = v.at(1).null ? std::nullopt : std::optional<std::string>(v.at(1).bytes);
      out->category = category_path(v.at(2).integer);
      out->length = static_cast<int>(v.at(3).integer);
      auto s = source(v.at(4).integer);
      if (!s) return std::unexpected(s.error());
      out->source = *s;
      out->universal_id = v.at(5).integer;
      out->last_change_in_source = v.at(6).integer;
      out->last_change = v.at(7).integer;
      auto values = ids_where(kEnumValues, 2, id);
      if (!values) return std::unexpected(values.error());
      for (const Record& value : *values) {  // name, value, enum, comment
        out->values.push_back({value.values.at(0).bytes, value.values.at(1).integer,
                               value.values.at(3).null ? std::nullopt : std::optional<std::string>(value.values.at(3).bytes)});
      }
      std::ranges::stable_sort(out->values, [](const DataType::EnumValue& a, const DataType::EnumValue& b) {
        return a.value != b.value ? a.value < b.value : a.name < b.name;
      });
      break;
    }
    case TypeKind::Composite: {
      auto r = get(kComposites);
      if (!r) return std::unexpected(r.error());
      const auto& v = r->values;  // name, comment, union, category, length, alignment, #components, archive, uid, sync, last, pack, min align
      out->kind = v.at(2).integer != 0 ? DataType::Kind::Union : DataType::Kind::Structure;
      out->name = v.at(0).bytes;
      out->description = v.at(1).null ? std::nullopt : std::optional<std::string>(v.at(1).bytes);
      out->category = category_path(v.at(3).integer);
      out->length = static_cast<int>(v.at(4).integer);
      out->alignment = static_cast<int>(v.at(5).integer);
      out->num_components = static_cast<int>(v.at(6).integer);
      auto s = source(v.at(7).integer);
      if (!s) return std::unexpected(s.error());
      out->source = *s;
      out->universal_id = v.at(8).integer;
      out->last_change_in_source = v.at(9).integer;
      out->last_change = v.at(10).integer;
      out->packing = static_cast<int>(v.at(11).integer);
      out->min_alignment = static_cast<int>(v.at(12).integer);
      out->empty = out->length == 0;
      out->not_yet_defined = out->num_components == 0 && out->packing < 0;
      if (shallow_ && id != whole_top_) break;
      if (auto m = load_members(id, *out); !m) return std::unexpected(m.error());
      break;
    }
    case TypeKind::FunctionDef: {
      auto r = get(kFunctionDefs);
      if (!r) return std::unexpected(r.error());
      const auto& v = r->values;  // name, comment, category, return, flags, convention, archive, uid, sync, last
      out->kind = DataType::Kind::Function;
      out->name = v.at(0).bytes;
      out->description = v.at(1).null ? std::nullopt : std::optional<std::string>(v.at(1).bytes);
      out->category = category_path(v.at(2).integer);
      out->varargs = (v.at(4).integer & 1) != 0;
      out->noreturn = (v.at(4).integer & 2) != 0;
      auto convention = e_.convention_name(*r);
      if (!convention) return std::unexpected(convention.error());
      out->convention = *convention;
      auto s = source(v.at(6).integer);
      if (!s) return std::unexpected(s.error());
      out->source = *s;
      out->universal_id = v.at(7).integer;
      out->last_change_in_source = v.at(8).integer;
      out->last_change = v.at(9).integer;
      if (shallow_ && id != whole_top_) break;
      if (auto m = load_members(id, *out); !m) return std::unexpected(m.error());
      break;
    }
    default: return fail(Errc::Unsupported, "no view of type " + std::to_string(id));
  }
  return out;
}

// --- isEquivalent ----------------------------------------------------------------------------------

Result<bool> Resolver::equivalent_component(const DataType& owner, const DataType::Component& mine, const DataType::Component& other,
                                            std::optional<Handler> handler) {
  // DataTypeComponentDB.isEquivalent.
  if (mine.type == nullptr || other.type == nullptr) return false;
  const bool packed = owner.packing >= 0;
  if ((!packed && mine.offset != other.offset) || mine.name != other.name || mine.comment != other.comment) return false;
  const bool dynamic = mine.type->kind == DataType::Kind::BuiltIn && mine.type->builtin != nullptr && e_.types().builtin_metrics(mine.type->builtin->class_name).length < 0;
  if (mine.length != other.length && dynamic) return false;
  if (same_type(mine.type.get(), other.type.get())) return true;
  return equivalent(mine.type, other.type, handler);
}

Result<bool> Resolver::equivalent_parameter(const DataType::Parameter& mine, const DataType::Parameter& other, std::size_t, std::optional<Handler> handler) {
  // ParameterDefinitionDB.isEquivalent: the ordinals match by position.
  const DataTypePtr undefined = std::make_shared<DataType>();
  const DataTypePtr& a = mine.type != nullptr ? mine.type : undefined;
  const DataTypePtr& b = other.type != nullptr ? other.type : undefined;
  if (same_type(a.get(), b.get())) return true;
  return equivalent(a, b, handler);
}

Result<bool> Resolver::equivalent(const DataTypePtr& existing_given, const DataTypePtr& other_given, std::optional<Handler> handler) {
  if (existing_given == nullptr || other_given == nullptr) return existing_given == other_given;
  if (existing_given == other_given) return true;
  if (existing_given->program_id && other_given->program_id && *existing_given->program_id == *other_given->program_id) return true;
  // A stored type is its DB object as it is now, whichever view of it was given (another's may be
  // stale, or cut). Its members are read, each of them only as far as its own comparison goes.
  const auto now = [&](const DataTypePtr& t) -> Result<DataTypePtr> {
    if (!t->program_id || *t->program_id == kDefaultId || *t->program_id == kBadId) return t;
    auto v = view_with_shallow_members(*t->program_id);
    if (!v) return v;
    return *v != nullptr ? *v : t;
  };
  auto existing_now = now(existing_given);
  if (!existing_now) return std::unexpected(existing_now.error());
  auto other_now = now(other_given);
  if (!other_now) return std::unexpected(other_now.error());
  const DataTypePtr& existing = *existing_now;
  const DataTypePtr& other = *other_now;
  const DataType& a = *existing;
  const DataType& b = *other;
  const bool stored = a.program_id.has_value();
  using K = DataType::Kind;
  switch (a.kind) {
    case K::Default: return b.kind == K::Default;
    case K::BuiltIn: return b.kind == K::BuiltIn && a.builtin != nullptr && b.builtin != nullptr && a.builtin->class_name == b.builtin->class_name;
    case K::BitField: {
      // BitFieldDataType.isEquivalent: the effective bit size and the base.
      if (b.kind != K::BitField) return false;
      if (a.bit_size != b.bit_size) return false;
      return equivalent(a.target, b.target, std::nullopt);
    }
    case K::Pointer: {
      // PointerDB.isEquivalent.
      if (b.kind != K::Pointer) return false;
      if ((a.length <= 0) != (b.length <= 0)) return false;
      if (a.length > 0 && a.length != b.length) return false;
      if (a.target == nullptr) return b.target == nullptr;
      if (b.target == nullptr) return false;
      if (same_type(a.target.get(), b.target.get())) return true;
      if (!equals_ignore_conflict(path_of(*a.target), path_of(*b.target))) return false;
      // isEquivalentActive is each pointer's own: it stops a pointer reaching itself again.
      if (comparing_pointers_.contains(&a)) return true;
      comparing_pointers_.insert(&a);
      auto r = equivalent(a.target, b.target, handler ? std::optional(handler->next()) : std::nullopt);
      comparing_pointers_.erase(&a);
      return r;
    }
    case K::Array: {
      // ArrayDB.isEquivalent.
      if (b.kind != K::Array || a.count != b.count) return false;
      if (same_type(a.target.get(), b.target.get())) return true;
      auto r = equivalent(a.target, b.target, handler ? std::optional(handler->next()) : std::nullopt);
      if (!r || !*r) return r;
      const bool dynamic = a.target != nullptr && a.target->kind == K::BuiltIn && a.target->builtin != nullptr &&
                           e_.types().builtin_metrics(a.target->builtin->class_name).length < 0;
      return !(dynamic && a.length != b.length);
    }
    case K::Typedef: {
      // TypedefDB.isEquivalent. The settings definitions are the base's, compared by kind here.
      if (b.kind != K::Typedef || a.auto_named != b.auto_named) return false;
      if (!a.auto_named && !equals_ignore_conflict(a.name, b.name)) return false;
      const auto settings_kind = [](const DataType& t) {
        const DataType* base = &t;
        for (int i = 0; base != nullptr && base->kind == K::Typedef && i < 64; ++i) base = base->target.get();
        return base == nullptr ? K::Default : base->kind;
      };
      if ((settings_kind(a) == K::Pointer) != (settings_kind(b) == K::Pointer)) return false;
      if (a.pointer_type != b.pointer_type || a.offset_mask != b.offset_mask || a.component_offset != b.component_offset) return false;
      // The offset shift (0 by default) and the address space (none) too.
      const auto setting = [](const DataType& t, std::string_view name) -> const std::variant<std::int64_t, std::string>* {
        for (const auto& [n, v] : t.settings) {
          if (n == name) return &v;
        }
        return nullptr;
      };
      const auto shift = [&](const DataType& t) {
        const auto* v = setting(t, "offset_shift");
        return v != nullptr && std::holds_alternative<std::int64_t>(*v) ? std::get<std::int64_t>(*v) : 0;
      };
      const auto space = [&](const DataType& t) {
        const auto* v = setting(t, "addr_space_name");
        return v != nullptr && std::holds_alternative<std::string>(*v) ? std::get<std::string>(*v) : std::string();
      };
      if (shift(a) != shift(b) || space(a) != space(b)) return false;
      if (handler) {
        auto c = conflict_whole(*handler, other, existing);
        if (!c) return std::unexpected(c.error());
        if (*c == ConflictResult::UseExisting) return true;
      }
      if (same_type(a.target.get(), b.target.get())) return true;
      return equivalent(a.target, b.target, handler ? std::optional(handler->next()) : std::nullopt);
    }
    case K::Enum: {
      // EnumDB.isEquivalent.
      if (b.kind != K::Enum || !equals_ignore_conflict(a.name, b.name)) return false;
      if (handler) {
        auto c = conflict_whole(*handler, other, existing);
        if (!c) return std::unexpected(c.error());
        if (*c == ConflictResult::UseExisting) return true;
      }
      if (a.length != b.length || a.values.size() != b.values.size()) return false;
      for (std::size_t i = 0; i < a.values.size(); ++i) {
        const auto& x = a.values[i];
        const auto it = std::ranges::find(b.values, x.name, &DataType::EnumValue::name);
        if (b.values[i].name != x.name || it == b.values.end() || it->value != x.value || x.comment.value_or("") != it->comment.value_or("")) return false;
      }
      return true;
    }
    case K::Structure:
    case K::Union: {
      // StructureDB.isEquivalent and UnionDB.isEquivalent.
      if (b.kind != a.kind) return false;
      if (stored && resolving_.contains(*a.program_id)) {
        if (b.universal_id != 0 && b.universal_id == a.universal_id) return true;
        return equals_ignore_conflict(path_of(a), path_of(b));
      }
      // getCachedEquivalence: a known answer, or, for a pair still being compared, the path.
      const auto key = equivalence_key(stored ? *a.program_id : std::int64_t{-1}, b);
      if (stored) {
        if (const auto it = equivalence_.find(key); it != equivalence_.end()) {
          if (it->second) return *it->second;
          return b.universal_id == e_.manager_id() || equals_ignore_conflict(path_of(a), path_of(b));
        }
        equivalence_.emplace(key, std::nullopt);
        kept_.push_back(other);
      }
      bool result = false;
      const auto done = [&](bool r) -> Result<bool> {
        if (stored) equivalence_[key] = r;
        return r;
      };
      if (handler) {
        auto c = conflict_whole(*handler, other, existing);
        if (!c) return std::unexpected(c.error());
        if (*c == ConflictResult::UseExisting) return done(true);
      }
      if (a.packing != b.packing || a.min_alignment != b.min_alignment) return done(false);
      if (a.kind == K::Structure && a.packing < 0 && (a.empty ? 0 : a.length) != (b.empty ? 0 : b.length)) return done(false);
      if (a.components.size() != b.components.size()) return done(false);
      // Cached only once it's known (the finally block): a comparison it leads back to works it out again.
      const std::optional<Handler> nested = handler ? std::optional(handler->next()) : std::nullopt;
      for (std::size_t i = 0; i < a.components.size(); ++i) {
        auto same = equivalent_component(a, a.components[i], b.components[i], nested);
        if (!same) return std::unexpected(same.error());
        if (!*same) return done(false);
      }
      result = true;
      return done(result);
    }
    case K::Function: {
      // FunctionDefinitionDB.isEquivalent, then isEquivalentSignature.
      if (b.kind != K::Function) return false;
      if (stored && resolving_.contains(*a.program_id)) {
        if (b.universal_id != 0 && b.universal_id == a.universal_id) return true;
        return equals_ignore_conflict(path_of(a), path_of(b));
      }
      const auto key = equivalence_key(stored ? *a.program_id : std::int64_t{-1}, b);
      if (stored) {
        if (const auto it = equivalence_.find(key); it != equivalence_.end()) {
          if (it->second) return *it->second;
          return b.universal_id == e_.manager_id() || equals_ignore_conflict(path_of(a), path_of(b));
        }
        equivalence_.emplace(key, std::nullopt);
        kept_.push_back(other);
      }
      const auto done = [&](bool r) -> Result<bool> {
        if (stored) equivalence_[key] = r;
        return r;
      };
      if (handler) {
        auto c = conflict_whole(*handler, other, existing);
        if (!c) return std::unexpected(c.error());
        if (*c == ConflictResult::UseExisting) return done(true);
      }
      const std::optional<Handler> nested = handler ? std::optional(handler->next()) : std::nullopt;
      if (!equals_ignore_conflict(b.name, a.name) || a.description != b.description || a.convention != b.convention || a.varargs != b.varargs ||
          a.noreturn != b.noreturn) {
        return done(false);
      }
      // isSameOrEquivalentDataType of the returns.
      const DataTypePtr undefined = std::make_shared<DataType>();
      const DataTypePtr& ra = a.target != nullptr ? a.target : undefined;
      const DataTypePtr& rb = b.target != nullptr ? b.target : undefined;
      if (!same_type(ra.get(), rb.get())) {
        auto same = rb->program_id ? equivalent(rb, ra, std::nullopt) : equivalent(ra, rb, std::nullopt);
        if (!same) return std::unexpected(same.error());
        if (!*same) return done(false);
      }
      if (a.parameters.size() != b.parameters.size()) return done(false);
      for (std::size_t i = 0; i < a.parameters.size(); ++i) {
        auto same = equivalent_parameter(a.parameters[i], b.parameters[i], i, nested);
        if (!same) return std::unexpected(same.error());
        if (!*same) return done(false);
      }
      return done(true);
    }
  }
  return false;
}

Result<ConflictResult> Resolver::conflict(Handler handler, const DataTypePtr& added, const DataTypePtr& existing) {
  // GERYON_TRACE_RESOLVE: each resolveConflict, as a logging handler would see it in Java.
  static const bool trace = std::getenv("GERYON_TRACE_RESOLVE") != nullptr;
  auto answer = decide_conflict(handler, added, existing);
  if (trace && added && existing && answer) {
    static constexpr const char* kNames[] = {"RENAME_AND_ADD", "USE_EXISTING", "REPLACE_EXISTING"};
    std::fprintf(stderr, "conflict %s vs %s handler %d -> %s\n", path_of(*added).c_str(), path_of(*existing).c_str(), handler.subsequent ? 1 : 0,
                 kNames[static_cast<int>(*answer)]);
  }
  return answer;
}

Result<ConflictResult> Resolver::conflict_whole(Handler handler, const DataTypePtr& added, const DataTypePtr& existing) {
  // The DWARF handler compares what the types hold, as Java's DB objects hold all of it; a view
  // with shallow members (isEquivalent's) hasn't read its members' members, and an unread
  // structure would pass for an empty one.
  if (handler.kind != ConflictHandler::Dwarf) return conflict(handler, added, existing);
  const auto whole = [&](const DataTypePtr& t) -> Result<DataTypePtr> {
    if (t == nullptr || !t->program_id || *t->program_id == kDefaultId || *t->program_id == kBadId) return t;
    auto v = view(*t->program_id);
    if (!v) return v;
    return *v != nullptr ? *v : t;
  };
  auto a = whole(added);
  if (!a) return std::unexpected(a.error());
  auto e = whole(existing);
  if (!e) return std::unexpected(e.error());
  return conflict(handler, *a, *e);
}

Result<ConflictResult> Resolver::decide_conflict(Handler handler, const DataTypePtr& added, const DataTypePtr& existing) {
  switch (handler.kind) {
    case ConflictHandler::Default: return ConflictResult::RenameAndAdd;
    case ConflictHandler::Replace: return ConflictResult::ReplaceExisting;
    case ConflictHandler::Keep: return ConflictResult::UseExisting;
    case ConflictHandler::ReplaceEmptyStructs: {
      if (added == nullptr || existing == nullptr || added->kind != existing->kind || !added->is_composite()) return ConflictResult::RenameAndAdd;
      if (added->not_yet_defined) return ConflictResult::UseExisting;
      if (existing->not_yet_defined) return ConflictResult::ReplaceExisting;
      return ConflictResult::RenameAndAdd;
    }
    case ConflictHandler::Dwarf: {
      if (added == nullptr || existing == nullptr) return ConflictResult::RenameAndAdd;
      DwarfVisited visited;
      return dwarf_strict(added, existing, visited);
    }
  }
  return ConflictResult::RenameAndAdd;
}

// --- resolve ---------------------------------------------------------------------------------------

Result<std::int64_t> Resolver::resolve(const DataTypePtr& type, std::optional<Handler> handler) {
  if (type == nullptr) return kNullId;
  // DEFAULT, and BadDataType's view (a component whose type was deleted), each themselves.
  if (type->kind == DataType::Kind::Default) return type->program_id == kBadId ? kBadId : kDefaultId;
  if (type->program_id) {
    // contains(dataType); a DB object deleted since is no longer the manager's, and resolves as
    // one from outside it does.
    if (DataTypePtr gone = deleted_type(*type->program_id)) return resolve(gone, handler);
    return *type->program_id;
  }
  if (type->kind == DataType::Kind::BitField) return resolve_bitfield(type);
  const std::optional<Handler> original = current_;
  current_ = handler ? *handler : current_ ? dependency() : Handler{};
  auto id = [&]() -> Result<std::int64_t> {
    if (const auto it = resolved_.find(type.get()); it != resolved_.end()) return it->second;
    auto made = resolve_now(type);
    if (!made) return made;
    resolved_[type.get()] = *made;
    kept_.push_back(type);
    // setCachedEquivalence.
    equivalence_[equivalence_key(*made, *type)] = true;
    return made;
  }();
  current_ = original;
  return id;
}

Result<std::int64_t> Resolver::resolve_now(const DataTypePtr& type) {
  const std::optional<SourceArchive>& source = type->source;
  if (type->kind == DataType::Kind::BuiltIn) return resolve_builtin(type);
  if (source && source->kind == ArchiveKind::BuiltIn) return resolve_builtin(type);
  if (!source || type->universal_id == 0) return resolve_no_source(type);
  const std::int64_t mine = e_.manager_id();
  if (source->id != mine && source->kind != ArchiveKind::File && source->kind != ArchiveKind::Project) return resolve_no_source(type);
  return resolve_with_source(type);
}

Result<std::int64_t> Resolver::resolve_builtin(const DataTypePtr& type) {
  if (type->kind == DataType::Kind::Pointer) return resolve_no_source(type);
  if (auto r = e_.index_types(); !r) return std::unexpected(r.error());
  // getDataType(category, name): a built-in of that name, or anything else so named there.
  auto category = category_of(type->category);
  if (!category) return category;
  const std::string name = java_name(type.get());
  std::optional<std::int64_t> existing;
  if (*category == kRootCategory) {
    if (const auto it = e_.type_index_->builtins.find(name); it != e_.type_index_->builtins.end()) existing = it->second;
  }
  if (!existing) {
    if (const auto it = e_.type_index_->named.find({*category, name}); it != e_.type_index_->named.end()) existing = it->second;
  }
  if (existing) {
    auto v = view(*existing);
    if (!v) return std::unexpected(v.error());
    auto same = equivalent(*v, type, std::nullopt);
    if (!same) return std::unexpected(same.error());
    if (*same) return *existing;
    // The other type takes a .conflict name, the built-in its own.
    auto renamed = unused_conflict_name(**v, *category);
    if (!renamed) return std::unexpected(renamed.error());
    if (auto r = e_.rename_type(*existing, *renamed); !r) return std::unexpected(r.error());
    changed(*existing);
  }
  return create(type, name, builtin_source());
}

Result<std::int64_t> Resolver::resolve_bitfield(const DataTypePtr& type) {
  // resolveBitFieldDataType: the base resolved, the bit-field kept in its storage.
  auto base = resolve(type->target, current_);
  if (!base) return base;
  const int base_length = e_.type_length(TypeSpec::stored(*base));
  int bit_offset = type->bit_offset;
  const int storage_bits = 8 * type->storage_size;
  if (bit_offset + type->bit_size > storage_bits) {
    const int effective = std::min(type->bit_size, 8 * base_length);
    bit_offset = e_.types().organization().big_endian ? 8 * base_length - effective : 0;
  }
  const int bits = std::min(type->bit_size, 8 * base_length);
  return bitfield_id(*base, type->bit_size, bits, bit_offset);
}

Result<std::vector<std::int64_t>> Resolver::same_location(const DataTypePtr& type) {
  // findDataTypesSameLocation.
  std::vector<std::int64_t> out;
  if (auto r = e_.index_types(); !r) return std::unexpected(r.error());
  const Editor::TypeIndex& index = *e_.type_index_;
  std::int64_t category = kRootCategory;
  for (const std::string& part : category_of_type(*type)) {
    const auto it = index.categories.find({category, part});
    if (it == index.categories.end()) return out;
    category = it->second;
  }
  // getDataTypesByBaseName: the base name's type, then its .conflicts (a HashMap's order).
  const auto by_base_name = [&](const std::string& name) {
    std::vector<std::int64_t> found;
    const std::string base(program::without_conflict(name));
    if (const auto it = index.named.find({category, base}); it != index.named.end()) found.push_back(it->second);
    if (const auto it = index.conflicts.find({category, base}); it != index.conflicts.end()) {
      std::vector<std::int32_t> hashes;
      for (const auto& [n, id] : it->second) hashes.push_back(java_hash(n));
      for (const std::size_t i : program::java_hash_set_order(hashes)) found.push_back(it->second[i].second);
    }
    return found;
  };
  if (!is_pointer_or_array(*type)) return by_base_name(java_name(type.get()));
  // A pointer or array: the same decorations on each type of its base's name.
  auto existing = find_decorated(type, std::nullopt);
  if (!existing) return std::unexpected(existing.error());
  const DataType* base = base_of(*type);
  if (base == nullptr || base->kind == DataType::Kind::BuiltIn || (base->source && base->source->kind == ArchiveKind::BuiltIn) ||
      base->kind == DataType::Kind::Default) {
    if (*existing) out.push_back(**existing);
    return out;
  }
  for (const std::int64_t candidate : by_base_name(base->name)) {
    auto found = find_decorated(type, candidate);
    if (!found) return std::unexpected(found.error());
    if (*found) out.push_back(**found);
  }
  return out;
}

Result<std::optional<std::int64_t>> Resolver::find_decorated(const DataTypePtr& type, std::optional<std::int64_t> base) {
  // A pointer's or array's stored counterpart by name: its base (the type of that name, or the one
  // given), then each pointer and array around it, as the index has them.
  if (auto r = e_.index_types(); !r) return std::unexpected(r.error());
  const Editor::TypeIndex& index = *e_.type_index_;
  std::vector<const DataType*> layers;
  const DataType* at = type.get();
  for (int depth = 0; at != nullptr && is_pointer_or_array(*at) && depth < 64; ++depth) {
    layers.push_back(at);
    at = at->target.get();
  }
  std::int64_t id = kNullId;
  // Where each layer is looked for: its base's category, as a new pointer or array is in its
  // target's (the root for none and for the default type).
  std::int64_t category = kRootCategory;
  if (base) {
    id = *base;
    category = e_.type_category(TypeSpec::stored(id));
  } else if (at == nullptr) {
    id = kNullId;
  } else if (at->kind == DataType::Kind::Default) {
    id = kDefaultId;
  } else {
    for (const std::string& part : at->category) {
      const auto it = index.categories.find({category, part});
      if (it == index.categories.end()) return std::optional<std::int64_t>{};
      category = it->second;
    }
    const std::string name = java_name(at);
    if (at->kind == DataType::Kind::BuiltIn && category == kRootCategory) {
      const auto it = index.builtins.find(name);
      if (it == index.builtins.end()) return std::optional<std::int64_t>{};
      id = it->second;
    } else {
      const auto it = index.named.find({category, name});
      if (it == index.named.end()) return std::optional<std::int64_t>{};
      id = it->second;
    }
  }
  // A stored layer is in its own category, and a new one around it in that one's
  // (category_of_type); the rest in the base's.
  const auto layer_category = [&](const DataType& l) -> std::optional<std::int64_t> {
    const DataType* x = &l;
    for (int depth = 0; x != nullptr && is_pointer_or_array(*x) && depth < 64; ++depth) {
      if (x->own_category) {
        std::int64_t c = kRootCategory;
        for (const std::string& part : x->category) {
          const auto it = index.categories.find({c, part});
          if (it == index.categories.end()) return std::nullopt;
          c = it->second;
        }
        return c;
      }
      x = x->target.get();
    }
    return category;
  };
  for (auto layer = layers.rbegin(); layer != layers.rend(); ++layer) {
    const DataType& l = **layer;
    const std::optional<std::int64_t> at_category = layer_category(l);
    if (!at_category) return std::optional<std::int64_t>{};
    if (l.kind == DataType::Kind::Pointer) {
      const auto it = index.pointers.find({id, l.length > 0 ? l.length : -1, *at_category});
      if (it == index.pointers.end()) return std::optional<std::int64_t>{};
      id = it->second;
    } else {
      const auto it = index.arrays.find({id, l.count, l.length, *at_category});
      if (it == index.arrays.end()) return std::optional<std::int64_t>{};
      id = it->second;
    }
  }
  return std::optional<std::int64_t>{id};
}

Result<std::optional<std::int64_t>> Resolver::find_equivalent_same_location(const DataTypePtr& type) {
  // findEquivalentDataTypeSameLocation: the type of its name, then the others of its base name.
  auto existing = by_name(type);
  if (!existing) return existing;
  if (*existing) {
    auto v = view(**existing);
    if (!v) return std::unexpected(v.error());
    auto same = equivalent(*v, type, current_);
    if (!same) return std::unexpected(same.error());
    if (*same) return existing;
  }
  auto related = same_location(type);
  if (!related) return std::unexpected(related.error());
  for (const std::int64_t candidate : *related) {
    if (*existing && candidate == **existing) continue;
    auto v = view(candidate);
    if (!v) return std::unexpected(v.error());
    auto same = equivalent(*v, type, current_);
    if (!same) return std::unexpected(same.error());
    if (*same) return std::optional<std::int64_t>{candidate};
  }
  return std::optional<std::int64_t>{};
}

Result<std::optional<std::int64_t>> Resolver::by_name(const DataTypePtr& type) {
  // getDataType(categoryPath, name), with no category made.
  if (is_pointer_or_array(*type)) return find_decorated(type, std::nullopt);
  if (auto r = e_.index_types(); !r) return std::unexpected(r.error());
  const Editor::TypeIndex& index = *e_.type_index_;
  std::int64_t category = kRootCategory;
  for (const std::string& part : type->category) {
    const auto it = index.categories.find({category, part});
    if (it == index.categories.end()) return std::optional<std::int64_t>{};
    category = it->second;
  }
  const std::string name = java_name(type.get());
  if (category == kRootCategory) {
    if (const auto it = index.builtins.find(name); it != index.builtins.end()) return std::optional<std::int64_t>{it->second};
  }
  if (const auto it = index.named.find({category, name}); it != index.named.end()) return std::optional<std::int64_t>{it->second};
  return std::optional<std::int64_t>{};
}

Result<std::optional<std::int64_t>> Resolver::find_same_location(const DataTypePtr& type) {
  // findDataTypeSameLocation: the type of its name if it's of the same kind, else the first of
  // those with its base name that is, else the type of its name or the first of them.
  auto existing = by_name(type);
  if (!existing) return existing;
  if (*existing) {
    auto v = view(**existing);
    if (!v) return std::unexpected(v.error());
    if (same_kind(type.get(), v->get())) return existing;
  }
  auto related = same_location(type);
  if (!related) return std::unexpected(related.error());
  std::optional<std::int64_t> first = *existing;
  for (const std::int64_t candidate : *related) {
    if (!first) first = candidate;
    auto v = view(candidate);
    if (!v) return std::unexpected(v.error());
    if (same_kind(type.get(), v->get())) return std::optional<std::int64_t>{candidate};
  }
  return first;
}

Result<std::int64_t> Resolver::resolve_no_source(const DataTypePtr& type) {
  auto existing = find_equivalent_same_location(type);
  if (!existing) return std::unexpected(existing.error());
  if (*existing) return **existing;
  return resolve_no_equivalent(type, std::nullopt);
}

Result<std::optional<std::int64_t>> Resolver::find_with_source(const SourceArchive& source, std::int64_t universal) {
  // getDataType(sourceArchive, universalID), through IdsToDataTypeMap: what was found before
  // stays found, else the records are searched (findDataTypeForIDs: typedefs, composites, function
  // definitions, enums) and what's found kept.
  const std::int64_t mine = e_.manager_id();
  const std::int64_t archive_value = source.id == mine ? kLocalArchive : source.id;
  const auto key = std::pair{archive_value, universal};
  if (const auto it = e_.ids_to_types_.find(key); it != e_.ids_to_types_.end()) return std::optional<std::int64_t>{it->second};
  struct Table {
    std::string_view name;
    int uid, archive;
  };
  for (const Table& t : {Table{kTypedefs, 5, 4}, Table{kComposites, 8, 7}, Table{kFunctionDefs, 7, 6}, Table{kEnums, 5, 4}}) {
    if (e_.writer_->find_table(t.name) == nullptr) continue;
    auto keys = e_.writer_->keys_where(t.name, t.uid, long_value(universal));
    if (!keys) return std::unexpected(keys.error());
    for (const db::Value& k : *keys) {
      auto r = e_.writer_->get(t.name, k);
      if (!r) return std::unexpected(r.error());
      if (*r && (**r).values.at(static_cast<std::size_t>(t.archive)).integer == archive_value) {
        e_.ids_to_types_[key] = k.integer;
        return std::optional<std::int64_t>{k.integer};
      }
    }
  }
  return std::optional<std::int64_t>{};
}

Result<std::int64_t> Resolver::resolve_with_source(const DataTypePtr& type) {
  const SourceArchive& source = *type->source;
  auto existing = find_with_source(source, type->universal_id);
  if (!existing) return std::unexpected(existing.error());
  if (*existing) {
    auto v = view(**existing);
    if (!v) return std::unexpected(v.error());
    auto same = equivalent(*v, type, current_);
    if (!same) return std::unexpected(same.error());
    if (!*same && current_->should_update()) {
      if (auto r = replace_with(**existing, type); !r) return std::unexpected(r.error());
      if (auto r = e_.set_type_times(**existing, type->last_change, std::nullopt); !r) return std::unexpected(r.error());
      changed(**existing);
    }
    return **existing;
  }
  if (source.id == e_.manager_id()) return create_conflict(type, source);
  auto equivalent_one = find_equivalent_same_location(type);
  if (!equivalent_one) return std::unexpected(equivalent_one.error());
  if (*equivalent_one) {
    auto v = view(**equivalent_one);
    if (!v) return std::unexpected(v.error());
    if ((*v)->source && (*v)->source->id == e_.manager_id()) {
      // replaceEquivalentLocalWithSourceDataType.
      if (auto r = resolve_source_archive(source); !r) return std::unexpected(r.error());
      if (auto r = e_.set_type_source(**equivalent_one, source.id, type->universal_id); !r) return std::unexpected(r.error());
      if (auto r = replace_with(**equivalent_one, type); !r) return std::unexpected(r.error());
      if (auto r = e_.set_type_times(**equivalent_one, type->last_change, type->last_change); !r) return std::unexpected(r.error());
      changed(**equivalent_one);
    }
    return **equivalent_one;
  }
  return resolve_no_equivalent(type, source);
}

Result<std::int64_t> Resolver::resolve_no_equivalent(const DataTypePtr& type, std::optional<SourceArchive> source) {
  if (source && source->kind == ArchiveKind::Program) source.reset();  // a program isn't kept as a source
  auto existing = find_same_location(type);
  if (!existing) return std::unexpected(existing.error());
  auto category = category_of(category_of_type(*type));
  if (!category) return category;
  if (!*existing) {
    std::string name = java_name(type.get());
    auto taken = by_name(type);
    if (!taken) return std::unexpected(taken.error());
    if (*taken) {
      auto unused = unused_conflict_name(*type, *category);
      if (!unused) return std::unexpected(unused.error());
      name = *unused;
    }
    return create(type, name, source);
  }
  auto v = view(**existing);
  if (!v) return std::unexpected(v.error());
  auto decided = conflict(*current_, type, *v);
  if (!decided) return std::unexpected(decided.error());
  switch (*decided) {
    case ConflictResult::ReplaceExisting: {
      auto updated = update_existing(**existing, type, source);
      if (!updated) {
        // DataTypeDependencyException (checkAncestry): the new type holds the one it would replace,
        // so it's added as a .conflict instead (the fallthrough to RENAME_AND_ADD).
        const std::string& m = updated.error().message;
        if (m.starts_with("Data type ") && m.ends_with(" within it.")) return create_conflict(type, source);
        return std::unexpected(updated.error());
      }
      if (*updated) return **existing;
      auto renamed = unused_conflict_name(**v, *category);
      if (!renamed) return std::unexpected(renamed.error());
      if (auto r = e_.rename_type(**existing, *renamed); !r) return std::unexpected(r.error());
      changed(**existing);
      auto made = create(type, java_name(type.get()), source);
      if (!made) return made;
      if (auto r = replace(**existing, *made); !r) return std::unexpected(r.error());
      return made;
    }
    case ConflictResult::RenameAndAdd: return create_conflict(type, source);
    case ConflictResult::UseExisting: return **existing;
  }
  return **existing;
}

Result<std::int64_t> Resolver::create_conflict(const DataTypePtr& type, std::optional<SourceArchive> source) {
  auto category = category_of(category_of_type(*type));
  if (!category) return category;
  auto name = unused_conflict_name(*type, *category);
  if (!name) return std::unexpected(name.error());
  auto made = create(type, *name, source);
  if (!made) return made;
  if (!is_pointer_or_array(*type)) conflicts_.push_back(*made);
  return made;
}

Result<MoveDecision> Resolver::decide_move(std::int64_t id, std::int64_t category, Handler handler) {
  if (auto r = e_.index_types(); !r) return std::unexpected(r.error());
  auto moved = view(id);
  if (!moved) return std::unexpected(moved.error());
  if (*moved == nullptr) return fail(Errc::NotFound, "no data type " + std::to_string(id));
  const auto it = e_.type_index_->named.find({category, java_name(moved->get())});
  if (it == e_.type_index_->named.end()) return MoveDecision{};
  if (it->second == id) return MoveDecision{MoveDecision::What::Nothing, id, {}};
  auto existing = view(it->second);
  if (!existing) return std::unexpected(existing.error());
  auto result = conflict(handler, *moved, *existing);
  if (!result) return std::unexpected(result.error());
  switch (*result) {
    case ConflictResult::ReplaceExisting: return MoveDecision{MoveDecision::What::Replace, it->second, {}};
    case ConflictResult::UseExisting: return MoveDecision{MoveDecision::What::UseExisting, it->second, {}};
    case ConflictResult::RenameAndAdd: break;
  }
  auto name = unused_conflict_name(**moved, category);
  if (!name) return std::unexpected(name.error());
  return MoveDecision{MoveDecision::What::Rename, it->second, *name};
}

Result<DataTypePtr> Resolver::copy_of(std::int64_t id) {
  auto stored = view(id);
  if (!stored) return stored;
  if (*stored == nullptr) return fail(Errc::NotFound, "no data type " + std::to_string(id));
  auto copy = std::make_shared<DataType>(**stored);
  copy->program_id.reset();
  copy->managed = false;
  switch (copy->kind) {
    case DataType::Kind::Structure:
    case DataType::Kind::Union:
    case DataType::Kind::Enum:
    case DataType::Kind::Typedef:
    case DataType::Kind::Function:
      // new StructureDataType(path, name, …, dtm) and its like: DataTypeImpl's identity.
      copy->universal_id = new_universal_id();
      copy->source.reset();
      copy->last_change = now_ms();
      copy->last_change_in_source = copy->last_change;
      break;
    default: break;
  }
  return copy;
}

Result<std::string> Resolver::unused_conflict_name(const DataType& type, std::int64_t category) {
  // getUnusedConflictName: pointers, arrays and built-ins keep theirs.
  if (is_pointer_or_array(type) || type.kind == DataType::Kind::BuiltIn) return java_name(&type);
  if (auto r = e_.index_types(); !r) return std::unexpected(r.error());
  const std::string base(program::without_conflict(java_name(&type)));
  const auto taken = [&](const std::string& name) {
    if (category == kRootCategory && e_.type_index_->builtins.contains(name)) return true;
    return e_.type_index_->named.contains({category, name});
  };
  std::string test = base;
  for (int count = 0; taken(test); ++count) test = base + ".conflict" + (count > 0 ? std::to_string(count) : std::string());
  return test;
}

Result<void> Resolver::resolve_source_archive(const SourceArchive& source) {
  // resolveSourceArchive: a record for an archive the program doesn't know yet.
  if (source.id == e_.manager_id() || source.id == kBuiltinArchive || source.id == kLocalArchive) return {};
  if (e_.writer_->find_table(kArchives) == nullptr) return fail(Errc::Unsupported, "the program has no Data Type Archive IDs table");
  auto known = e_.writer_->get(kArchives, long_value(source.id));
  if (!known) return std::unexpected(known.error());
  if (*known) return {};
  Record r;
  r.key = long_value(source.id);
  // SourceArchiveAdapterV0.createRecord: its domain file id, name, type, sync time; not dirty.
  r.values = {text_or_null(source.domain_file_id), string_value(source.name), byte_value(static_cast<int>(source.kind)), long_value(source.last_sync),
              boolean_value(false)};
  return e_.writer_->put(kArchives, r);
}

// --- What resolve makes ------------------------------------------------------------------------------

Result<std::int64_t> Resolver::create(const DataTypePtr& type, std::string name, std::optional<SourceArchive> source) {
  // createDataType.
  if (source) {
    if (auto r = resolve_source_archive(*source); !r) return std::unexpected(r.error());
  }
  auto category = category_of(category_of_type(*type));
  if (!category) return category;
  std::int64_t universal = type->universal_id;
  std::int64_t archive = kLocalArchive;
  if (!source) {
    universal = new_universal_id();
  } else if (source->id != e_.manager_id()) {
    archive = source->id;
  }
  switch (type->kind) {
    case DataType::Kind::Array: return create_array(type, *category);
    case DataType::Kind::Pointer: return create_pointer(type, *category);
    case DataType::Kind::BuiltIn: return create_builtin(type, *category);
    case DataType::Kind::Structure:
    case DataType::Kind::Union: return create_composite(type, name, *category, archive, universal);
    case DataType::Kind::Typedef: return create_typedef(type, std::move(name), *category, archive, universal);
    case DataType::Kind::Enum: return create_enum(type, name, *category, archive, universal);
    case DataType::Kind::Function: return create_function(type, name, *category, archive, universal);
    default: break;
  }
  return fail(Errc::Unsupported, "Unknown data Type:" + name);
}

Result<std::int64_t> Resolver::create_builtin(const DataTypePtr& type, std::int64_t category) {
  if (type->builtin == nullptr) return fail(Errc::Unsupported, "a built-in the profile doesn't know: " + type->name);
  auto key = e_.writer_->next_key(kBuiltins);
  if (!key) return key;
  Record r;
  r.key = long_value(type_key(TypeKind::Builtin, std::max<std::int64_t>(*key, 100)));
  r.values = {string_value(type->builtin->name), string_value(type->builtin->class_name), long_value(category)};
  if (auto w = e_.writer_->put(kBuiltins, r); !w) return std::unexpected(w.error());
  e_.type_index_->builtins.emplace(std::string(type->builtin->name), r.key.integer);
  const auto metrics = e_.types().builtin_metrics(type->builtin->class_name);
  e_.new_types_[r.key.integer] = {metrics.length, category, type->builtin, metrics.alignment, metrics.aligned_length};
  return r.key.integer;
}

Result<std::int64_t> Resolver::create_pointer(const DataTypePtr& type, std::int64_t category) {
  std::int64_t target = kNullId;
  if (type->target != nullptr) {
    auto id = resolve(type->target, current_);
    if (!id) return id;
    target = *id;
  }
  auto key = e_.writer_->next_key(kPointers);
  if (!key) return key;
  const int length = type->length > 0 ? type->length : -1;
  Record r;
  r.key = long_value(type_key(TypeKind::Pointer, *key));
  r.values = {long_value(target), long_value(category), byte_value(length)};
  if (auto w = e_.writer_->put(kPointers, r); !w) return std::unexpected(w.error());
  e_.type_index_->pointers[std::tuple{target, length, category}] = r.key.integer;  // the newest of its name is the one found
  const int size = length > 0 ? length : e_.types().organization().pointer_size;
  e_.new_types_[r.key.integer] = {size, category, nullptr, e_.types().pointer_alignment(size)};
  if (auto w = e_.parent_child(r.key.integer, target, false); !w) return std::unexpected(w.error());
  return r.key.integer;
}

Result<std::int64_t> Resolver::create_array(const DataTypePtr& type, std::int64_t category) {
  auto element = resolve(type->target, current_);
  if (!element) return element;
  const int element_size = e_.type_length(TypeSpec::stored(*element));
  const bool dynamic = element_size < 0;  // a Dynamic type has no length of its own
  const int element_length = dynamic ? type->length : -1;
  // new ArrayDataType's checks.
  if (dynamic && element_length <= 0) return fail(Errc::InvalidArgument, "Data type must have a valid length");
  auto key = e_.writer_->next_key(kArrays);
  if (!key) return key;
  Record r;
  r.key = long_value(type_key(TypeKind::Array, *key));
  r.values = {long_value(*element), int_value(type->count), int_value(element_length), long_value(category)};
  if (auto w = e_.writer_->put(kArrays, r); !w) return std::unexpected(w.error());
  e_.type_index_->arrays[std::tuple{*element, type->count, element_length, category}] = r.key.integer;
  // ArrayDB.getLength: Java's int product, which wraps (Go's [268435456]uintptr is -2^31 long).
  const int length = type->count == 0 ? 1 : java_int::mul(type->count, dynamic ? element_length : e_.id_aligned_length(*element));
  e_.new_types_[r.key.integer] = {length, category, nullptr, length < 0 ? 1 : e_.id_alignment(*element)};  // DataTypeDB.getAlignment
  if (auto w = e_.parent_child(r.key.integer, *element, true); !w) return std::unexpected(w.error());
  if (auto w = e_.parent_child(r.key.integer, *element, false); !w) return std::unexpected(w.error());
  return r.key.integer;
}

Result<std::int64_t> Resolver::create_typedef(const DataTypePtr& type, std::string name, std::int64_t category, std::int64_t archive, std::int64_t universal) {
  if (name.empty()) return fail(Errc::InvalidArgument, "Data type must have a valid name");
  auto base = resolve(type->target != nullptr ? type->target : std::make_shared<DataType>(), dependency());
  if (!base) return base;
  if (type->auto_named) {
    category = e_.type_category(TypeSpec::stored(*base));  // the base's category, forced
  } else if (e_.type_index_->named.contains({category, name}) || (category == kRootCategory && e_.type_index_->builtins.contains(name))) {
    auto unused = unused_conflict_name(*type, category);
    if (!unused) return std::unexpected(unused.error());
    name = *unused;
  }
  auto key = e_.writer_->next_key(kTypedefs);
  if (!key) return key;
  const std::int64_t when = type->last_change;  // its own, as getLastChangeTime gives it (an archive's may be 0)
  Record r;
  r.key = long_value(type_key(TypeKind::Typedef, *key));
  r.values = {long_value(*base), short_value(type->auto_named ? 1 : 0), string_value(name), long_value(category), long_value(archive), long_value(universal),
              long_value(when), long_value(when)};
  if (auto w = e_.writer_->put(kTypedefs, r); !w) return std::unexpected(w.error());
  // copyTypeDefSettings: each of the base's typedef settings the type has, in their order.
  if (!type->settings.empty()) {
    for (const std::string& n : e_.typedef_setting_names(r.key.integer)) {
      const auto it = std::ranges::find(type->settings, n, &std::pair<std::string, std::variant<std::int64_t, std::string>>::first);
      if (it == type->settings.end()) continue;
      Result<bool> w = std::holds_alternative<std::string>(it->second)
                           ? e_.update_setting(kSettings, kSettingNames, r.key.integer, n, std::get<std::string>(it->second), -1)
                           : e_.update_setting(kSettings, kSettingNames, r.key.integer, n, std::nullopt, std::get<std::int64_t>(it->second));
      if (!w) return std::unexpected(w.error());
    }
  } else if (type->pointer_type != 0) {
    if (auto w = e_.put_setting(kSettings, kSettingNames, r.key.integer, "ptr_type", type->pointer_type); !w) return std::unexpected(w.error());
  }
  if (type->offset_mask != -1) {
    if (auto w = e_.put_setting(kSettings, kSettingNames, r.key.integer, "offset_mask", type->offset_mask); !w) return std::unexpected(w.error());
  }
  if (type->component_offset != 0) {
    if (auto w = e_.put_setting(kSettings, kSettingNames, r.key.integer, "component_offset", type->component_offset); !w) return std::unexpected(w.error());
  }
  if (auto w = e_.parent_child(r.key.integer, *base, false); !w) return std::unexpected(w.error());
  e_.index_name(category, name, r.key.integer);
  e_.new_types_[r.key.integer] = {e_.type_length(TypeSpec::stored(*base)), category, nullptr, *base == 0 ? 1 : e_.id_alignment(*base)};
  return r.key.integer;
}

Result<std::int64_t> Resolver::create_enum(const DataTypePtr& type, const std::string& name, std::int64_t category, std::int64_t archive, std::int64_t universal) {
  if (name.empty()) return fail(Errc::InvalidArgument, "Data type must have a valid name");
  auto key = e_.writer_->next_key(kEnums);
  if (!key) return key;
  const std::int64_t when = type->last_change;  // its own, as getLastChangeTime gives it (an archive's may be 0)
  Record r;
  r.key = long_value(type_key(TypeKind::Enum, *key));
  r.values = {string_value(name), text_or_null(type->description), long_value(category), byte_value(type->length), long_value(archive), long_value(universal),
              long_value(when), long_value(when)};
  if (auto w = e_.writer_->put(kEnums, r); !w) return std::unexpected(w.error());
  for (const DataType::EnumValue& v : type->values) {
    auto row = e_.writer_->next_key(kEnumValues);
    if (!row) return std::unexpected(row.error());
    Record value;
    value.key = long_value(*row);
    // getComment gives "" for none, which createEnum stores as it is.
    value.values = {string_value(v.name), long_value(v.value), long_value(r.key.integer), string_value(v.comment.value_or(""))};
    if (auto w = e_.writer_->put(kEnumValues, value); !w) return std::unexpected(w.error());
  }
  e_.index_name(category, name, r.key.integer);
  e_.new_types_[r.key.integer] = {type->length, category, nullptr, e_.types().size_alignment(type->length)};
  return r.key.integer;
}

Result<std::int64_t> Resolver::create_composite(const DataTypePtr& type, const std::string& name, std::int64_t category, std::int64_t archive,
                                                std::int64_t universal) {
  if (name.empty()) return fail(Errc::InvalidArgument, "Data type must have a valid name");
  const bool is_union = type->kind == DataType::Kind::Union;
  auto key = e_.writer_->next_key(kComposites);
  if (!key) return key;
  const int length = is_union || type->zero_length() || type->packing >= 0 ? 0 : type->length;
  const std::int64_t when = type->last_change;  // its own, as getLastChangeTime gives it (an archive's may be 0)
  Record r;
  r.key = long_value(type_key(TypeKind::Composite, *key));
  // createStructure passes the description, createUnion none.
  r.values = {string_value(name), is_union ? null_of(FieldKind::String) : text_or_null(type->description), boolean_value(is_union), long_value(category),
              int_value(length), int_value(-1), int_value(0), long_value(archive), long_value(universal), long_value(when), long_value(when),
              int_value(type->packing), int_value(type->min_alignment)};
  if (auto w = e_.writer_->put(kComposites, r); !w) return std::unexpected(w.error());
  e_.index_name(category, name, r.key.integer);
  e_.new_types_[r.key.integer] = {std::max(length, 1), category, nullptr, 1};
  if (auto done = replace_composite(r.key.integer, type, false); !done) return std::unexpected(done.error());
  // doReplaceWith may have moved the last change time; it goes back to the definition's.
  if (auto t = e_.set_type_times(r.key.integer, when, std::nullopt); !t) return std::unexpected(t.error());
  changed(r.key.integer);
  return r.key.integer;
}

int Resolver::union_bitfield_allocation(std::int64_t bitfield, int packing) {
  // UnionDB.getBitFieldAllocation: its base's size in MSVC's way; else none for one of no bits,
  // its base's size, or (past an explicit packing) the least common multiple of its storage and
  // the packing.
  const compat::DataOrganization& org = e_.types().organization();
  const auto v = static_cast<std::uint64_t>(bitfield);
  const int declared = static_cast<int>(v & 0xff), bit_offset = static_cast<int>((v >> 8) & 0xff);
  int base_size = org.int_size;
  if (auto base = e_.bitfield_base(bitfield); base && *base) base_size = e_.type_length(TypeSpec::stored(**base));
  if (org.bitfield_ms_convention) return base_size;
  const int bits = std::min(declared, 8 * base_size);
  if (bits == 0) return 0;
  int length = base_size;
  if (packing > 0 && length > packing) {
    // getStorageSize: the bytes its bits take from its offset, one more where the id says so.
    const int storage = (bits + bit_offset % 8 + 7) / 8 + (((v >> 16) & 0x10U) != 0 ? 1 : 0);
    length = least_common_multiple(storage, packing);
  }
  return length;
}

int Resolver::union_bitfield_alignment(std::int64_t bitfield) {
  // CompositeAlignmentHelper.getPackedAlignment of a union's bit-field: none for one of no bits
  // (but in MSVC's way), else its base's (BitFieldDataType.getAlignment), int's where it has none.
  const compat::DataOrganization& org = e_.types().organization();
  const auto v = static_cast<std::uint64_t>(bitfield);
  if ((v & 0xff) == 0 && !org.bitfield_ms_convention) return 0;
  if (auto base = e_.bitfield_base(bitfield); base && *base) return e_.id_alignment(**base);
  return e_.types().size_alignment(org.int_size);
}

Result<std::int64_t> Resolver::checked_resolve(std::int64_t owner, const DataTypePtr& type, bool& pointers, bool in_place) {
  if (type != nullptr && type->kind == DataType::Kind::Pointer && !in_place) {
    pointers = true;
    // ((Pointer) dt).newPointer(DataType.DEFAULT): a pointer to undefined of its length.
    auto placeholder = std::make_shared<DataType>();
    placeholder->kind = DataType::Kind::Pointer;
    placeholder->length = type->length;
    placeholder->target = std::make_shared<DataType>();
    kept_.push_back(placeholder);
    resolving_.insert(owner);
    auto id = resolve(placeholder, dependency());
    resolving_.erase(owner);
    return id;
  }
  resolving_.insert(owner);
  auto id = resolve(type != nullptr ? type : std::make_shared<DataType>(), dependency());
  resolving_.erase(owner);
  if (!id) return id;
  if (program::type_kind(owner) == TypeKind::Composite) {
    if (auto r = e_.check_ancestry(owner, *id); !r) return std::unexpected(r.error());
  }
  return id;
}

Result<DataTypePtr> Resolver::parameter_type(const DataTypePtr& type, bool void_ok) {
  // ParameterDefinitionImpl.validateDataType (VariableUtilities.checkDataType): a function
  // definition as a pointer to it, an array of none as a pointer to its element, then a clone into
  // the program, a new type each time (so resolve works it out afresh).
  if (type == nullptr || type->kind == DataType::Kind::Default) return std::make_shared<DataType>();
  if (type->kind == DataType::Kind::BitField) return fail(Errc::InvalidArgument, "Bitfield not permitted");
  const DataType* base = type.get();
  for (int i = 0; base != nullptr && base->kind == DataType::Kind::Typedef && i < 64; ++i) base = base->target.get();
  const bool dynamic = type->kind == DataType::Kind::BuiltIn && type->builtin != nullptr && e_.types().builtin_metrics(type->builtin->class_name).length < 0;
  if (dynamic) return fail(Errc::InvalidArgument, "Dynamic and Factory data types are not permitted: " + java_name(type.get()));
  DataTypePtr out;
  if (base != nullptr && base->kind == DataType::Kind::Function) {
    out = std::make_shared<DataType>();
    out->kind = DataType::Kind::Pointer;
    out->target = type;
  } else if (base != nullptr && base->kind == DataType::Kind::Array && base->count == 0) {
    out = std::make_shared<DataType>();
    out->kind = DataType::Kind::Pointer;
    out->target = base->target;
  } else if (type->managed) {
    out = type;  // clone(dtm) of a type the program's manager made is itself
  } else {
    out = std::make_shared<DataType>(*type);
    out->program_id.reset();
    if (type->program_id) {
      // A clone of one of the program's own is the same type made again: resolve finds it.
      out->program_id = type->program_id;
    }
  }
  if (base != nullptr && base->kind == DataType::Kind::BuiltIn && base->builtin != nullptr && base->builtin->name == "void") {
    if (!void_ok) return fail(Errc::InvalidArgument, "The void type is not permitted - allowed for function return use only");
  }
  kept_.push_back(out);
  return out;
}

Result<void> Resolver::replace_composite(std::int64_t id, const DataTypePtr& type, bool notify, bool as_is, SizeNotice notice, bool always_stamp) {
  // doReplaceWith(struct or union, ...), its pointers queued for after.
  const bool is_union = type->kind == DataType::Kind::Union;
  std::vector<std::int64_t> resolved;
  bool pointers = false;
  for (const DataType::Component& c : type->components) {
    auto r = checked_resolve(id, c.type, pointers, as_is);
    if (!r) return std::unexpected(r.error());
    resolved.push_back(*r);
  }
  // The components there were go; an edit of the DB object keeps the records of those it left
  // (their keys, and the default settings kept by them).
  std::set<std::int64_t> old_keys;
  if (as_is && e_.writer_->find_table(kComponents) != nullptr) {
    auto keys = e_.writer_->keys_where(kComponents, 0, long_value(id));
    if (!keys) return std::unexpected(keys.error());
    for (const db::Value& k : *keys) old_keys.insert(k.integer);
  }
  if (auto r = e_.remove_components(id); !r) return r;
  auto record = e_.writer_->get(kComposites, long_value(id));
  if (!record) return std::unexpected(record.error());
  if (!*record) return fail(Errc::NotFound, "no composite " + std::to_string(id));
  Record r = **record;
  const int old_length = static_cast<int>(r.values[4].integer), old_alignment = static_cast<int>(r.values[5].integer);
  r.values[11] = int_value(type->packing);
  r.values[12] = int_value(type->min_alignment);
  const compat::DataOrganization& org = e_.types().organization();
  const auto min_alignment = [&]() {
    // CompositeAlignmentHelper: machine alignment for -1, 1 for the default.
    if (type->min_alignment < 0) return org.machine_alignment;
    return type->min_alignment;
  };
  struct Laid {
    std::int64_t type = 0, parent_of = 0;
    int offset = 0, length = 0, ordinal = 0;
    std::optional<std::string> name, comment;
    std::int64_t key = 0;  ///< the record kept, if any
  };
  std::vector<Laid> laid;
  int length = 0, alignment = 1, num_components = 0;
  // Dynamic: BadDataType is one (a member whose type was deleted keeps its length), as is a built-in
  // of no fixed length.
  const auto dynamic = [&](std::int64_t t) {
    return t == kBadId || (t > 0 && program::type_kind(t) == TypeKind::Builtin && e_.type_length(TypeSpec::stored(t)) < 0);
  };
  const auto is_bitfield = [](std::int64_t t) { return program::type_kind(t) == TypeKind::BitField; };
  if (is_union) {
    // doAdd each, then repack: the longest, aligned when packed.
    for (std::size_t i = 0; i < type->components.size(); ++i) {
      const DataType::Component& c = type->components[i];
      Laid l;
      l.type = resolved[i];
      l.parent_of = resolved[i];
      if (is_bitfield(resolved[i])) {
        // A bit-field's parent is its typedef or enum base (as it reads now: int is none).
        auto base = e_.bitfield_base(resolved[i]);
        if (!base) return std::unexpected(base.error());
        const TypeKind base_kind = *base ? program::type_kind(**base) : TypeKind::Builtin;
        l.parent_of = base_kind == TypeKind::Typedef || base_kind == TypeKind::Enum ? **base : 0;
      }
      // doAdd: getPreferredComponentLength, the type's length (aligned, when packed) if it has one.
      // A union edited in place keeps its members' lengths as they're stored: UnionDB.repack measures
      // the union from them, packed or not, and doesn't measure them again (a member's length can lag
      // its type's after an architecture change no fixup followed).
      if (is_bitfield(resolved[i]) || dynamic(resolved[i]) || as_is) {
        l.length = c.length;
      } else {
        auto tv = view_shallow(resolved[i]);
        if (!tv) return std::unexpected(tv.error());
        const int size = type->packing >= 0 ? e_.id_aligned_length(resolved[i]) : e_.type_length(TypeSpec::stored(resolved[i]));
        l.length = *tv != nullptr && uses_zero_length(**tv) ? 0 : size > 0 ? size : c.length;
      }
      l.ordinal = static_cast<int>(i);
      l.name = c.name;
      l.comment = c.comment;
      l.key = old_keys.contains(c.key) ? c.key : 0;
      length = std::max(length, type->packing >= 0 && is_bitfield(l.type) ? union_bitfield_allocation(l.type, type->packing) : l.length);
      laid.push_back(std::move(l));
    }
    num_components = static_cast<int>(laid.size());
    if (type->packing >= 0) {
      int lcm = 1;
      for (const Laid& l : laid) {
        const int a = packed_alignment(is_bitfield(l.type) ? union_bitfield_alignment(l.type) : e_.id_alignment(l.type), type->packing);
        if (a != 0) lcm = least_common_multiple(lcm, a);
      }
      const int minimum = min_alignment();
      if (minimum != 0 && lcm % minimum != 0) lcm = least_common_multiple(lcm, minimum);
      alignment = org.absolute_max_alignment == 0 || lcm < org.absolute_max_alignment ? lcm : org.absolute_max_alignment;
      length = aligned_offset(alignment, length);
    } else {
      alignment = min_alignment() == 0 ? 1 : min_alignment();
    }
  } else if (type->managed && !as_is) {
    // doCopy (StructureDB only): a structure made in this manager (struct.getDataTypeManager() ==
    // dataMgr: DWARF's, Golang's) is taken as it's laid out, packed or not, each component at its
    // offset, length and ordinal, and isn't packed again. A component whose type was still being
    // resolved then (empty) keeps the length the maker gave it: Go's poolChainElt.next.
    length = type->zero_length() ? 0 : type->length;
    alignment = type->alignment;
    num_components = type->num_components;
    for (std::size_t i = 0; i < type->components.size(); ++i) {
      const DataType::Component& c = type->components[i];
      Laid l;
      l.type = resolved[i];
      l.parent_of = resolved[i];
      if (is_bitfield(resolved[i])) {
        auto base = e_.bitfield_base(resolved[i]);
        if (!base) return std::unexpected(base.error());
        const TypeKind base_kind = *base ? program::type_kind(**base) : TypeKind::Builtin;
        l.parent_of = base_kind == TypeKind::Typedef || base_kind == TypeKind::Enum ? **base : 0;
      }
      l.offset = c.offset;
      l.length = c.length;
      l.ordinal = c.ordinal;
      l.name = c.name;
      l.comment = c.comment;
      laid.push_back(std::move(l));
    }
  } else if (type->packing >= 0) {
    // doReplaceWithPacked: added in order, then laid out by the packer.
    std::vector<Packed> items(type->components.size());
    for (std::size_t i = 0; i < type->components.size(); ++i) {
      Packed& p = items[i];
      const std::int64_t t = resolved[i];
      if (is_bitfield(t)) {
        auto bits = view_shallow(t);
        if (!bits) return std::unexpected(bits.error());
        const std::int64_t base = (*bits)->target && (*bits)->target->program_id ? *(*bits)->target->program_id : kDefaultId;
        p.bitfield = true;
        p.base_size = e_.type_length(TypeSpec::stored(base));
        p.base_alignment = e_.id_alignment(base);
        p.bits = std::min(8 * p.base_size, (*bits)->bit_size);
      } else {
        // alignAndPackNonBitfieldComponent: nothing for a zero-length type, else its aligned length.
        auto tv = view_shallow(t);
        if (!tv) return std::unexpected(tv.error());
        p.alignment = e_.id_alignment(t);
        // alignAndPackNonBitfieldComponent: a type without a length of its own (dynamic, BAD)
        // keeps the component's.
        const int aligned = e_.id_aligned_length(t);
        p.size = *tv != nullptr && (*tv)->zero_length() ? 0 : dynamic(t) || aligned < 0 ? type->components[i].length : aligned;
      }
    }
    Packer packer(type->packing, org);
    for (std::size_t i = 0; i < items.size(); ++i) packer.add(items[i], i + 1 == items.size());
    std::tie(length, alignment) = packer.result();
    if (type->min_alignment != 0) {
      alignment = std::max(alignment, min_alignment());
      if (length != 0) length = aligned_offset(alignment, length);
    }
    for (std::size_t i = 0; i < items.size(); ++i) {
      const DataType::Component& c = type->components[i];
      const Packed& p = items[i];
      Laid l;
      l.type = resolved[i];
      if (p.bitfield) {
        auto bits = view_shallow(resolved[i]);
        if (!bits) return std::unexpected(bits.error());
        const std::int64_t base = (*bits)->target && (*bits)->target->program_id ? *(*bits)->target->program_id : kDefaultId;
        l.type = bitfield_id(base, (*bits)->bit_size, p.bits, p.bit_offset);
        const TypeKind base_kind = program::type_kind(base);
        l.parent_of = base_kind == TypeKind::Typedef || base_kind == TypeKind::Enum ? base : 0;
      } else {
        l.parent_of = resolved[i];
      }
      l.offset = p.offset;
      l.length = p.length;
      l.ordinal = p.ordinal;
      l.name = c.name;
      l.comment = c.comment;
      l.key = old_keys.contains(c.key) ? c.key : 0;
      laid.push_back(std::move(l));
    }
    num_components = static_cast<int>(laid.size());
  } else if (!type->not_yet_defined) {
    // doReplaceWithNonPacked: each at its offset and ordinal, as long as the room allows.
    length = type->zero_length() ? 0 : type->length;
    for (std::size_t i = 0; i < type->components.size(); ++i) {
      const DataType::Component& c = type->components[i];
      const std::int64_t t = resolved[i];
      int component_length = c.length;
      if (!as_is && !is_bitfield(t) && !dynamic(t)) {
        const int max_offset = i + 1 < type->components.size() ? type->components[i + 1].offset : length;
        const int max_length = max_offset - c.offset;
        // getPreferredComponentLength(dt, -1, maxLength).
        const int size = e_.type_length(TypeSpec::stored(t));
        auto tv = view_shallow(t);
        if (!tv) return std::unexpected(tv.error());
        const bool zero = *tv != nullptr && uses_zero_length(**tv);
        component_length = zero ? 0 : max_length >= 0 ? std::min(size, max_length) : size;
        if (!zero && component_length <= 0) component_length = size > 0 ? size : 1;
      }
      Laid l;
      l.type = t;
      l.parent_of = t;
      if (is_bitfield(t)) {
        auto bits = view_shallow(t);
        if (!bits) return std::unexpected(bits.error());
        const std::int64_t base = (*bits)->target && (*bits)->target->program_id ? *(*bits)->target->program_id : kDefaultId;
        const TypeKind base_kind = program::type_kind(base);
        l.parent_of = base_kind == TypeKind::Typedef || base_kind == TypeKind::Enum ? base : 0;
      }
      l.offset = c.offset;
      l.length = component_length;
      l.ordinal = c.ordinal;
      l.name = c.name;
      l.comment = c.comment;
      l.key = old_keys.contains(c.key) ? c.key : 0;
      laid.push_back(std::move(l));
    }
    // repack: adjustNonPackedComponents counts the undefined bytes between them.
    int count = 0, offset = 0;
    for (Laid& l : laid) {
      if (l.offset > offset) count += l.offset - offset;
      offset = l.offset + l.length;
      l.ordinal = count++;
    }
    if (length > offset) count += length - offset;
    num_components = count;
    if (as_is) {
      // As the edit left it: its ordinals and count are already the DB object's.
      for (std::size_t i = 0; i < laid.size(); ++i) laid[i].ordinal = type->components[i].ordinal;
      num_components = type->num_components;
    }
    alignment = min_alignment() == 0 ? 1 : min_alignment();
  } else {
    alignment = min_alignment() == 0 ? 1 : min_alignment();
  }
  for (const Laid& l : laid) {
    Record component;
    if (l.key != 0) {
      component.key = long_value(l.key);
    } else {
      auto row = e_.writer_->next_key(kComponents);
      if (!row) return std::unexpected(row.error());
      component.key = long_value((kComponentKind << kKindShift) | *row);
    }
    component.values = {long_value(id), int_value(l.offset), long_value(l.type), text_or_null(l.name), text_or_null(l.comment), int_value(l.length),
                        int_value(l.ordinal)};
    if (auto w = e_.writer_->put(kComponents, component); !w) return std::unexpected(w.error());
    if (l.parent_of != 0) {
      if (auto w = e_.parent_child(id, l.parent_of, false); !w) return std::unexpected(w.error());
    }
  }
  r.values[4] = int_value(length);
  r.values[5] = int_value(alignment);
  r.values[6] = int_value(num_components);
  if (!is_union) r.values[1] = text_or_null(type->description);
  if (is_union) r.values[1] = text_or_null(type->description);
  // updateRecord(record, true), or for a union's repack(false, true) only where it changed.
  if (always_stamp || length != old_length || alignment != old_alignment) r.values[10] = long_value(now_ms());
  if (auto w = e_.writer_->put(kComposites, r); !w) return w;
  e_.new_types_[id] = {length == 0 ? 1 : length, r.values[3].integer, nullptr, alignment};
  changed(id);
  if (notify && !(as_is && notice == SizeNotice::None)) {
    // replaceWith tells of what changed; an edit of the DB object (as_is) as it says, most of a
    // structure's of a new size always (notifySizeChanged), whose holders then see what's what.
    if ((as_is && notice == SizeNotice::Always) || length != old_length) {
      if (auto n = size_changed(id); !n) return n;
    } else if (alignment != old_alignment) {
      if (auto n = alignment_changed(id); !n) return n;
    }
  }
  if (pointers) {
    queue_[id] = type;
    resolving_.insert(id);
  }
  return {};
}

Result<std::vector<std::int64_t>> Resolver::parents(std::int64_t id) {
  std::vector<std::int64_t> out;
  constexpr std::string_view kParentChild = "DT_PARENT_CHILD";
  if (e_.writer_->find_table(kParentChild) == nullptr) return out;
  auto keys = e_.writer_->keys_where(kParentChild, 1, long_value(id));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    auto r = e_.writer_->get(kParentChild, key);
    if (!r) return std::unexpected(r.error());
    if (*r && std::ranges::find(out, (**r).values.at(0).integer) == out.end()) out.push_back((**r).values.at(0).integer);
  }
  return out;
}

Result<void> Resolver::size_changed(std::int64_t id) {
  auto holders = parents(id);
  if (!holders) return std::unexpected(holders.error());
  for (const std::int64_t parent : *holders) {
    if (auto r = holder_size_changed(parent, id); !r) return r;
  }
  return {};
}

Result<void> Resolver::holder_size_changed(std::int64_t parent, std::int64_t id) {
  const TypeKind kind = program::type_kind(parent);
  if (kind == TypeKind::Typedef) {
    auto v = view(parent);
    if (!v) return std::unexpected(v.error());
    if ((*v)->target && (*v)->target->program_id == id) {
      e_.new_types_[parent] = {e_.type_length(TypeSpec::stored(id)), e_.type_category(TypeSpec::stored(parent)), nullptr, e_.id_alignment(id)};
      if (auto r = size_changed(parent); !r) return r;
    }
    return {};
  }
  if (kind == TypeKind::Array) {
    if (e_.type_length(TypeSpec::stored(id)) > 0) {
      auto v = view(parent);
      if (!v) return std::unexpected(v.error());
      e_.new_types_[parent] = {std::max(1, java_int::mul((*v)->count, e_.type_length(TypeSpec::stored(id)))), e_.type_category(TypeSpec::stored(parent)), nullptr, e_.id_alignment(id)};
      if (auto r = size_changed(parent); !r) return r;
    }
    return {};
  }
  if (kind != TypeKind::Composite) return {};
  auto v = view(parent);
  if (!v) return std::unexpected(v.error());
  const DataType& holder = **v;
  if (holder.kind == DataType::Kind::Union) {
    // UnionDB.dataTypeSizeChanged: its components of the type take getPreferredComponentLength:
    // none where it uses a zero-length component, its aligned length when packed, else its
    // length (a dynamic one's stays).
    auto changed_view = view(id);
    if (!changed_view) return std::unexpected(changed_view.error());
    const bool zero_length = *changed_view != nullptr && uses_zero_length(**changed_view);
    const int size = holder.packing >= 0 ? e_.id_aligned_length(id) : e_.type_length(TypeSpec::stored(id));
    bool moved = false;
    auto rows = e_.writer_->keys_where(kComponents, 0, long_value(parent));
    if (!rows) return std::unexpected(rows.error());
    for (const db::Value& key : *rows) {
      auto row = e_.writer_->get(kComponents, key);
      if (!row) return std::unexpected(row.error());
      if (!*row || (**row).values.at(2).integer != id) continue;
      const int length = zero_length ? 0 : size > 0 ? size : static_cast<int>((**row).values.at(5).integer);
      if (length == (**row).values.at(5).integer) continue;
      Record c = **row;
      c.values[5] = int_value(length);
      if (auto w = e_.writer_->put(kComponents, c); !w) return w;
      moved = true;
    }
    if (moved) {
      // An automatic change: its time stays (setLength(length, true) and repack(true, true)).
      changed(parent);
      if (auto r = repack(parent); !r) return r;
    }
    return {};
  }
  if (holder.packing >= 0) {
    if (auto r = repack(parent); !r) return r;
    return {};
  }
  // StructureDB.dataTypeSizeChanged, not packed: a component of the type takes the undefined
  // bytes after it, or gives back what it no longer needs; the last may grow the structure.
  auto rows = e_.writer_->keys_where(kComponents, 0, long_value(parent));
  if (!rows) return std::unexpected(rows.error());
  std::vector<Record> parts;
  for (const db::Value& key : *rows) {
    auto row = e_.writer_->get(kComponents, key);
    if (!row) return std::unexpected(row.error());
    if (*row) parts.push_back(**row);
  }
  std::ranges::stable_sort(parts, {}, [](const Record& c) { return c.values.at(6).integer; });
  auto record = e_.writer_->get(kComposites, long_value(parent));
  if (!record || !*record) return record ? fail(Errc::NotFound, "no composite") : Result<void>(std::unexpected(record.error()));
  Record crec = **record;
  int struct_length = static_cast<int>(crec.values[4].integer);
  const int old_length = struct_length;
  bool moved = false;
  const int size = e_.type_length(TypeSpec::stored(id));
  auto tv = view(id);
  if (!tv) return std::unexpected(tv.error());
  const bool zero = *tv != nullptr && uses_zero_length(**tv);
  for (std::size_t i = 0; i < parts.size(); ++i) {
    if (parts[i].values.at(2).integer != id) continue;
    const int offset = static_cast<int>(parts[i].values.at(1).integer);
    const int current = static_cast<int>(parts[i].values.at(5).integer);
    const int room = i + 1 < parts.size() ? static_cast<int>(parts[i + 1].values.at(1).integer) - offset : std::numeric_limits<int>::max();
    int length = zero ? 0 : std::min(size, room);
    // No room: DataTypeComponentImpl.getPreferredComponentLength of none, the type's own length.
    if (!zero && length <= 0) length = size > 0 ? size : current;
    if (length < current) {
      parts[i].values[5] = int_value(length);
      moved = true;
    } else if (length > current) {
      // consumeBytesAfter.
      const int next = offset + current;
      int available = i + 1 < parts.size() ? static_cast<int>(parts[i + 1].values.at(1).integer) - next : struct_length - next;
      const int wanted = length - current;
      if (i + 1 == parts.size() && wanted > available) {
        struct_length += wanted - available;  // doGrowStructure
        available = wanted;
      }
      const int consumed = std::min(wanted, available);
      if (consumed > 0) {
        parts[i].values[5] = int_value(current + consumed);
        moved = true;
      }
    }
  }
  if (!moved) return {};
  // adjustNonPackedComponents: the ordinals as the undefined bytes now make them.
  int count = 0, at = 0;
  for (Record& c : parts) {
    const int offset = static_cast<int>(c.values.at(1).integer);
    if (offset > at) count += offset - at;
    at = offset + static_cast<int>(c.values.at(5).integer);
    c.values[6] = int_value(count++);
    if (auto w = e_.writer_->put(kComponents, c); !w) return w;
  }
  if (struct_length > at) count += struct_length - at;
  crec.values[4] = int_value(struct_length);
  crec.values[6] = int_value(count);
  crec.values[10] = long_value(now_ms());
  if (auto w = e_.writer_->put(kComposites, crec); !w) return w;
  e_.new_types_[parent] = {struct_length == 0 ? 1 : struct_length, crec.values[3].integer, nullptr, static_cast<int>(crec.values[5].integer)};
  changed(parent);
  if (struct_length != old_length) {
    if (auto r = size_changed(parent); !r) return r;
  }
  return {};
}

Result<void> Resolver::alignment_changed(std::int64_t id) {
  auto holders = parents(id);
  if (!holders) return std::unexpected(holders.error());
  for (const std::int64_t parent : *holders) {
    const TypeKind kind = program::type_kind(parent);
    if (kind == TypeKind::Typedef || kind == TypeKind::Array) {
      auto v = view(parent);
      if (!v) return std::unexpected(v.error());
      if (!(*v)->target || (*v)->target->program_id != id) continue;
      if (auto it = e_.new_types_.find(parent); it != e_.new_types_.end()) it->second.alignment = e_.id_alignment(id);
      if (auto r = alignment_changed(parent); !r) return r;
      continue;
    }
    if (kind != TypeKind::Composite) continue;
    auto v = view(parent);
    if (!v) return std::unexpected(v.error());
    if ((*v)->packing >= 0) {
      if (auto r = repack(parent); !r) return r;
    }
  }
  return {};
}

Result<void> Resolver::repack(std::int64_t id, bool notify) {
  // repack(true, true): laid out again from what its components now are; an automatic change,
  // which leaves its time alone.
  auto record = e_.writer_->get(kComposites, long_value(id));
  if (!record) return std::unexpected(record.error());
  if (!*record) return {};
  Record crec = **record;
  const bool is_union = crec.values[2].integer != 0;
  const int packing = static_cast<int>(crec.values[11].integer);
  const int min_align = static_cast<int>(crec.values[12].integer);
  const int old_length = static_cast<int>(crec.values[4].integer), old_alignment = static_cast<int>(crec.values[5].integer);
  auto rows = e_.writer_->keys_where(kComponents, 0, long_value(id));
  if (!rows) return std::unexpected(rows.error());
  std::vector<Record> parts;
  for (const db::Value& key : *rows) {
    auto row = e_.writer_->get(kComponents, key);
    if (!row) return std::unexpected(row.error());
    if (*row) parts.push_back(**row);
  }
  std::ranges::stable_sort(parts, {}, [](const Record& c) { return c.values.at(6).integer; });
  const compat::DataOrganization& org = e_.types().organization();
  const int minimum = min_align < 0 ? org.machine_alignment : min_align;
  int length = 0, alignment = 1;
  // The base as it reads now; none is int (getBitFieldDataType's fallback, which no type is).
  const auto bitfield_base = [&](std::int64_t t) { return e_.bitfield_base(t); };
  if (is_union) {
    for (const Record& c : parts) {
      const std::int64_t t = c.values.at(2).integer;
      const int l = packing >= 0 && program::type_kind(t) == TypeKind::BitField ? union_bitfield_allocation(t, packing) : static_cast<int>(c.values.at(5).integer);
      length = std::max(length, l);
    }
    if (packing >= 0) {
      int lcm = 1;
      for (const Record& c : parts) {
        const std::int64_t t = c.values.at(2).integer;
        const int a = packed_alignment(program::type_kind(t) == TypeKind::BitField ? union_bitfield_alignment(t) : e_.id_alignment(t), packing);
        if (a != 0) lcm = least_common_multiple(lcm, a);
      }
      if (minimum != 0 && lcm % minimum != 0) lcm = least_common_multiple(lcm, minimum);
      alignment = org.absolute_max_alignment == 0 || lcm < org.absolute_max_alignment ? lcm : org.absolute_max_alignment;
      length = aligned_offset(alignment, length);
    } else {
      alignment = minimum == 0 ? 1 : minimum;
    }
  } else {
    std::vector<Packed> items(parts.size());
    // Each bit-field's base as its id names it, and whether it now reads as int.
    std::vector<std::int64_t> bases(parts.size(), 0);
    std::vector<bool> as_int(parts.size(), false);
    for (std::size_t i = 0; i < parts.size(); ++i) {
      const std::int64_t t = parts[i].values.at(2).integer;
      Packed& p = items[i];
      if (program::type_kind(t) == TypeKind::BitField) {
        auto base = bitfield_base(t);
        if (!base) return std::unexpected(base.error());
        p.bitfield = true;
        if (*base) {
          bases[i] = **base;
          p.base_size = e_.type_length(TypeSpec::stored(**base));
          p.base_alignment = e_.id_alignment(**base);
        } else {
          bases[i] = program::layout::bitfield_base(t).value_or(kNullId);
          as_int[i] = true;
          p.base_size = org.int_size;
          p.base_alignment = e_.types().size_alignment(org.int_size);
        }
        p.bits = std::min(8 * p.base_size, static_cast<int>(static_cast<std::uint64_t>(t) & 0xff));
      } else {
        auto tv = view(t);
        if (!tv) return std::unexpected(tv.error());
        p.alignment = e_.id_alignment(t);
        p.size = *tv != nullptr && (*tv)->zero_length()                ? 0
                 : e_.type_length(TypeSpec::stored(t)) < 0 ? static_cast<int>(parts[i].values.at(5).integer)
                                                           : e_.id_aligned_length(t);
      }
    }
    Packer packer(packing, org);
    for (std::size_t i = 0; i < items.size(); ++i) packer.add(items[i], i + 1 == items.size());
    std::tie(length, alignment) = packer.result();
    if (min_align != 0) {
      alignment = std::max(alignment, minimum);
      if (length != 0) length = aligned_offset(alignment, length);
    }
    for (std::size_t i = 0; i < parts.size(); ++i) {
      const Packed& p = items[i];
      Record& c = parts[i];
      std::int64_t t = c.values.at(2).integer;
      if (p.bitfield) {
        const int declared = static_cast<int>(static_cast<std::uint64_t>(t) & 0xff);
        const std::int64_t same = bitfield_id(bases[i], declared, p.bits, p.bit_offset);
        if (as_int[i] && same != t) {
          // setBitFieldDataType: a new bit-field of its base as it reads, int, resolved.
          auto integer = resolve_builtin(maker().builtin("IntegerDataType"));
          if (!integer) return std::unexpected(integer.error());
          t = bitfield_id(*integer, declared, p.bits, p.bit_offset);
        } else {
          t = same;
        }
      }
      if (c.values.at(1).integer == p.offset && c.values.at(5).integer == p.length && c.values.at(6).integer == p.ordinal && c.values.at(2).integer == t) continue;
      c.values[1] = int_value(p.offset);
      c.values[5] = int_value(p.length);
      c.values[6] = int_value(p.ordinal);
      c.values[2] = long_value(t);
      if (auto w = e_.writer_->put(kComponents, c); !w) return w;
    }
  }
  if (length == old_length && alignment == old_alignment) return {};
  crec.values[4] = int_value(length);
  crec.values[5] = int_value(alignment);
  if (auto w = e_.writer_->put(kComposites, crec); !w) return w;
  e_.new_types_[id] = {length == 0 ? 1 : length, crec.values[3].integer, nullptr, alignment};
  changed(id);
  if (!notify) return {};
  if (length != old_length) return size_changed(id);
  return alignment_changed(id);
}

Result<void> Resolver::fixup_composites() {
  // getAllCompositesInPostDependencyOrder: what each composite holds by value (through arrays and
  // typedefs; a pointer's target isn't held), visited first.
  std::vector<std::int64_t> all;
  if (auto r = e_.writer_->scan(kComposites, [&](const Record& c) {
        all.push_back(c.key.integer);
        return true;
      });
      !r) {
    return r;
  }
  const auto base_composite = [&](std::int64_t t) -> Result<std::int64_t> {
    for (int depth = 0; depth < 64; ++depth) {
      const TypeKind kind = program::type_kind(t);
      if (kind == TypeKind::Composite) return t;
      if (kind != TypeKind::Array && kind != TypeKind::Typedef) return 0;
      auto row = e_.writer_->get(kind == TypeKind::Array ? kArrays : kTypedefs, long_value(t));
      if (!row) return std::unexpected(row.error());
      if (!*row) return 0;
      t = (**row).values.at(0).integer;
    }
    return 0;
  };
  std::map<std::int64_t, std::vector<std::int64_t>> holds;
  for (const std::int64_t id : all) {
    auto rows = e_.writer_->keys_where(kComponents, 0, long_value(id));
    if (!rows) return std::unexpected(rows.error());
    std::vector<Record> parts;
    for (const db::Value& key : *rows) {
      auto row = e_.writer_->get(kComponents, key);
      if (!row) return std::unexpected(row.error());
      if (*row) parts.push_back(**row);
    }
    std::ranges::stable_sort(parts, {}, [](const Record& c) { return c.values.at(6).integer; });
    for (const Record& c : parts) {
      auto held = base_composite(c.values.at(2).integer);
      if (!held) return std::unexpected(held.error());
      if (*held != 0) holds[id].push_back(*held);
    }
  }
  std::vector<std::int64_t> order;
  std::set<std::int64_t> seen;
  const std::function<void(std::int64_t)> visit = [&](std::int64_t id) {
    if (!seen.insert(id).second) return;
    if (const auto it = holds.find(id); it != holds.end()) {
      for (const std::int64_t held : it->second) visit(held);
    }
    order.push_back(id);
  };
  for (const std::int64_t id : all) visit(id);
  for (const std::int64_t id : order) {
    auto v = view_with_shallow_members(id);
    if (!v) return std::unexpected(v.error());
    if (*v == nullptr) continue;
    if ((*v)->packing >= 0) {
      if (auto r = repack(id, false); !r) return r;
    } else if (auto r = fixup_components(id); !r) {
      return r;
    }
    // What's laid out after it measures it as it is now, through its typedefs and arrays too.
    if (e_.new_types_.contains(id)) {
      if (auto r = derived_changed(id); !r) return r;
    }
  }
  return {};
}

Result<void> Resolver::derived_changed(std::int64_t id) {
  auto holders = parents(id);
  if (!holders) return std::unexpected(holders.error());
  for (const std::int64_t parent : *holders) {
    const TypeKind kind = program::type_kind(parent);
    if (kind != TypeKind::Typedef && kind != TypeKind::Array) continue;
    auto v = view(parent);
    if (!v) return std::unexpected(v.error());
    if (!(*v)->target || (*v)->target->program_id != id) continue;
    const int length = e_.type_length(TypeSpec::stored(id));
    if (kind == TypeKind::Array && length <= 0) continue;
    e_.new_types_[parent] = {kind == TypeKind::Typedef ? length : std::max(1, java_int::mul((*v)->count, length)), e_.type_category(TypeSpec::stored(parent)), nullptr,
                             e_.id_alignment(id)};
    if (auto r = derived_changed(parent); !r) return r;
  }
  return {};
}

Result<void> Resolver::fixup_components(std::int64_t id) {
  auto record = e_.writer_->get(kComposites, long_value(id));
  if (!record) return std::unexpected(record.error());
  if (!*record) return {};
  Record crec = **record;
  const bool is_union = crec.values[2].integer != 0;
  auto rows = e_.writer_->keys_where(kComponents, 0, long_value(id));
  if (!rows) return std::unexpected(rows.error());
  std::vector<Record> parts;
  for (const db::Value& key : *rows) {
    auto row = e_.writer_->get(kComponents, key);
    if (!row) return std::unexpected(row.error());
    if (*row) parts.push_back(**row);
  }
  std::ranges::stable_sort(parts, {}, [](const Record& c) { return c.values.at(6).integer; });
  // A dynamic type's length can't change, and a bit-field (not packed) keeps its own.
  const auto fixed = [&](std::int64_t t) {
    return program::type_kind(t) != TypeKind::BitField && e_.type_length(TypeSpec::stored(t)) >= 0;
  };
  const auto zero = [&](std::int64_t t) -> Result<bool> {
    auto tv = view(t);
    if (!tv) return std::unexpected(tv.error());
    return *tv != nullptr && uses_zero_length(**tv);
  };
  bool changed_any = false;
  if (is_union) {
    // getPreferredComponentLength(dt, -1): a fixed type's length.
    for (Record& c : parts) {
      const std::int64_t t = c.values.at(2).integer;
      if (!fixed(t)) continue;
      auto z = zero(t);
      if (!z) return std::unexpected(z.error());
      const int length = *z ? 0 : e_.type_length(TypeSpec::stored(t));
      if (length < 0 || length == static_cast<int>(c.values.at(5).integer)) continue;
      c.values[5] = int_value(length);
      if (auto w = e_.writer_->put(kComponents, c); !w) return w;
      changed_any = true;
    }
    if (changed_any) return repack(id, false);
    return {};
  }
  int struct_length = static_cast<int>(crec.values[4].integer);
  for (std::size_t i = 0; i < parts.size(); ++i) {
    const std::int64_t t = parts[i].values.at(2).integer;
    if (!fixed(t)) continue;
    const int offset = static_cast<int>(parts[i].values.at(1).integer);
    const int current = static_cast<int>(parts[i].values.at(5).integer);
    // getPreferredComponentLength(dt, length, getAvailableComponentSpace(i)).
    const int room = i + 1 < parts.size() ? static_cast<int>(parts[i + 1].values.at(1).integer) - offset : std::numeric_limits<int>::max();
    auto z = zero(t);
    if (!z) return std::unexpected(z.error());
    int length = *z ? 0 : std::min(e_.type_length(TypeSpec::stored(t)), room);
    if (!*z && length <= 0) length = current;
    if (length == current) continue;
    if (length < current) {
      parts[i].values[5] = int_value(length);
      changed_any = true;
    } else {
      // consumeBytesAfter, the last growing the structure as it needs.
      const int next = offset + current;
      int available = i + 1 < parts.size() ? static_cast<int>(parts[i + 1].values.at(1).integer) - next : struct_length - next;
      const int wanted = length - current;
      if (i + 1 == parts.size() && wanted > available) {
        struct_length += wanted - available;
        available = wanted;
      }
      const int consumed = std::min(wanted, available);
      if (consumed > 0) {
        parts[i].values[5] = int_value(current + consumed);
        changed_any = true;
      }
    }
  }
  if (!changed_any) return {};
  // The ordinals as the undefined bytes now make them; the record kept as an automatic change.
  int count = 0, at = 0;
  for (Record& c : parts) {
    const int offset = static_cast<int>(c.values.at(1).integer);
    if (offset > at) count += offset - at;
    at = offset + static_cast<int>(c.values.at(5).integer);
    c.values[6] = int_value(count++);
    if (auto w = e_.writer_->put(kComponents, c); !w) return w;
  }
  if (struct_length > at) count += struct_length - at;
  crec.values[4] = int_value(struct_length);
  crec.values[6] = int_value(count);
  // shiftOffsets, which a member shrunk or grown calls, updates the record with its time.
  crec.values[10] = long_value(now_ms());
  // repack's adjustNonPackedComponents: getNonPackedAlignment stored, under the organization as it
  // is now (a structure the fixup leaves alone keeps the one it has).
  const int min = static_cast<int>(crec.values[12].integer);
  crec.values[5] = int_value(min == 0 ? 1 : min < 0 ? e_.types().organization().machine_alignment : min);
  if (auto w = e_.writer_->put(kComposites, crec); !w) return w;
  e_.new_types_[id] = {struct_length == 0 ? 1 : struct_length, crec.values[3].integer, nullptr, static_cast<int>(crec.values[5].integer)};
  changed(id);
  return {};
}

Result<std::int64_t> Resolver::create_function(const DataTypePtr& type, const std::string& name, std::int64_t category, std::int64_t archive,
                                               std::int64_t universal) {
  if (name.empty()) return fail(Errc::InvalidArgument, "Data type must have a valid name");
  // callingConventionAdapter.getCallingConventionId: any name, added if it's new.
  auto convention = e_.convention_id(type->convention, false);
  if (!convention) return std::unexpected(convention.error());
  auto key = e_.writer_->next_key(kFunctionDefs);
  if (!key) return key;
  const std::int64_t when = type->last_change;  // its own, as getLastChangeTime gives it (an archive's may be 0)
  Record r;
  r.key = long_value(type_key(TypeKind::FunctionDef, *key));
  r.values = {string_value(name), text_or_null(type->description), long_value(category), long_value(kDefaultId),
              byte_value((type->varargs ? 1 : 0) | (type->noreturn ? 2 : 0)), byte_value(*convention), long_value(archive), long_value(universal),
              long_value(when), long_value(when)};
  if (auto w = e_.writer_->put(kFunctionDefs, r); !w) return std::unexpected(w.error());
  e_.index_name(category, name, r.key.integer);
  e_.new_types_[r.key.integer] = {1, category, nullptr, 1};
  if (auto done = replace_function(r.key.integer, type); !done) return std::unexpected(done.error());
  if (auto t = e_.set_type_times(r.key.integer, when, std::nullopt); !t) return std::unexpected(t.error());
  changed(r.key.integer);
  return r.key.integer;
}

Result<void> Resolver::replace_function(std::int64_t id, const DataTypePtr& type) {
  // doReplaceWith: the arguments (doSetArguments), the return, the flags and the convention.
  if (auto r = e_.remove_parameters(id); !r) return r;
  bool pointers = false;
  for (std::size_t i = 0; i < type->parameters.size(); ++i) {
    const DataType::Parameter& p = type->parameters[i];
    auto checked = parameter_type(p.type, false);
    if (!checked) return std::unexpected(checked.error());
    auto t = checked_resolve(id, *checked, pointers);
    if (!t) return std::unexpected(t.error());
    auto row = e_.writer_->next_key(kParameters);
    if (!row) return std::unexpected(row.error());
    Record param;
    param.key = long_value(type_key(TypeKind::Parameter, *row));
    param.values = {long_value(id), long_value(*t), text_or_null(p.name), text_or_null(p.comment), int_value(static_cast<int>(i)),
                    int_value(p.length >= 0 ? p.length : e_.type_length(TypeSpec::stored(*t)))};
    if (auto w = e_.writer_->put(kParameters, param); !w) return std::unexpected(w.error());
    if (auto w = e_.parent_child(id, *t, false); !w) return std::unexpected(w.error());
  }
  // doSetReturnType: one it can't take leaves the default (setReturnType(DEFAULT)).
  auto return_type = parameter_type(type->target, true);
  auto returned = return_type ? checked_resolve(id, *return_type, pointers) : Result<std::int64_t>(kDefaultId);
  if (!returned) return std::unexpected(returned.error());
  auto record = e_.writer_->get(kFunctionDefs, long_value(id));
  if (!record) return std::unexpected(record.error());
  if (!*record) return fail(Errc::NotFound, "no function definition " + std::to_string(id));
  Record r = **record;
  r.values[1] = text_or_null(type->description);
  r.values[3] = long_value(*returned);
  // doSetCallingConvention(name, false, …): not restricted to the known names.
  auto convention = e_.convention_id(type->convention, false);
  if (!convention) return std::unexpected(convention.error());
  r.values[4] = byte_value((type->varargs ? 1 : 0) | (type->noreturn ? 2 : 0));
  r.values[5] = byte_value(*convention);
  if (auto w = e_.writer_->put(kFunctionDefs, r); !w) return w;
  if (auto w = e_.parent_child(id, *returned, false); !w) return std::unexpected(w.error());
  changed(id);
  if (pointers) {
    queue_[id] = type;
    resolving_.insert(id);
  }
  return {};
}

Result<void> Resolver::post_pointer_resolve(std::int64_t id, const DataTypePtr& definition, Handler handler) {
  if (program::type_kind(id) == TypeKind::FunctionDef) {
    auto rows = e_.writer_->keys_where(kParameters, 0, long_value(id));
    if (!rows) return std::unexpected(rows.error());
    std::vector<Record> params;
    for (const db::Value& key : *rows) {
      auto row = e_.writer_->get(kParameters, key);
      if (!row) return std::unexpected(row.error());
      if (*row) params.push_back(**row);
    }
    std::ranges::stable_sort(params, {}, [](const Record& p) { return p.values.at(4).integer; });
    if (params.size() != definition->parameters.size()) return fail(Errc::Internal, "Resolve failure: unexpected argument count detected for '" + path_of(*definition) + "'");
    for (std::size_t i = 0; i < params.size(); ++i) {
      const DataTypePtr& t = definition->parameters[i].type;
      if (t == nullptr || t->kind != DataType::Kind::Pointer) continue;
      // ParameterDefinitionDB.doSetDataType: validated (a clone) and resolved with no handler of its own.
      auto clone = parameter_type(t, false);
      if (!clone) return std::unexpected(clone.error());
      auto real = resolve(*clone, std::nullopt);
      if (!real) return std::unexpected(real.error());
      if (auto r = e_.unlink_parent(id, params[i].values[1].integer); !r) return r;
      params[i].values[1] = long_value(*real);
      params[i].values[5] = int_value(e_.type_length(TypeSpec::stored(*real)));
      if (auto w = e_.writer_->put(kParameters, params[i]); !w) return w;
      if (auto w = e_.parent_child(id, *real, false); !w) return std::unexpected(w.error());
    }
    if (definition->target != nullptr && definition->target->kind == DataType::Kind::Pointer) {
      auto clone = parameter_type(definition->target, true);
      if (!clone) return std::unexpected(clone.error());
      auto real = resolve(*clone, handler);
      if (!real) return std::unexpected(real.error());
      auto record = e_.writer_->get(kFunctionDefs, long_value(id));
      if (!record) return std::unexpected(record.error());
      if (*record) {
        Record r = **record;
        if (auto u = e_.unlink_parent(id, r.values[3].integer); !u) return u;
        r.values[3] = long_value(*real);
        r.values[9] = long_value(now_ms());  // doSetReturnType updates the record's time
        if (auto w = e_.writer_->put(kFunctionDefs, r); !w) return w;
        if (auto w = e_.parent_child(id, *real, false); !w) return std::unexpected(w.error());
      }
    }
    changed(id);
    return {};
  }
  // CompositeDB.postPointerResolve: each pointer component takes its real type.
  auto rows = e_.writer_->keys_where(kComponents, 0, long_value(id));
  if (!rows) return std::unexpected(rows.error());
  std::vector<Record> components;
  for (const db::Value& key : *rows) {
    auto row = e_.writer_->get(kComponents, key);
    if (!row) return std::unexpected(row.error());
    if (*row) components.push_back(**row);
  }
  std::ranges::stable_sort(components, {}, [](const Record& c) { return c.values.at(6).integer; });
  if (components.size() != definition->components.size()) {
    return fail(Errc::Internal, "Resolve failure: unexpected component count detected for '" + path_of(*definition) + "' (" +
                                    std::to_string(definition->components.size()) + " vs " + std::to_string(components.size()) + ")");
  }
  for (std::size_t i = 0; i < components.size(); ++i) {
    const DataTypePtr& t = definition->components[i].type;
    if (t == nullptr || t->kind != DataType::Kind::Pointer) continue;
    if (auto r = e_.unlink_parent(id, components[i].values[2].integer); !r) return r;
    auto real = resolve(t, handler);
    if (!real) return std::unexpected(real.error());
    components[i].values[2] = long_value(*real);
    if (auto w = e_.writer_->put(kComponents, components[i]); !w) return w;
    if (auto w = e_.parent_child(id, *real, false); !w) return std::unexpected(w.error());
  }
  changed(id);
  return {};
}

Result<bool> Resolver::update_existing(std::int64_t existing, const DataTypePtr& type, std::optional<SourceArchive> source) {
  // updateExistingDataType: a composite, function definition, enum or typedef replaced in place.
  const TypeKind kind = program::type_kind(existing);
  auto v = view(existing);
  if (!v) return std::unexpected(v.error());
  const DataType& now = **v;
  const bool fits = (now.kind == DataType::Kind::Structure && type->kind == DataType::Kind::Structure) ||
                    (now.kind == DataType::Kind::Union && type->kind == DataType::Kind::Union) ||
                    (kind == TypeKind::FunctionDef && type->kind == DataType::Kind::Function) || (kind == TypeKind::Enum && type->kind == DataType::Kind::Enum) ||
                    (kind == TypeKind::Typedef && type->kind == DataType::Kind::Typedef);
  if (!fits) return false;
  if (auto r = replace_with(existing, type); !r) return std::unexpected(r.error());
  if (source) {
    if (auto r = resolve_source_archive(*source); !r) return std::unexpected(r.error());
    const std::int64_t mine = e_.manager_id();
    if (auto r = e_.set_type_source(existing, source->id == mine ? kLocalArchive : source->id, type->universal_id); !r) return std::unexpected(r.error());
    if (auto r = e_.set_type_times(existing, type->last_change, type->last_change); !r) return std::unexpected(r.error());
  }
  changed(existing);
  return true;
}

Result<void> Resolver::replace_with(std::int64_t existing, const DataTypePtr& type) {
  // DataType.replaceWith of each kind.
  switch (program::type_kind(existing)) {
    case TypeKind::Composite: return replace_composite(existing, type, true);
    case TypeKind::FunctionDef: return replace_function(existing, type);
    case TypeKind::Enum: {
      const int old_length = e_.type_length(TypeSpec::stored(existing));
      if (auto r = e_.replace_enum_values(existing, type->length, type->values); !r) return r;
      changed(existing);
      if (old_length != type->length) return size_changed(existing);
      return {};
    }
    case TypeKind::Typedef: {
      auto base = resolve(type->target != nullptr ? type->target : std::make_shared<DataType>(), dependency());
      if (!base) return std::unexpected(base.error());
      auto v = view(existing);
      if (!v) return std::unexpected(v.error());
      const std::int64_t old_base = (*v)->target && (*v)->target->program_id ? *(*v)->target->program_id : kDefaultId;
      if (old_base == *base) return {};
      const int old_length = e_.type_length(TypeSpec::stored(old_base)), old_alignment = old_base == 0 ? 1 : e_.id_alignment(old_base);
      if (auto r = e_.set_typedef_base(existing, *base); !r) return r;
      const int length = e_.type_length(TypeSpec::stored(*base)), alignment = *base == 0 ? 1 : e_.id_alignment(*base);
      e_.new_types_[existing] = {length, e_.type_category(TypeSpec::stored(existing)), nullptr, alignment};
      changed(existing);
      if (length != old_length) return size_changed(existing);
      if (alignment != old_alignment) return alignment_changed(existing);
      return {};
    }
    default: break;
  }
  return fail(Errc::Unsupported, "replaceWith of a type of that kind");
}

Result<void> Resolver::replace(std::int64_t existing, std::int64_t replacement) {
  // replace(): each parent's dataTypeReplaced, the pointers and arrays of a replaced type
  // replaced or pointed elsewhere in turn, then the replaced types go. Data and functions that use
  // one aren't updated here.
  std::vector<std::pair<std::int64_t, std::int64_t>> queue{{existing, replacement}};
  for (std::size_t at = 0; at < queue.size(); ++at) {
    const auto [old_id, new_id] = queue[at];
    auto holders = parents(old_id);
    if (!holders) return std::unexpected(holders.error());
    for (const std::int64_t parent : *holders) {
      // One queued to be replaced itself is being deleted (deleteStarted) and doesn't listen.
      if (std::ranges::any_of(queue, [&](const auto& q) { return q.first == parent; })) continue;
      switch (program::type_kind(parent)) {
        case TypeKind::Composite: {
          // StructureDB and UnionDB.dataTypeReplaced, on the DB object as it stands: its members
          // take the other, then it's laid out again, its time updated, and what holds it told.
          auto stored = view(parent);
          if (!stored) return std::unexpected(stored.error());
          if (*stored == nullptr) break;
          DataTypePtr copy = std::make_shared<DataType>(**stored);
          copy->program_id.reset();
          // setComponentDataType: a member given the other loses its settings (removeAllSettingsRecords);
          // a bit-field based on it keeps them.
          std::vector<std::int64_t> unset;
          for (const DataType::Component& m : copy->components) {
            if (m.key != 0 && m.type != nullptr && m.type->kind != DataType::Kind::BitField && m.type->program_id == old_id) unset.push_back(m.key);
          }
          auto with = view(new_id);
          if (!with) return std::unexpected(with.error());
          auto moved = maker().data_type_replaced(*copy, parent, old_id, *with);
          if (!moved) return std::unexpected(moved.error());
          if (!*moved) break;
          if (auto s = store_edited(parent, copy); !s) return s;
          for (const std::int64_t key : unset) {
            if (auto r = e_.remove_settings(key); !r) return r;
          }
          changed(parent);
          break;
        }
        case TypeKind::Typedef: {
          auto v = view(parent);
          if (!v) return std::unexpected(v.error());
          if (!(*v)->target || (*v)->target->program_id != old_id) break;
          if (auto r = e_.set_typedef_base(parent, new_id); !r) return r;
          e_.new_types_[parent] = {e_.type_length(TypeSpec::stored(new_id)), e_.type_category(TypeSpec::stored(parent)), nullptr,
                                   new_id == 0 ? 1 : e_.id_alignment(new_id)};
          changed(parent);
          if (auto r = size_changed(parent); !r) return r;
          break;
        }
        case TypeKind::FunctionDef: {
          // FunctionDefinitionDB.dataTypeReplaced: the return (its time updated), then each argument.
          const std::int64_t target = new_id == parent ? kDefaultId : new_id;
          auto record = e_.writer_->get(kFunctionDefs, long_value(parent));
          if (!record) return std::unexpected(record.error());
          if (*record && (**record).values.at(3).integer == old_id) {
            Record r = **record;
            r.values[3] = long_value(target);
            r.values[9] = long_value(now_ms());
            if (auto w = e_.writer_->put(kFunctionDefs, r); !w) return w;
            if (auto u = e_.unlink_parent(parent, old_id); !u) return u;
            if (auto w = e_.parent_child(parent, target, false); !w) return w;
          }
          auto rows = e_.writer_->keys_where(kParameters, 0, long_value(parent));
          if (!rows) return std::unexpected(rows.error());
          for (const db::Value& key : *rows) {
            auto row = e_.writer_->get(kParameters, key);
            if (!row) return std::unexpected(row.error());
            if (!*row || (**row).values.at(1).integer != old_id) continue;
            Record c = **row;
            c.values[1] = long_value(target);
            c.values[5] = int_value(e_.type_length(TypeSpec::stored(target)));
            if (auto w = e_.writer_->put(kParameters, c); !w) return w;
            if (auto u = e_.unlink_parent(parent, old_id); !u) return u;
            if (auto w = e_.parent_child(parent, target, false); !w) return w;
          }
          changed(parent);
          break;
        }
        case TypeKind::Pointer:
        case TypeKind::Array: {
          // PointerDB and ArrayDB.dataTypeReplaced: one like it of the other, if there is one, takes
          // its place; else it holds the other itself.
          const bool pointer = program::type_kind(parent) == TypeKind::Pointer;
          auto record = e_.writer_->get(pointer ? kPointers : kArrays, long_value(parent));
          if (!record) return std::unexpected(record.error());
          if (!*record || (**record).values.at(0).integer != old_id) break;
          Record r = **record;
          std::optional<std::int64_t> other;
          if (pointer) {
            const int length = static_cast<int>(static_cast<std::int8_t>(r.values.at(2).integer));
            // getDataType(newDt.getCategoryPath(), newPtr.getName())
            const std::tuple key{new_id, length, e_.type_category(TypeSpec::stored(new_id))};
            if (const auto it = e_.type_index_->pointers.find(key); it != e_.type_index_->pointers.end()) other = it->second;
          } else if (const auto it = e_.type_index_->arrays.find(
                         {new_id, static_cast<int>(r.values.at(1).integer), static_cast<int>(r.values.at(2).integer), e_.type_category(TypeSpec::stored(new_id))});
                     it != e_.type_index_->arrays.end()) {
            other = it->second;
          }
          if (other) {
            if (*other != parent && std::ranges::find(queue, std::pair{parent, *other}) == queue.end()) queue.emplace_back(parent, *other);
            break;
          }
          // Moved to the other's category before it holds the other, as itself: a type of its name
          // (the replaced one's pointer or array name) there already is a DuplicateNameException,
          // which Java makes a RuntimeException that ends the replace.
          const std::int64_t to = e_.type_category(TypeSpec::stored(new_id));
          if (to != e_.type_category(TypeSpec::stored(old_id))) {
            // getDataType(path, name): CategoryDB's types by their names, which for pointers and
            // arrays are their targets' (whichever category those are in).
            auto name = e_.stored_type_name(parent);
            if (!name) return std::unexpected(name.error());
            const std::string_view table = pointer ? kPointers : kArrays;
            auto there = e_.writer_->keys_where(table, pointer ? 1 : 3, long_value(to));
            if (!there) return std::unexpected(there.error());
            for (const db::Value& key : *there) {
              if (key.integer == parent) continue;
              auto theirs = e_.stored_type_name(key.integer);
              if (!theirs) return std::unexpected(theirs.error());
              if (*theirs == *name) {
                return fail(Errc::InvalidArgument,
                            "ghidra.util.exception.DuplicateNameException: DataType named " + *name + " already exists in category " + e_.category_text(to));
              }
            }
          }
          r.values[0] = long_value(new_id);
          if (!pointer) r.values[3] = long_value(to);
          if (pointer) r.values[1] = long_value(to);
          if (auto w = e_.writer_->put(pointer ? kPointers : kArrays, r); !w) return w;
          if (auto u = e_.unlink_parent(parent, old_id); !u) return u;
          if (auto w = e_.parent_child(parent, new_id, false); !w) return w;
          e_.type_index_.reset();
          if (auto ix = e_.index_types(); !ix) return ix;
          changed(parent);
          break;
        }
        default: break;
      }
    }
  }
  // replaceDataTypesUsed: the program's data, variables and returns of each take its replacement.
  std::map<std::int64_t, std::int64_t> replacements;
  for (const auto& [old_id, new_id] : queue) replacements[old_id] = new_id;
  if (auto r = e_.replace_type_uses(replacements); !r) return r;
  // The replaced ones go, in the order they were replaced; nothing refers to them now.
  for (const auto& replaced : queue) {
    const std::int64_t old_id = replaced.first;
    if (auto r = e_.delete_type(old_id); !r) return r;
    changed(old_id);
  }
  return {};
}

Result<std::int64_t> Resolver::finish(std::int64_t resolved, Handler outermost) {
  // processResolveQueue: the pointers each composite and function definition put off, lowest id
  // first, with the dependency handler; then processConflictQueue.
  const Handler handler = outermost.next();
  // currentHandler is still the outermost's while the queue is worked through.
  current_ = outermost;
  while (!queue_.empty()) {
    const auto first = queue_.begin();
    const std::int64_t id = first->first;
    const DataTypePtr definition = first->second;
    queue_.erase(first);
    auto r = post_pointer_resolve(id, definition, handler);
    resolving_.erase(id);
    if (!r) return std::unexpected(r.error());
  }
  while (!conflicts_.empty()) {
    // Last first (LIFO).
    const std::int64_t id = conflicts_.back();
    conflicts_.pop_back();
    auto v = view(id);
    if (!v) return std::unexpected(v.error());
    auto related = same_location(*v);
    if (!related) return std::unexpected(related.error());
    for (const std::int64_t candidate : *related) {
      if (candidate == id) continue;
      auto c = view(candidate);
      if (!c) return std::unexpected(c.error());
      auto same = equivalent(*c, *v, Handler{});
      if (!same) return std::unexpected(same.error());
      if (!*same) continue;
      auto r = replace(id, candidate);
      if (!r) {
        if (r.error().code == Errc::Unsupported) continue;  // DataTypeDependencyException: the next, if any
        return std::unexpected(r.error());
      }
      if (id == resolved) resolved = candidate;
      break;
    }
  }
  return resolved;
}

}  // namespace geryon::edit::detail
