#include "geryon/program/data_types.hh"


#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <iterator>
#include <limits>
#include <map>
#include <set>

#include "geryon/base/java_int.hh"
#include "geryon/db/writer.hh"
#include "geryon/program/type_layout.hh"
#include "geryon/program/program.hh"

namespace geryon::program {

namespace {

constexpr int kKindShift = 56;
constexpr std::int64_t kDefaultId = 0;
constexpr std::int64_t kNullId = -1;
constexpr std::int64_t kBadId = -2;
constexpr std::int64_t kLocalArchive = 0;
constexpr std::int64_t kBuiltinArchive = 1;
constexpr int kMaxDepth = 64;

TypeKind kind_of(std::int64_t id) { return static_cast<TypeKind>(static_cast<std::uint64_t>(id) >> kKindShift); }

template <class F>
Result<void> scan(const db::Database& d, std::string_view table, F&& f) {
  const db::TableInfo* t = d.find_table(table);
  if (t == nullptr) return {};
  return d.scan(*t, [&](const db::Record& rec) {
    f(rec);
    return true;
  });
}

std::optional<std::string> opt(const db::Value& v) {
  if (v.null) return std::nullopt;
  return v.bytes;
}

std::int64_t tagged(TypeKind k, std::int64_t key) {
  return static_cast<std::int64_t>((static_cast<std::uint64_t>(k) << kKindShift) | (static_cast<std::uint64_t>(key) & ((std::uint64_t{1} << kKindShift) - 1)));
}

/// A Composite Data Types record's fields (V6: name, comment, union, category, length,
/// alignment, #components, archive, …, pack, min align).
void read_composite(const db::Record& rec, DataTypeRecord& t) {
  t.id = tagged(TypeKind::Composite, rec.key.integer);
  t.kind = TypeKind::Composite;
  t.name = rec.values.at(0).bytes;
  t.is_union = rec.values.at(2).integer != 0;
  t.category = rec.values.at(3).integer;
  t.length = static_cast<int>(rec.values.at(4).integer);
  t.alignment = static_cast<int>(rec.values.at(5).integer);
  t.num_components = static_cast<int>(rec.values.at(6).integer);
  t.source_archive = rec.values.at(7).integer;
  t.universal_id = rec.values.at(8).integer;
  t.source_sync = rec.values.at(9).integer;
  t.last_change = rec.values.at(10).integer;
  t.packing = static_cast<int>(rec.values.at(11).integer);
  t.min_alignment = static_cast<int>(rec.values.at(12).integer);
  t.description = opt(rec.values.at(1));
}

/// A Component Data Types record (V0: parent, offset, type, field name, comment, size, ordinal).
TypeComponent read_component(const db::Record& rec) {
  TypeComponent c{static_cast<int>(rec.values.at(1).integer), static_cast<int>(rec.values.at(5).integer), rec.values.at(2).integer, opt(rec.values.at(3)),
                  opt(rec.values.at(4)), static_cast<int>(rec.values.at(6).integer), rec.key.integer};
  // DataTypeComponentDB: a zero-length bit-field, once stored as 1 long, is 0.
  if (kind_of(c.type) == TypeKind::BitField && (static_cast<std::uint64_t>(c.type) & 0xff) == 0) c.length = 0;
  return c;
}

/// The tables of types a load reads, in the order it reads them.
constexpr std::string_view kTypeTables[] = {"Built-in datatypes", "Pointers", "Arrays", "Typedefs", "Composite Data Types", "Enumeration Data Types",
                                            "Function Definitions"};

/// Where a kind's table comes in kTypeTables.
int table_rank(TypeKind k) {
  switch (k) {
    case TypeKind::Builtin: return 0;
    case TypeKind::Pointer: return 1;
    case TypeKind::Array: return 2;
    case TypeKind::Typedef: return 3;
    case TypeKind::Composite: return 4;
    case TypeKind::Enum: return 5;
    default: return 6;
  }
}

struct BitField {
  int bit_size = 0;
  int bit_offset = 0;
  std::int64_t base = kNullId;
};

/// BitFieldDBDataType: bit size (8 bits), bit offset (8), base kind (2 bits at 5), then
/// the base type's index (32 bits): a typedef, an enum or a built-in integer.
BitField decode_bitfield(std::int64_t id) {
  const auto v = static_cast<std::uint64_t>(id);
  BitField b;
  b.bit_size = static_cast<int>(v & 0xff);
  b.bit_offset = static_cast<int>((v >> 8) & 0xff);
  const int base_kind = static_cast<int>(((v >> 16) & 0xff) >> 5) & 3;
  const std::uint64_t index = (v >> 24) & 0xffffffffu;
  if (base_kind != 0 && index != 0xffffffffu) {
    const int table = base_kind == 1 ? 5 : base_kind == 2 ? 8 : 0;
    b.base = static_cast<std::int64_t>((static_cast<std::uint64_t>(table) << kKindShift) | index);
  }
  return b;
}

}  // namespace

Result<DataTypeManager> DataTypeManager::load(const Program& program) {
  const auto& prof = program.profile();
  const auto org = compat::Profile::lookup(prof.compiler_organizations, program.language_id() + "/" + program.compiler_spec_id());
  if (!org || static_cast<std::size_t>(*org) >= prof.organizations.size()) {
    return fail(Errc::Unsupported, "no data organization for " + program.language_id() + "/" + program.compiler_spec_id());
  }
  auto m = read(program.db(), prof, static_cast<std::size_t>(*org), program.name());
  if (m) m->program_ = &program;
  return m;
}

namespace {

/// DataOrganizationImpl.restore over the defaults: the organization the archive stored, if the
/// profile has one like it, as an index into its organizations.
Result<std::size_t> restored_organization(const compat::Profile& prof, const std::map<std::string, std::string>& map) {
  const auto fallback = prof.default_organization();
  if (!fallback) return fail(Errc::Unsupported, "no default data organization in the profile");
  constexpr std::string_view kPrefix = "dataOrg.";
  const bool stored = std::ranges::any_of(map, [&](const auto& kv) { return kv.first.starts_with(kPrefix); });
  if (!stored) return *fallback;
  compat::DataOrganization o = prof.organizations[*fallback];
  const auto number = [&](std::string_view key, int& field) {
    if (auto it = map.find(std::string(kPrefix) + std::string(key)); it != map.end()) field = std::atoi(it->second.c_str());
  };
  const auto flag = [&](std::string_view key, bool& field) {
    if (auto it = map.find(std::string(kPrefix) + std::string(key)); it != map.end()) {
      std::string v = it->second;
      for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
      field = v == "true";
    }
  };
  o.big_endian = false;
  flag("big_endian", o.big_endian);
  number("absolute_max_alignment", o.absolute_max_alignment);
  number("machine_alignment", o.machine_alignment);
  number("default_alignment", o.default_alignment);
  number("default_pointer_alignment", o.default_pointer_alignment);
  number("pointer_size", o.pointer_size);
  number("pointer_shift", o.pointer_shift);
  flag("signed_char_type", o.signed_char);
  number("char_size", o.char_size);
  number("wchar_size", o.wchar_size);
  number("short_size", o.short_size);
  number("integer_size", o.int_size);
  number("long_size", o.long_size);
  number("long_long_size", o.long_long_size);
  number("float_size", o.float_size);
  number("double_size", o.double_size);
  number("long_double_size", o.long_double_size);
  flag("bitfield_packing.use_MS_convention", o.bitfield_ms_convention);
  flag("bitfield_packing.type_alignment_enabled", o.bitfield_type_alignment);
  number("bitfield_packing.zero_length_boundary", o.bitfield_zero_length_boundary);
  std::map<int, int> sizes;
  for (const auto& [key, value] : map) {
    if (key.starts_with("dataOrg.size_alignment_map.")) sizes[std::atoi(key.c_str() + 27)] = std::atoi(value.c_str());
  }
  // The measures are the profile's, by organization: it has to be one of them.
  for (std::size_t i = 0; i < prof.organizations.size(); ++i) {
    const compat::DataOrganization& c = prof.organizations[i];
    std::map<int, int> theirs;
    for (const compat::SizeAlignment& a : c.size_alignment) theirs[a.size] = a.alignment;
    if (!sizes.empty() && theirs != sizes) continue;
    if (sizes.empty()) {
      std::map<int, int> defaults;
      for (const compat::SizeAlignment& a : o.size_alignment) defaults[a.size] = a.alignment;
      if (theirs != defaults) continue;
    }
    if (c.big_endian == o.big_endian && c.pointer_size == o.pointer_size && c.pointer_shift == o.pointer_shift && c.signed_char == o.signed_char &&
        c.char_size == o.char_size && c.wchar_size == o.wchar_size && c.short_size == o.short_size && c.int_size == o.int_size &&
        c.long_size == o.long_size && c.long_long_size == o.long_long_size && c.float_size == o.float_size && c.double_size == o.double_size &&
        c.long_double_size == o.long_double_size && c.absolute_max_alignment == o.absolute_max_alignment && c.machine_alignment == o.machine_alignment &&
        c.default_alignment == o.default_alignment && c.default_pointer_alignment == o.default_pointer_alignment &&
        c.bitfield_ms_convention == o.bitfield_ms_convention && c.bitfield_type_alignment == o.bitfield_type_alignment &&
        c.bitfield_zero_length_boundary == o.bitfield_zero_length_boundary) {
      return i;
    }
  }
  return fail(Errc::Unsupported, "the archive's data organization is none the profile measures");
}

}  // namespace

Result<DataTypeManager> DataTypeManager::open_archive(const db::Database& db, const compat::Profile& profile, std::string name) {
  // StandAloneDataTypeManager.initializeOtherAdapters: the DataTypeManager table's string map.
  std::map<std::string, std::string> map;
  if (auto r = scan(db, "DataTypeManager", [&](const db::Record& rec) { map[rec.key.bytes] = rec.values.at(0).bytes; }); !r) return std::unexpected(r.error());
  std::optional<std::size_t> organization;
  const auto language = map.find("Language ID"), compiler = map.find("Compiler Spec ID");
  if (language != map.end() && compiler != map.end()) {
    if (auto org = compat::Profile::lookup(profile.compiler_organizations, language->second + "/" + compiler->second)) organization = static_cast<std::size_t>(*org);
  }
  if (!organization) {
    auto restored = restored_organization(profile, map);
    if (!restored) return std::unexpected(restored.error());
    organization = *restored;
  }
  auto m = read(db, profile, *organization, std::move(name));
  if (m && language != map.end() && compiler != map.end()) m->architecture_ = std::pair{language->second, compiler->second};
  return m;
}

void DataTypeManager::set_organization(std::size_t organization, std::optional<std::pair<std::string, std::string>> architecture) {
  if (profile_ == nullptr || organization >= profile_->organizations.size()) return;
  org_index_ = static_cast<int>(organization);
  org_ = &profile_->organizations[organization];
  architecture_ = std::move(architecture);
}

DataTypeManager::Records::Records(const Records& o) : store(o.store) {
  // The copy's records are where the other's were in its store: the order and the ids pointed at them.
  std::unordered_map<const DataTypeRecord*, DataTypeRecord*> mine;
  mine.reserve(store.size());
  for (std::size_t i = 0; i < store.size(); ++i) mine.emplace(&o.store[i], &store[i]);
  order.reserve(o.order.size());
  for (const DataTypeRecord* r : o.order) order.push_back(mine.at(r));
  by_id.reserve(o.by_id.size());
  for (const auto& [id, r] : o.by_id) by_id.emplace(id, mine.at(r));
}

DataTypeManager::Records& DataTypeManager::Records::operator=(const Records& o) {
  if (this != &o) *this = Records(o);
  return *this;
}

Result<DataTypeManager> DataTypeManager::read(const db::Database& d, const compat::Profile& prof, std::size_t organization, std::string name) {
  DataTypeManager m;
  m.profile_ = &prof;
  m.name_ = std::move(name);
  m.universal_id_ = d.database_id();
  m.org_index_ = static_cast<int>(organization);
  m.org_ = &prof.organizations[organization];

  auto add = [&](DataTypeRecord t) {
    DataTypeRecord& kept = m.records_.store.emplace_back(std::move(t));
    m.records_.by_id[kept.id] = &kept;
    m.records_.order.push_back(&kept);
  };
  Result<void> r = scan(d, "Categories", [&](const db::Record& rec) { m.read_side_record("Categories", rec); });
  if (r) r = scan(d, "Data Type Archive IDs", [&](const db::Record& rec) { m.read_side_record("Data Type Archive IDs", rec); });
  if (r) r = scan(d, "Calling Conventions", [&](const db::Record& rec) { m.read_side_record("Calling Conventions", rec); });
  for (const std::string_view table : kTypeTables) {
    if (r) r = scan(d, table, [&](const db::Record& rec) { add(m.read_type(table, rec)); });
  }
  if (r) {
    // A typedef's default settings (SettingsDBAdapterV1): its pointer's type, mask and component offset.
    std::map<std::int64_t, std::string> names;
    r = scan(d, "Default Settings Names", [&](const db::Record& rec) { names[rec.key.integer] = rec.values.at(0).bytes; });
    if (r) {
      r = scan(d, "Default Settings", [&](const db::Record& rec) {  // association, name index, long, string
        const auto name = names.find(rec.values.at(1).integer);
        if (name == names.end()) return;
        const auto it = m.records_.by_id.find(rec.values.at(0).integer);
        if (it == m.records_.by_id.end()) return;
        DataTypeRecord& t = *it->second;
        const db::Value& text = rec.values.at(3);
        if (!text.null) {
          t.settings.emplace_back(name->second, text.bytes);
        } else {
          t.settings.emplace_back(name->second, rec.values.at(2).integer);
        }
        if (t.kind != TypeKind::Typedef) return;
        if (name->second == "ptr_type") t.pointer_type = static_cast<int>(rec.values.at(2).integer);
        if (name->second == "offset_mask") t.offset_mask = rec.values.at(2).integer;
        if (name->second == "component_offset") t.component_offset = rec.values.at(2).integer;
      });
    }
  }
  if (r) r = scan(d, "Component Data Types", [&](const db::Record& rec) { m.read_member("Component Data Types", rec); });
  if (r) r = scan(d, "Enumeration Values", [&](const db::Record& rec) { m.read_member("Enumeration Values", rec); });
  if (r) r = scan(d, "Function Parameters", [&](const db::Record& rec) { m.read_member("Function Parameters", rec); });
  if (!r) return std::unexpected(r.error());
  for (DataTypeRecord& t : m.records_.store) {
    std::ranges::stable_sort(t.components, {}, &TypeComponent::ordinal);
    std::ranges::stable_sort(t.params, {}, &TypeParameter::ordinal);
    m.check_targets(t);
  }
  m.compute_alignments();
  return m;
}

void DataTypeManager::compute_alignments() {
  // CompositeDB.getAlignment works out what an older record doesn't hold. Once each, so readers
  // never compute (the manager is read from more than one thread).
  for (DataTypeRecord* t : records_.order) {
    if (t->kind == TypeKind::Composite && t->alignment <= 0) t->computed_alignment = 0;
  }
  for (DataTypeRecord* t : records_.order) {
    if (t->kind == TypeKind::Composite && t->alignment <= 0) t->computed_alignment = composite_alignment(*t, 0);
  }
}

int DataTypeManager::composite_alignment(const DataTypeRecord& t, int depth) const {
  const compat::DataOrganization& org = *org_;
  // CompositeDB.getNonPackedAlignment: the minimum alignment, else 1.
  const int minimum = t.min_alignment < 0 ? org.machine_alignment : t.min_alignment;
  if (t.packing < 0) return minimum == 0 ? 1 : minimum;
  if (t.is_union) {
    // CompositeAlignmentHelper.getAlignment.
    int lcm = 1;
    for (const TypeComponent& c : t.components) {
      const auto bits = bitfield(c.type);
      // Zero-length bit-fields don't count in a union but under Microsoft's rules.
      if (bits && bits->bit_size == 0 && !org.bitfield_ms_convention) continue;
      const int a = layout::packed_alignment(alignment(c.type, depth + 1), t.packing);
      if (a != 0) lcm = layout::least_common_multiple(lcm, a);
    }
    if (minimum != 0 && lcm % minimum != 0) lcm = layout::least_common_multiple(lcm, minimum);
    return org.absolute_max_alignment == 0 || lcm < org.absolute_max_alignment ? lcm : org.absolute_max_alignment;
  }
  // AlignedStructurePacker.packComponents, as AlignedStructureInspector runs it.
  std::vector<layout::Packed> items(t.components.size());
  for (std::size_t i = 0; i < t.components.size(); ++i) {
    const TypeComponent& c = t.components[i];
    layout::Packed& p = items[i];
    p.offset = c.offset;
    p.length = c.length;
    p.ordinal = c.ordinal;
    if (const auto bits = bitfield(c.type)) {
      p.bitfield = true;
      p.base_size = bits->base ? length(*bits->base, depth + 1) : org.int_size;
      p.base_alignment = bits->base ? alignment(*bits->base, depth + 1) : size_alignment(org.int_size);
      p.bits = std::min(8 * p.base_size, bits->bit_size);
      p.bit_offset = bits->bit_offset;
    } else if (c.type == kDefaultId) {
      // A default component packs as undefined1.
      p.alignment = size_alignment(1);
      p.size = 1;
    } else {
      p.alignment = alignment(c.type, depth + 1);
      p.size = zero_length(c.type) ? 0 : aligned_length(c.type);
      if (p.size < 0) p.size = c.length;
    }
  }
  layout::Packer packer(t.packing, org);
  for (std::size_t i = 0; i < items.size(); ++i) packer.add(items[i], i + 1 == items.size());
  int align = packer.result().second;
  if (t.min_alignment != 0) align = std::max(align, minimum);
  return align;
}

DataTypeRecord DataTypeManager::read_type(std::string_view table, const db::Record& rec) const {
  DataTypeRecord t;
  if (table == "Built-in datatypes") {
    t.id = rec.key.integer;  // built-in ids carry kind 0
    t.kind = TypeKind::Builtin;
    t.name = rec.values.at(0).bytes;
    t.category = rec.values.at(2).integer;
    t.source_archive = kBuiltinArchive;
    const auto& builtins = profile_->builtins;
    const std::string_view cls = compat::translated_class(rec.values.at(1).bytes);
    auto it = std::ranges::lower_bound(builtins, cls, {}, &compat::BuiltinType::class_name);
    if (it != builtins.end() && it->class_name == cls) t.builtin = &*it;
  } else if (table == "Pointers") {  // V2: target, category, length (byte)
    t.id = tagged(TypeKind::Pointer, rec.key.integer);
    t.kind = TypeKind::Pointer;
    t.target = rec.values.at(0).integer;
    t.category = rec.values.at(1).integer;
    t.length = static_cast<int>(static_cast<std::int8_t>(rec.values.at(2).integer));
  } else if (table == "Arrays") {  // V1: element, dimension, element length, category
    t.id = tagged(TypeKind::Array, rec.key.integer);
    t.kind = TypeKind::Array;
    t.target = rec.values.at(0).integer;
    t.count = static_cast<int>(rec.values.at(1).integer);
    t.length = static_cast<int>(rec.values.at(2).integer);
    t.category = rec.values.at(3).integer;
  } else if (table == "Typedefs") {  // V2: base, flags, name, category, archive …
    t.id = tagged(TypeKind::Typedef, rec.key.integer);
    t.kind = TypeKind::Typedef;
    t.target = rec.values.at(0).integer;
    t.flags = static_cast<int>(rec.values.at(1).integer);
    t.name = rec.values.at(2).bytes;
    t.category = rec.values.at(3).integer;
    t.source_archive = rec.values.at(4).integer;
    t.universal_id = rec.values.at(5).integer;
    t.source_sync = rec.values.at(6).integer;
    t.last_change = rec.values.at(7).integer;
  } else if (table == "Composite Data Types") {
    read_composite(rec, t);
  } else if (table == "Enumeration Data Types") {  // V1: name, comment, category, size, archive …
    t.id = tagged(TypeKind::Enum, rec.key.integer);
    t.kind = TypeKind::Enum;
    t.name = rec.values.at(0).bytes;
    t.category = rec.values.at(2).integer;
    t.length = static_cast<int>(rec.values.at(3).integer);
    t.source_archive = rec.values.at(4).integer;
    t.universal_id = rec.values.at(5).integer;
    t.source_sync = rec.values.at(6).integer;
    t.last_change = rec.values.at(7).integer;
    t.description = opt(rec.values.at(1));
  } else {  // Function Definitions, V2: name, comment, category, return type, flags, convention, archive …
    t.id = tagged(TypeKind::FunctionDef, rec.key.integer);
    t.kind = TypeKind::FunctionDef;
    t.name = rec.values.at(0).bytes;
    if (!rec.values.at(1).null) t.comment = rec.values.at(1).bytes;
    t.category = rec.values.at(2).integer;
    t.target = rec.values.at(3).integer;
    t.flags = static_cast<int>(rec.values.at(4).integer);
    t.calling_convention = static_cast<int>(rec.values.at(5).integer) & 0xff;
    t.source_archive = rec.values.at(6).integer;
    t.universal_id = rec.values.at(7).integer;
    t.source_sync = rec.values.at(8).integer;
    t.last_change = rec.values.at(9).integer;
  }
  return t;
}

void DataTypeManager::read_side_record(std::string_view table, const db::Record& rec) {
  if (table == "Categories") {
    categories_[rec.key.integer] = {rec.values.at(0).bytes, rec.values.at(1).integer};
  } else if (table == "Data Type Archive IDs") {  // V0: domain file id, name, type, sync time, dirty
    archives_[rec.key.integer] = {.id = rec.key.integer,
                                  .name = rec.values.at(1).bytes,
                                  .type = static_cast<int>(rec.values.at(2).integer),
                                  .domain_file_id = opt(rec.values.at(0)),
                                  .last_sync = rec.values.at(3).integer,
                                  .dirty = rec.values.at(4).integer != 0};
  } else {
    conventions_[static_cast<int>(rec.key.integer)] = rec.values.at(0).bytes;
  }
}

void DataTypeManager::read_member(std::string_view table, const db::Record& rec) {
  if (table == "Component Data Types") {
    if (auto it = records_.by_id.find(tagged(TypeKind::Composite, rec.values.at(0).integer)); it != records_.by_id.end()) it->second->components.push_back(read_component(rec));
  } else if (table == "Enumeration Values") {  // V1: name, value, enum id, comment
    if (auto it = records_.by_id.find(tagged(TypeKind::Enum, rec.values.at(2).integer)); it != records_.by_id.end()) {
      it->second->values.emplace_back(rec.values.at(0).bytes, rec.values.at(1).integer);
      it->second->value_comments.push_back(opt(rec.values.at(3)));
    }
  } else if (auto it = records_.by_id.find(tagged(TypeKind::FunctionDef, rec.values.at(0).integer)); it != records_.by_id.end()) {
    // Function Parameters, V1: parent, type, name, comment, ordinal, length
    it->second->params.push_back({rec.values.at(1).integer, opt(rec.values.at(2)), static_cast<int>(rec.values.at(4).integer),
                                         static_cast<int>(rec.values.at(5).integer), rec.key.integer, opt(rec.values.at(3))});
  }
}

void DataTypeManager::check_targets(DataTypeRecord& t) const {
  // DataTypeManagerDB.getDataType gives null for ids it can't resolve: typedefs, arrays,
  // return types and parameters then use the default type, pointers point to nothing.
  const auto known = [&](std::int64_t id) {
    return id == kDefaultId || id == kBadId || kind_of(id) == TypeKind::BitField || records_.by_id.contains(id);
  };
  if (t.kind == TypeKind::Typedef || t.kind == TypeKind::Array || t.kind == TypeKind::FunctionDef) {
    if (!known(t.target)) t.target = kDefaultId;
  } else if (t.kind == TypeKind::Pointer && t.target != kNullId && !known(t.target)) {
    t.target = kNullId;
  }
  for (auto& p : t.params) {
    if (!known(p.type)) p.type = kDefaultId;
  }
}

bool DataTypeManager::apply_changes(const std::vector<db::RecordChange>& records) {
  // What a load reads, in its order; the rest of a change list isn't the types'.
  const auto is_type_table = [](std::string_view t) { return std::ranges::find(kTypeTables, t) != std::end(kTypeTables); };
  const auto is_member_table = [](std::string_view t) { return t == "Component Data Types" || t == "Function Parameters"; };
  const auto is_side_table = [](std::string_view t) { return t == "Categories" || t == "Data Type Archive IDs" || t == "Calling Conventions"; };
  for (const db::RecordChange& c : records) {
    // Settings, enum values and anything deleted have a load start again (a deleted type could
    // leave others pointing at what a load would call unknown).
    if (c.table == "Default Settings" || c.table == "Default Settings Names" || c.table == "Enumeration Values") return false;
    if ((is_type_table(c.table) || is_side_table(c.table)) && !c.after) return false;
  }
  std::set<std::int64_t> touched;
  std::vector<std::int64_t> added;
  // New types, merged in after: one pass over the rest however many a change adds.
  std::vector<DataTypeRecord> fresh;
  std::map<std::int64_t, std::size_t> fresh_index;
  bool listing = false, renamed = false;
  for (const db::RecordChange& c : records) {
    if (is_side_table(c.table)) {
      // A new category or archive changes no type's path; a changed one may.
      renamed = renamed || c.before.has_value();
      read_side_record(c.table, *c.after);
      listing = true;
    } else if (is_type_table(c.table)) {
      DataTypeRecord t = read_type(c.table, *c.after);
      touched.insert(t.id);
      if (const auto it = fresh_index.find(t.id); it != fresh_index.end()) {
        fresh[it->second] = std::move(t);
        continue;
      }
      if (const auto it = records_.by_id.find(t.id); it != records_.by_id.end()) {
        // Its members and settings aren't in its own record.
        DataTypeRecord& old = *it->second;
        // What a path is made of: a name and category; a pointer's or array's name is its
        // target's and its own length or count; an array of a typedef or enum shows its
        // length when that isn't positive. A structure's length (never below 1) and a
        // function definition's return type are in no name.
        const bool named_from_target = t.kind == TypeKind::Pointer || t.kind == TypeKind::Array || t.kind == TypeKind::Typedef || t.kind == TypeKind::Enum;
        if (t.name != old.name || t.category != old.category ||
            (named_from_target && (t.target != old.target || t.count != old.count || t.length != old.length))) {
          renamed = listing = true;
        }
        t.components = std::move(old.components);
        t.params = std::move(old.params);
        t.values = std::move(old.values);
        t.value_comments = std::move(old.value_comments);
        t.settings = std::move(old.settings);
        t.pointer_type = old.pointer_type;
        t.offset_mask = old.offset_mask;
        t.component_offset = old.component_offset;
        old = std::move(t);
        continue;
      }
      fresh_index[t.id] = fresh.size();
      added.push_back(t.id);
      fresh.push_back(std::move(t));
      listing = true;
    }
  }
  if (!fresh.empty()) {
    // Where a load puts them: its table's records come in table order, each table's by key.
    const auto rank = [](const DataTypeRecord* r) { return std::pair{table_rank(r->kind), r->id}; };
    const auto middle = static_cast<std::ptrdiff_t>(records_.order.size());
    for (DataTypeRecord& t : fresh) {
      DataTypeRecord& kept = records_.store.emplace_back(std::move(t));
      records_.by_id[kept.id] = &kept;
      records_.order.push_back(&kept);
    }
    std::ranges::sort(records_.order.begin() + middle, records_.order.end(), {}, rank);
    std::ranges::inplace_merge(records_.order, records_.order.begin() + middle, {}, rank);
  }
  for (const db::RecordChange& c : records) {
    if (!is_member_table(c.table)) continue;
    const bool component = c.table == "Component Data Types";
    const TypeKind parent_kind = component ? TypeKind::Composite : TypeKind::FunctionDef;
    if (c.before) {
      if (auto it = records_.by_id.find(tagged(parent_kind, c.before->values.at(0).integer)); it != records_.by_id.end()) {
        DataTypeRecord& t = *it->second;
        if (component) {
          std::erase_if(t.components, [&](const TypeComponent& k) { return k.key == c.key.integer; });
        } else {
          std::erase_if(t.params, [&](const TypeParameter& k) { return k.key == c.key.integer; });
        }
      }
    }
    if (c.after) {
      if (auto it = records_.by_id.find(tagged(parent_kind, c.after->values.at(0).integer)); it != records_.by_id.end()) {
        DataTypeRecord& t = *it->second;
        // A load's order: by key, then stably by ordinal.
        if (component) {
          const TypeComponent k = read_component(*c.after);
          t.components.insert(std::ranges::upper_bound(t.components, k, [](const TypeComponent& a, const TypeComponent& b) {
                                return a.ordinal != b.ordinal ? a.ordinal < b.ordinal : a.key < b.key;
                              }),
                              k);
        } else {
          read_member(c.table, *c.after);
          std::ranges::stable_sort(t.params, [](const TypeParameter& a, const TypeParameter& b) { return a.ordinal != b.ordinal ? a.ordinal < b.ordinal : a.key < b.key; });
          touched.insert(t.id);
        }
      }
    }
  }
  for (const std::int64_t id : touched) check_targets(*records_.by_id.at(id));
  // What each changed type is laid out from, for type_users.
  users_stale_.insert(touched.begin(), touched.end());
  users_stale_.insert(added.begin(), added.end());
  for (const db::RecordChange& c : records) {
    if (!is_member_table(c.table)) continue;
    const TypeKind parent_kind = c.table == "Component Data Types" ? TypeKind::Composite : TypeKind::FunctionDef;
    for (const auto* r : {&c.before, &c.after}) {
      if (*r) users_stale_.insert(tagged(parent_kind, (**r).values.at(0).integer));
    }
  }
  compute_alignments();
  if (listing) {
    listed_.value.reset();
    structures_.value.clear();
  }
  if (renamed) {
    by_base_name_.reset();
  } else if (by_base_name_ && !added.empty()) {
    // named_like's index takes the new types in where a fresh one would have them: by name and
    // path within their base name, a listed (reachable) named type each.
    for (const std::int64_t id : added) {
      const DataTypeRecord& t = *records_.by_id.at(id);
      if (t.name.empty() || !reachable(t.category)) continue;
      std::vector<std::int64_t>& list = (*by_base_name_)[std::string(without_conflict(t.name))];
      const auto key = std::pair{t.name, path(t.id)};
      list.insert(std::ranges::upper_bound(list, key, {}, [&](std::int64_t r) { return std::pair{records_.by_id.at(r)->name, path(r)}; }), t.id);
    }
  }
  if (renamed) {
    by_name_.reset();
    by_path_.reset();
  } else if (by_name_) {
    for (const std::int64_t id : added) {
      const DataTypeRecord& t = *records_.by_id.at(id);
      if (!t.name.empty()) (*by_name_)[t.name].push_back(t.id);
      (*by_path_)[path(t.id)].push_back(t.id);
    }
  }
  return true;
}

std::vector<std::int64_t> DataTypeManager::types_used_by(const DataTypeRecord& t) const {
  // What a type is laid out from: a typedef's or an array's target, a composite's members (a
  // bit-field's base too). A pointer's size isn't its target's.
  std::vector<std::int64_t> out;
  const auto use = [&](std::int64_t used) {
    out.push_back(used);
    if (type_kind(used) == TypeKind::BitField) {
      if (const auto b = bitfield(used); b && b->base) out.push_back(*b->base);
    }
  };
  if (t.kind == TypeKind::Typedef || t.kind == TypeKind::Array) use(t.target);
  for (const TypeComponent& k : t.components) use(k.type);
  return out;
}

const std::unordered_map<std::int64_t, std::vector<std::int64_t>>& DataTypeManager::type_users() const {
  const auto drop = [&](std::int64_t by) {
    const auto old = uses_of_.find(by);
    if (old == uses_of_.end()) return;
    for (const std::int64_t used : old->second) {
      if (const auto it = users_->find(used); it != users_->end()) std::erase(it->second, by);
    }
    uses_of_.erase(old);
  };
  const auto add = [&](const DataTypeRecord& t) {
    std::vector<std::int64_t> used = types_used_by(t);
    for (const std::int64_t u : used) (*users_)[u].push_back(t.id);
    uses_of_[t.id] = std::move(used);
  };
  if (!users_) {
    users_.emplace();
    uses_of_.clear();
    for (const DataTypeRecord* t : records_.order) add(*t);
  } else {
    for (const std::int64_t id : users_stale_) {
      drop(id);
      if (const auto it = records_.by_id.find(id); it != records_.by_id.end()) add(*it->second);
    }
  }
  users_stale_.clear();
  return *users_;
}

std::set<std::int64_t> DataTypeManager::affected_by(const std::vector<db::RecordChange>& records) const {
  std::set<std::int64_t> out;
  for (const db::RecordChange& c : records) {
    if (std::ranges::find(kTypeTables, c.table) != std::end(kTypeTables)) {
      out.insert(read_type(c.table, c.after ? *c.after : *c.before).id);
    } else if (c.table == "Component Data Types" || c.table == "Function Parameters") {
      const TypeKind parent = c.table == "Component Data Types" ? TypeKind::Composite : TypeKind::FunctionDef;
      for (const auto* r : {&c.before, &c.after}) {
        if (*r) out.insert(tagged(parent, (**r).values.at(0).integer));
      }
    }
  }
  if (out.empty()) return out;
  const auto& users = type_users();
  std::vector<std::int64_t> work(out.begin(), out.end());
  while (!work.empty()) {
    const std::int64_t id = work.back();
    work.pop_back();
    const auto it = users.find(id);
    if (it == users.end()) continue;
    for (const std::int64_t by : it->second) {
      if (out.insert(by).second) work.push_back(by);
    }
  }
  return out;
}

std::vector<std::string> DataTypeManager::category_paths() const {
  std::vector<std::string> out{"/"};
  for (const auto& [id, entry] : categories_) {
    if (id != 0 && reachable(id)) out.push_back(category_path(id));
  }
  std::ranges::sort(out);
  out.erase(std::ranges::unique(out).begin(), out.end());
  return out;
}

bool DataTypeManager::reachable(std::int64_t category) const {
  for (int depth = 0; depth < kMaxDepth; ++depth) {
    if (category == 0) return true;
    auto it = categories_.find(category);
    if (it == categories_.end()) return false;
    category = it->second.second;
  }
  return false;
}

bool is_type_table(std::string_view table) {
  if (std::ranges::find(kTypeTables, table) != std::end(kTypeTables)) return true;
  return table == "Component Data Types" || table == "Function Parameters" || table == "Enumeration Values" || table == "Categories" ||
         table == "Data Type Archive IDs" || table == "Calling Conventions" || table == "Default Settings" || table == "Default Settings Names";
}

std::string_view without_conflict(std::string_view name) {
  const std::size_t at = name.rfind(".conflict");
  if (at == std::string_view::npos) return name;
  std::string_view rest = name.substr(at + 9);
  if (rest.starts_with("_")) rest.remove_prefix(1);
  if (!std::all_of(rest.begin(), rest.end(), [](char c) { return c >= '0' && c <= '9'; })) return name;
  if (rest.empty() && name.size() > at + 9) return name;  // "_" with no digits
  return name.substr(0, at);
}

const std::vector<const DataTypeRecord*>& DataTypeManager::structures_named(const std::string& name) const {
  static const std::vector<const DataTypeRecord*> none;
  if (structures_.value.empty()) {
    for (const DataTypeRecord* t : listed()) {
      if (t->kind == TypeKind::Composite && !t->is_union) structures_.value[std::string(without_conflict(t->name))].push_back(t);
    }
  }
  const auto it = structures_.value.find(name);
  return it == structures_.value.end() ? none : it->second;
}

const std::vector<const DataTypeRecord*>& DataTypeManager::listed() const {
  if (listed_.value) return *listed_.value;
  // DataTypeManagerDB.getDataTypesInCategory reads the tables in this order, each by key,
  // and CategoryDB keeps the last type of each name.
  const auto rank = [](TypeKind k) {
    switch (k) {
      case TypeKind::Builtin: return 0;
      case TypeKind::Typedef: return 1;
      case TypeKind::Composite: return 2;
      case TypeKind::FunctionDef: return 3;
      case TypeKind::Enum: return 4;
      case TypeKind::Pointer: return 5;
      default: return 6;
    }
  };
  std::vector<const DataTypeRecord*> order;
  for (const DataTypeRecord* t : records_.order) {
    if (reachable(t->category)) order.push_back(t);
  }
  std::ranges::stable_sort(order, [&](const DataTypeRecord* a, const DataTypeRecord* b) {
    return std::pair(rank(a->kind), a->id) < std::pair(rank(b->kind), b->id);
  });
  std::map<std::string, const DataTypeRecord*> by_path;
  for (const DataTypeRecord* t : order) by_path[path(t->id)] = t;
  std::vector<const DataTypeRecord*> out;
  out.reserve(by_path.size());
  for (const auto& [path, t] : by_path) out.push_back(t);
  listed_.value = std::move(out);
  return *listed_.value;
}

const DataTypeRecord* DataTypeManager::find(std::int64_t id) const {
  auto it = records_.by_id.find(id);
  return it == records_.by_id.end() ? nullptr : it->second;
}

std::string DataTypeManager::category_path(std::int64_t category) const {
  std::vector<std::string> parts;
  for (int depth = 0; category != 0 && depth < kMaxDepth; ++depth) {
    auto it = categories_.find(category);
    if (it == categories_.end()) break;
    // CategoryPath.getPath escapes the delimiter inside each name.
    std::string part;
    for (char c : it->second.first) {
      if (c == '/') part += '\\';
      part += c;
    }
    parts.push_back(std::move(part));
    category = it->second.second;
  }
  std::string out;
  for (auto it = parts.rbegin(); it != parts.rend(); ++it) out += "/" + *it;
  return out.empty() ? "/" : out;
}

std::string DataTypeManager::name(std::int64_t id) const { return name(id, 0); }
std::string DataTypeManager::display_name(std::int64_t id) const { return name(id, 0, true); }
int DataTypeManager::length(std::int64_t id) const { return length(id, 0); }
int DataTypeManager::alignment(std::int64_t id) const { return alignment(id, 0); }

std::string DataTypeManager::name(std::int64_t id, int depth, bool display) const {
  if (id == kDefaultId) return "undefined";
  if (id == kBadId) return "-BAD-";
  if (depth > kMaxDepth) return "?";
  if (kind_of(id) == TypeKind::BitField) {
    BitField b = decode_bitfield(id);
    b.base = valid_bitfield_base(b.base);
    return (b.base == kNullId ? std::string("int") : name(b.base, depth + 1, display)) + ":" + std::to_string(b.bit_size);
  }
  const DataTypeRecord* t = find(id);
  if (t == nullptr) return "-BAD-";
  switch (t->kind) {
    case TypeKind::Pointer: {
      const std::string bits = t->length > 0 ? std::to_string(8 * t->length) : std::string();
      if (t->target == kNullId) return "pointer" + bits;
      return name(t->target, depth + 1, display) + " *" + (display ? std::string() : bits);
    }
    case TypeKind::Array: {
      // DataTypeUtilities.getName(array, true): the base type, " {n} " for dynamic bases,
      // then every dimension, outermost first.
      const DataTypeRecord* a = t;
      std::string dims;
      int element_length = a->length;
      for (int i = 0; a != nullptr && a->kind == TypeKind::Array && i < kMaxDepth; ++i) {
        dims += "[" + std::to_string(a->count) + "]";
        element_length = a->length;
        const DataTypeRecord* next = find(a->target);
        if (next == nullptr || next->kind != TypeKind::Array) {
          std::string base = name(a->target, depth + 1, display);
          if (!display && length(a->target, depth + 1) <= 0) base += " {" + std::to_string(element_length) + "} ";
          return base + dims;
        }
        a = next;
      }
      return "?";
    }
    default: return t->name;
  }
}

std::vector<const DataTypeRecord*> DataTypeManager::named_like(std::string_view name) const {
  if (!by_base_name_) {
    by_base_name_.emplace();
    for (const DataTypeRecord* t : listed()) {
      if (!t->name.empty()) (*by_base_name_)[std::string(without_conflict(t->name))].push_back(t->id);
    }
    for (auto& [base, list] : *by_base_name_) {
      std::ranges::stable_sort(list, [&](std::int64_t a, std::int64_t b) {
        return std::pair{records_.by_id.at(a)->name, path(a)} < std::pair{records_.by_id.at(b)->name, path(b)};
      });
    }
  }
  std::vector<const DataTypeRecord*> out;
  const auto it = by_base_name_->find(std::string(without_conflict(name)));
  if (it == by_base_name_->end()) return out;
  for (const std::int64_t id : it->second) {
    if (const auto at = records_.by_id.find(id); at != records_.by_id.end()) out.push_back(at->second);
  }
  return out;
}

const DataTypeRecord* DataTypeManager::listed_named(std::string_view text) const {
  if (!by_name_) {
    by_name_.emplace();
    by_path_.emplace();
    for (const DataTypeRecord* t : records_.order) {
      if (!t->name.empty()) (*by_name_)[t->name].push_back(t->id);
      (*by_path_)[path(t->id)].push_back(t->id);
    }
  }
  // listed() keeps, of the types in reachable categories, the last of each path in table order
  // (built-ins, typedefs, composites, function definitions, enums, pointers, the rest), by id;
  // and lists them by path.
  const auto rank = [](const DataTypeRecord& t) {
    switch (t.kind) {
      case TypeKind::Builtin: return std::pair{0, t.id};
      case TypeKind::Typedef: return std::pair{1, t.id};
      case TypeKind::Composite: return std::pair{2, t.id};
      case TypeKind::FunctionDef: return std::pair{3, t.id};
      case TypeKind::Enum: return std::pair{4, t.id};
      case TypeKind::Pointer: return std::pair{5, t.id};
      default: return std::pair{6, t.id};
    }
  };
  const auto listed_for = [&](const std::string& p) -> const DataTypeRecord* {
    const auto it = by_path_->find(p);
    if (it == by_path_->end()) return nullptr;
    const DataTypeRecord* best = nullptr;
    for (const std::int64_t id : it->second) {
      const DataTypeRecord* t = find(id);
      if (t != nullptr && reachable(t->category) && (best == nullptr || rank(*best) < rank(*t))) best = t;
    }
    return best;
  };
  const DataTypeRecord* found = nullptr;
  std::string found_path;
  const auto consider = [&](const DataTypeRecord* t, const std::string& p) {
    if (t != nullptr && (found == nullptr || p < found_path)) {
      found = t;
      found_path = p;
    }
  };
  const std::string wanted(text);
  if (const DataTypeRecord* t = listed_for(wanted)) consider(t, wanted);
  if (const auto it = by_name_->find(wanted); it != by_name_->end()) {
    for (const std::int64_t id : it->second) {
      const std::string p = path(id);
      if (listed_for(p) == find(id)) consider(find(id), p);
    }
  }
  return found;
}

std::string DataTypeManager::path(std::int64_t id) const {
  if (id == kDefaultId || id == kBadId || kind_of(id) == TypeKind::BitField) return "/" + name(id);
  const DataTypeRecord* t = find(id);
  if (t == nullptr) return "/" + name(id);
  const std::string cat = category_path(t->category);
  return (cat == "/" ? "" : cat) + "/" + name(id);
}

int DataTypeManager::size_alignment(int size) const {
  // DataOrganizationImpl.getSizeAlignment: the largest mapped size <= size, else the
  // default alignment; never above the absolute maximum.
  int a = org_->default_alignment;
  int best = -1;
  for (const auto& e : org_->size_alignment) {
    if (e.size <= size && e.size > best) {
      best = e.size;
      a = e.alignment;
    }
  }
  if (org_->absolute_max_alignment != 0) a = std::min(a, org_->absolute_max_alignment);
  return a;
}

int DataTypeManager::length(std::int64_t id, int depth) const {
  if (id == kDefaultId) return 1;
  if (depth > kMaxDepth) return -1;
  if (kind_of(id) == TypeKind::BitField) {
    // BitFieldDataType.getMinimumStorageSize: the bytes its bits lie in, not its base's.
    BitField b = decode_bitfield(id);
    b.base = valid_bitfield_base(b.base);
    const int bits = std::min(b.bit_size, 8 * (b.base == kNullId ? org_->int_size : length(b.base, depth + 1)));
    return bits <= 0 ? 1 : (bits + b.bit_offset % 8 + 7) / 8;
  }
  const DataTypeRecord* t = find(id);
  if (t == nullptr) return -1;
  switch (t->kind) {
    case TypeKind::Builtin:
      return t->builtin != nullptr && static_cast<std::size_t>(org_index_) < t->builtin->length.size()
                 ? t->builtin->length[static_cast<std::size_t>(org_index_)]
                 : -1;
    case TypeKind::Pointer: return t->length > 0 ? t->length : org_->pointer_size;
    case TypeKind::Array: {
      // ArrayDB.getElementLength: a fixed-length element's aligned length, else the stored one.
      if (t->count == 0) return 1;  // "0-length datatype instance not supported"
      const int el = length(t->target, depth + 1);
      return java_int::mul(t->count, el > 0 ? aligned_length(t->target) : t->length);
    }
    case TypeKind::Typedef: return length(t->target, depth + 1);
    case TypeKind::FunctionDef: return -1;
    case TypeKind::Composite: return t->length == 0 ? 1 : t->length;  // "positive length required"
    case TypeKind::Enum:
    default: return t->length;
  }
}

int DataTypeManager::alignment(std::int64_t id, int depth) const {
  if (depth > kMaxDepth) return 1;
  if (kind_of(id) == TypeKind::BitField) {
    BitField b = decode_bitfield(id);
    b.base = valid_bitfield_base(b.base);
    return b.base == kNullId ? size_alignment(org_->int_size) : alignment(b.base, depth + 1);
  }
  const DataTypeRecord* t = find(id);
  if (id == kDefaultId || t == nullptr) return size_alignment(1);
  switch (t->kind) {
    case TypeKind::Builtin:
      return t->builtin != nullptr && static_cast<std::size_t>(org_index_) < t->builtin->alignment.size()
                 ? t->builtin->alignment[static_cast<std::size_t>(org_index_)]
                 : 1;
    // DataTypeDB.getAlignment: 1 for a negative length (an array whose int length wrapped).
    case TypeKind::Typedef:
    case TypeKind::Array: return length(id, depth) < 0 ? 1 : alignment(t->target, depth + 1);
    case TypeKind::Composite: return t->alignment > 0 ? t->alignment : t->computed_alignment > 0 ? t->computed_alignment : composite_alignment(*t, depth);
    case TypeKind::FunctionDef: return 1;
    case TypeKind::Pointer: return pointer_alignment(length(id, depth));
    case TypeKind::Enum:
    default: {
      const int len = length(id, depth);
      return len <= 0 ? 1 : size_alignment(len);
    }
  }
}

int DataTypeManager::aligned_length(std::int64_t id) const {
  const std::int64_t base = typedef_base(id);
  const DataTypeRecord* t = find(base);
  if (base == kDefaultId) return 1;  // DefaultDataType: one byte, aligned to one
  if (t != nullptr && t->kind == TypeKind::Builtin && t->builtin != nullptr &&
      static_cast<std::size_t>(org_index_) < t->builtin->aligned_length.size()) {
    return t->builtin->aligned_length[static_cast<std::size_t>(org_index_)];
  }
  return length(base);
}

int DataTypeManager::metatype(std::int64_t id) const {
  const std::int64_t base = typedef_base(id);
  if (kind_of(base) == TypeKind::BitField) return kMetaUnknown;
  const DataTypeRecord* t = find(base);
  if (t == nullptr) return kMetaUnknown;  // DefaultDataType is none of getMetatype's classes
  switch (t->kind) {
    case TypeKind::Builtin: return t->builtin != nullptr ? t->builtin->metatype : kMetaUnknown;
    case TypeKind::Pointer: return kMetaPtr;
    case TypeKind::Array: return kMetaArray;
    case TypeKind::Composite: return t->is_union ? kMetaUnion : kMetaStruct;
    case TypeKind::FunctionDef: return kMetaCode;
    case TypeKind::Enum: {
      // EnumValues.computeSignedness: SIGNED when some value is negative and none is too
      // big for a signed value of the enum's size.
      if (t->values.empty()) return kMetaUint;
      std::int64_t lo = t->values.front().second, hi = lo;
      for (const auto& [n, v] : t->values) {
        lo = std::min(lo, v);
        hi = std::max(hi, v);
      }
      const int len = t->length;
      const std::int64_t max_signed = len >= 8 ? std::numeric_limits<std::int64_t>::max() : (std::int64_t{1} << (8 * len - 1)) - 1;
      return lo < 0 && hi <= max_signed ? kMetaInt : kMetaUint;
    }
    default: return kMetaUnknown;
  }
}

bool DataTypeManager::zero_length(std::int64_t id) const {
  const DataTypeRecord* t = find(typedef_base(id));
  if (t == nullptr) return false;
  switch (t->kind) {
    case TypeKind::Builtin: return t->builtin != nullptr && t->builtin->zero_length;
    case TypeKind::Composite: return t->length == 0;
    case TypeKind::Array: return t->count == 0;
    default: return false;
  }
}

std::int64_t DataTypeManager::typedef_base(std::int64_t id) const {
  for (int depth = 0; depth < kMaxDepth; ++depth) {
    const DataTypeRecord* t = find(id);
    if (t == nullptr || t->kind != TypeKind::Typedef) return id;
    id = t->target;
  }
  return id;
}

int DataTypeManager::pointer_alignment(int len) const {
  if (len <= 0) return 1;
  const bool mapped = std::ranges::any_of(org_->size_alignment, [&](const auto& e) { return e.size == len; });
  return mapped ? size_alignment(len) : org_->default_pointer_alignment;
}

DataTypeManager::Metrics DataTypeManager::builtin_metrics(std::string_view java_class) const {
  const auto& all = profile_->builtins;
  auto it = std::ranges::lower_bound(all, java_class, {}, &compat::BuiltinType::class_name);
  Metrics m;
  if (it == all.end() || it->class_name != java_class) return m;
  const auto i = static_cast<std::size_t>(org_index_);
  if (i < it->length.size()) m.length = it->length[i];
  if (i < it->alignment.size()) m.alignment = it->alignment[i];
  if (i < it->aligned_length.size()) m.aligned_length = it->aligned_length[i];
  m.metatype = it->metatype;
  return m;
}

std::string DataTypeManager::type_category(std::int64_t id) const {
  const DataTypeRecord* t = find(id);
  if (t == nullptr || kind_of(id) == TypeKind::BitField) return "/";
  return category_path(t->category);
}

std::string DataTypeManager::source_archive_name(const DataTypeRecord& t) const {
  if (t.kind == TypeKind::Builtin || t.source_archive == kBuiltinArchive) return "BuiltInTypes";
  if (t.kind == TypeKind::Pointer || t.kind == TypeKind::Array || t.source_archive == kLocalArchive) return name_;
  auto it = archives_.find(t.source_archive);
  return it == archives_.end() ? name_ : it->second.name;
}

std::optional<SourceArchiveRecord> DataTypeManager::source_archive_of(const DataTypeRecord& t) const {
  if (t.kind == TypeKind::Pointer || t.kind == TypeKind::Array) return std::nullopt;
  if (t.kind == TypeKind::Builtin || t.source_archive == kBuiltinArchive) {
    // BuiltInSourceArchive.INSTANCE.
    return SourceArchiveRecord{.id = kBuiltinArchive, .name = "BuiltInTypes", .type = 0, .domain_file_id = std::nullopt, .last_sync = 0, .dirty = false};
  }
  const auto it = archives_.find(t.source_archive);
  if (t.source_archive == kLocalArchive || it == archives_.end()) {
    SourceArchiveRecord local = it != archives_.end() ? it->second : SourceArchiveRecord{};
    local.id = universal_id_;
    local.name = name_;
    local.type = own_kind_ ? *own_kind_ : program_ != nullptr ? 3 : 1;  // PROGRAM, or FILE for an archive opened here
    local.domain_file_id.reset();
    return local;
  }
  return it->second;
}

std::int64_t DataTypeManager::valid_bitfield_base(std::int64_t base) const {
  // getTypeDef, getEnum and getIntegerType: null where the id finds none of its kind, or a typedef
  // whose base isn't an enum or an integer.
  if (base == kNullId) return kNullId;
  std::int64_t at = base;
  for (int depth = 0; depth < kMaxDepth; ++depth) {
    const DataTypeRecord* t = find(at);
    if (t == nullptr) return kNullId;
    switch (t->kind) {
      case TypeKind::Enum: return base;
      case TypeKind::Builtin: return t->builtin != nullptr && compat::is_integer(*t->builtin) ? base : kNullId;
      case TypeKind::Typedef:  // getBaseDataType: every typedef followed
        at = t->target;
        continue;
      default: return kNullId;
    }
  }
  return kNullId;
}

std::optional<DataTypeManager::BitFieldType> DataTypeManager::bitfield(std::int64_t id) const {
  if (kind_of(id) != TypeKind::BitField) return std::nullopt;
  BitField b = decode_bitfield(id);
  b.base = valid_bitfield_base(b.base);
  BitFieldType out{b.bit_size, b.bit_offset, std::nullopt};
  if (b.base != kNullId) out.base = b.base;
  return out;
}

std::string DataTypeManager::calling_convention_name(int id) const {
  if (id == 1) return "default";
  if (id == 0) return "unknown";
  auto it = conventions_.find(id);
  return it == conventions_.end() ? "unknown" : it->second;
}

std::string DataTypeManager::prototype(const DataTypeRecord& t) const {
  std::string out;
  if ((t.flags & 2) != 0) out += "noreturn ";
  out += display_name(t.target) + " ";
  const std::string cc = calling_convention_name(t.calling_convention);
  if (cc != "unknown") out += cc + " ";
  out += t.name + "(";
  for (std::size_t i = 0; i < t.params.size(); ++i) {
    // ParameterDefinitionDB.getName: unnamed parameters are param_<ordinal + 1>.
    const auto& p = t.params[i];
    out += display_name(p.type) + " " + p.name.value_or("param_" + std::to_string(p.ordinal + 1));
    if (i + 1 < t.params.size() || (t.flags & 1) != 0) out += ", ";
  }
  if ((t.flags & 1) != 0) {
    out += "...";
  } else if (t.params.empty()) {
    out += "void";
  }
  return out + ")";
}

}  // namespace geryon::program
