// Merge Data Types: MergeDataTypeAction's merge of two of a program's enums, unions or
// structures (DataTypeUtilities.getMerger: EnumMerger, UnionMerger, StructureMerger), then
// performMerge. Ghidra's structure merge goes through an interactive dialog; Geryon's takes
// StructureMerger's rules and refuses a merge with conflicts.

#include <algorithm>
#include <format>
#include <optional>
#include <string>
#include <vector>

#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"

namespace geryon::edit {

namespace {

using K = DataType::Kind;
using Component = DataType::Component;

bool plain_undefined(const compat::BuiltinType* b) {
  return b != nullptr && ((b->repr.starts_with("Undefined") && b->repr.ends_with("DataType")) || b->class_name.ends_with(".DefaultDataType"));
}

/// Undefined.isUndefined: DEFAULT, an UndefinedN, or an array of either.
bool undefined(const DataTypePtr& t) {
  const auto one = [](const DataTypePtr& x) { return x == nullptr || x->kind == K::Default || (x->kind == K::BuiltIn && plain_undefined(x->builtin)); };
  return one(t) || (t->kind == K::Array && one(t->target));
}

bool is_default(const DataTypePtr& t) { return t == nullptr || t->kind == K::Default; }
bool is_bitfield(const DataTypePtr& t) { return t != nullptr && t->kind == K::BitField; }

/// DataType.equals of a program's types: the same stored type.
bool same(const DataTypePtr& a, const DataTypePtr& b) {
  if (a == b) return true;
  if (a == nullptr || b == nullptr) return false;
  if (a->program_id && b->program_id) return *a->program_id == *b->program_id;
  if (a->kind == K::Default && b->kind == K::Default) return true;
  return false;
}

bool blank(const std::optional<std::string>& s) { return !s || std::ranges::all_of(*s, [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }); }

/// DataTypeMerger.join.
std::optional<std::string> join(const std::optional<std::string>& a, const std::optional<std::string>& b) {
  if (blank(a)) return b;
  if (blank(b)) return a;
  if (*a == *b) return a;
  return *a + " " + *b;
}

/// What stops a merge: DataTypeMergeException.
struct Stop {
  std::string message;
};

class Merger {
 public:
  Merger(TypeMaker& m, DataTypePtr to, DataTypePtr from, bool terminate) : m_(m), to_(std::move(to)), from_(std::move(from)), terminate_(terminate) {}

  std::vector<std::string> warnings, errors;
  DataTypePtr working;

  /// merge(): the working copy of `to` with `from` merged into it.
  Result<void> run() {
    // copy(dtm) of the first; the second is the program's own (clone(dtm) of it is itself).
    if (to_->kind == K::Enum) {
      working = m_.enumeration(to_->category, to_->name, to_->length);
      working->description = to_->description;
      for (const DataType::EnumValue& v : to_->values) {
        if (auto r = m_.add_value(*working, v.name, v.value, v.comment); !r) return r;
      }
    } else {
      auto copied = m_.copy(*to_);
      if (!copied) return std::unexpected(copied.error());
      working = *copied;
    }
    try {
      if (to_->kind == K::Enum) return merge_enum();
      if (to_->kind == K::Union) return merge_union();
      return merge_structure();
    } catch (const Stop& stop) {
      errors.push_back(stop.message);
      return {};
    }
  }

 private:
  void error(std::string message) {
    // StructureMerger without terminateOnError keeps going; the others stop.
    if (terminate_ || to_->kind != K::Structure) throw Stop{std::move(message)};
    errors.push_back(std::move(message));
  }
  void warning(std::string message) { warnings.push_back(std::move(message)); }

  int length(const DataTypePtr& t) { return t == nullptr ? 1 : m_.length(*t); }

  // DataTypeMerger.canUpgrade and pickBestTypeForMerge.
  bool can_upgrade(const DataTypePtr& from, const DataTypePtr& to) {
    if (length(from) != length(to)) return false;
    if (undefined(from)) return true;
    if (from != nullptr && TypeMaker::is_integer(*from) && to != nullptr && to->kind == K::Pointer) return true;
    if (from != nullptr && to != nullptr && from->kind == K::Pointer && to->kind == K::Pointer) return can_upgrade(from->target, to->target);
    return false;
  }
  DataTypePtr pick_best(const DataTypePtr& a, const DataTypePtr& b) {
    if (length(a) != length(b)) return nullptr;
    if (can_upgrade(a, b)) return b;
    if (can_upgrade(b, a)) return a;
    return nullptr;
  }
  void merge_description() {
    std::optional<std::string> d = to_->description;
    if (blank(d)) d = from_->description;
    working->description = d;
  }
  static std::string name_of(const DataTypePtr& t) { return t == nullptr ? std::string("undefined") : TypeMaker::name_of(*t); }

  // EnumMerger.
  Result<void> merge_enum() {
    if (working->length < from_->length) working->length = from_->length;
    merge_description();
    for (const DataType::EnumValue& v : from_->values) {
      const std::optional<std::int64_t> current = TypeMaker::value_of(*working, v.name);
      if (!current) {
        if (!m_.add_value(*working, v.name, v.value, v.comment)) error("Enum conflict: one enum has negative values: one has large unsigned values");
        continue;
      }
      if (v.value != *current) error(std::format("Enums have different values for name \"{}\". {} and {}", v.name, *current, v.value));
      std::optional<std::string> comment;
      for (const DataType::EnumValue& w : working->values) {
        if (w.name == v.name) comment = w.comment;
      }
      std::erase_if(working->values, [&](const DataType::EnumValue& w) { return w.name == v.name; });
      if (auto r = m_.add_value(*working, v.name, v.value, join(comment, v.comment)); !r) return r;
    }
    return {};
  }

  // UnionMerger.
  Result<void> merge_union() {
    merge_description();
    for (const Component& c : from_->components) {
      if (c.name) {
        if (auto r = union_named(c); !r) return r;
      } else if (std::ranges::none_of(working->components, [&](const Component& w) { return same(w.type, c.type); })) {
        if (auto r = m_.add(*working, c.type, c.length, std::nullopt, std::nullopt); !r) return r;
      }
    }
    return {};
  }
  Result<void> union_named(const Component& c) {
    const auto named = std::ranges::find_if(working->components, [&](const Component& w) { return w.name == c.name; });
    if (named != working->components.end()) {
      // applySameNamedComponent.
      if (same(named->type, c.type)) {
        named->comment = join(named->comment, c.comment);
        return {};
      }
      const DataTypePtr merged = pick_best(named->type, c.type);
      if (merged != nullptr && c.length == named->length) {
        const int ordinal = named->ordinal;
        const std::optional<std::string> comment = join(named->comment, c.comment);
        const std::string first = name_of(named->type), field = named->name.value_or("");
        if (auto r = m_.delete_component(*working, ordinal); !r) return r;
        if (auto r = m_.insert(*working, ordinal, merged, c.length, c.name, comment); !r) return r;
        warning(std::format("Merging '{}' and '{}' to '{}' for member '{}'.", first, name_of(c.type), name_of(merged), field));
        return {};
      }
      error("Unions have conflicting components named " + named->name.value_or(""));
      return {};
    }
    // One unnamed of its type takes its name and comment; it's added all the same, as Java does.
    const auto unnamed = std::ranges::find_if(working->components, [&](const Component& w) { return !w.name && same(w.type, c.type); });
    if (unnamed != working->components.end()) {
      unnamed->name = c.name;
      unnamed->comment = join(unnamed->comment, c.comment);
    }
    return m_.add(*working, c.type, c.length, c.name, c.comment);
  }

  // StructureMerger.
  static bool packed(const DataType& s) { return s.packing >= 0; }
  /// getComponents: a packed one's defined components, else every ordinal's.
  std::vector<Component> all_components(const DataType& s) {
    if (packed(s)) return s.components;
    std::vector<Component> out;
    for (int i = 0; i < s.num_components; ++i) {
      if (auto c = m_.component(s, i)) out.push_back(*c);
    }
    return out;
  }
  /// The working copy's own component of that ordinal, to change in place.
  Component* own(int ordinal) {
    const auto it = std::ranges::find_if(working->components, [&](const Component& w) { return w.ordinal == ordinal; });
    return it != working->components.end() ? &*it : nullptr;
  }
  void field_names(const Component& w, const Component& o) {
    // processFieldNames.
    if (w.name && o.name && *w.name != *o.name) {
      error(std::format("Components have conflicting field names at ordinal {}, offset {}. Names: {} vs {}", w.ordinal, w.offset, *w.name, *o.name));
    }
    if (!w.name && o.name) {
      if (Component* mine = own(w.ordinal)) mine->name = o.name;
    }
  }
  void comments(const Component& w, const Component& o) {
    // processComments.
    if (blank(w.comment)) {
      if (Component* mine = own(w.ordinal)) mine->comment = o.comment;
    }
  }
  bool check_type(const Component& w, const Component& o) {
    if (!same(w.type, o.type)) {
      error(std::format("Packed components have conflicting datatypes at ordinal {}, offset {}", w.ordinal, o.offset));
      return false;
    }
    return true;
  }
  bool check_offsets(const Component& a, const Component& b) {
    if (a.offset != b.offset) {
      error(std::format("Packed components have different offsets at ordinal {}struct1 = {}, struct2 = {}", a.ordinal, a.offset, b.offset));
      return false;
    }
    return true;
  }
  Result<void> merge_structure() {
    merge_description();
    // canMergePacked: names and comments only, where every type lines up.
    bool can_pack = packed(*working);
    std::vector<Component> others = all_components(*from_), mine = all_components(*working);
    if (can_pack && others.size() != mine.size()) can_pack = false;
    for (std::size_t i = 0; can_pack && i < others.size(); ++i) {
      if (!check_type(mine[i], others[i]) || !check_offsets(mine[i], others[i])) can_pack = false;
    }
    if (can_pack) {
      for (std::size_t i = 0; i < others.size(); ++i) {
        if (check_type(mine[i], others[i]) && check_offsets(mine[i], others[i])) {
          field_names(mine[i], others[i]);
          comments(all_components(*working)[i], others[i]);
        }
      }
      return {};
    }
    if (packed(*working)) m_.set_packing_enabled(*working, false);
    // checkSizes.
    const int have = m_.length(*working), other = m_.length(*from_);
    if (have != other) warning("Structures are not the same size.");
    if (have < other) {
      if (auto r = m_.grow(*working, other - have); !r) return r;
    }
    // mergeUnpacked: getDefinedComponents.
    for (const Component& c : from_->components) {
      if (const std::optional<Component> found = corresponding(c)) {
        field_names(*found, c);
        if (const std::optional<Component> again = own_copy(found->ordinal)) comments(*again, c);
      } else if (auto r = copy_in(c); !r) {
        return r;
      }
    }
    return {};
  }
  std::optional<Component> own_copy(int ordinal) {
    if (Component* c = own(ordinal)) return *c;
    return std::nullopt;
  }
  // findCorrespondingResultComponent and isSameComponent.
  std::optional<Component> corresponding(const Component& c) {
    const std::vector<Component> there = m_.components_containing(*working, c.offset);
    if (there.empty() || is_default(there.front().type)) return std::nullopt;
    for (const Component& w : there) {
      if (w.offset != c.offset || !same(w.type, c.type)) continue;
      if (c.length > 0 || w.name == c.name) return w;
    }
    return std::nullopt;
  }
  bool undefined_space(int offset, int length) {
    for (int i = 0; i < length; ++i) {
      const std::optional<Component> at = m_.component_at(*working, offset + i);
      if (!at || !is_default(at->type)) return false;
    }
    return true;
  }
  // copyCompToWorking.
  Result<void> copy_in(const Component& c) {
    const int offset = c.offset, length = c.length;
    const std::optional<Component> there = m_.component_at(*working, offset);
    if (length == 0) {
      if (!there) {
        error(std::format("Conflict at offset {}. Existing component extends to this offset.", offset));
        return {};
      }
      return m_.insert_at_offset(*working, offset, c.type, 0, c.name, c.comment);
    }
    if (is_bitfield(c.type)) {
      // Java asks the working component's type, which there may be none of.
      if (!there) return fail(Errc::Internal, "Merge failed: no component at offset " + std::to_string(offset));
      if (is_bitfield(there->type)) return merge_bitfield(c);
    }
    if (there && !is_default(there->type)) {
      merge_types(*there, c);
      return {};
    }
    if (undefined_space(offset, length)) {
      auto placed = m_.replace_at_offset(*working, offset, c.type, this->length(c.type), c.name, c.comment);
      if (!placed) return std::unexpected(placed.error());
      return {};
    }
    if (!m_.component_at(*working, offset)) {
      error(std::format("Conflict at offset {}. Existing component extends to this offset.", offset));
    } else {
      error(std::format("Conflict at offset {}. Not enough undefined bytes to insert here.", offset));
    }
    return {};
  }
  // tryMergingDataTypes.
  void merge_types(const Component& w, const Component& c) {
    const DataTypePtr merged = pick_best(w.type, c.type);
    if (merged == nullptr) {
      error(std::format("Conflict at offset {}. Incompatible datatype already defined here.", c.offset));
      return;
    }
    warning(std::format("Merging '{}' and '{}' at offset {} to '{}'.", name_of(w.type), name_of(c.type), w.offset, name_of(merged)));
    field_names(w, c);
    const std::optional<Component> now = own_copy(w.ordinal);
    const std::optional<std::string> name = now ? now->name : w.name;
    std::optional<std::string> comment = now ? now->comment : w.comment;
    if (blank(comment)) comment = c.comment;
    if (auto r = m_.replace_at_offset(*working, w.offset, merged, w.length, name, comment); !r) error(r.error().message);
  }
  // tryMergingBitField.
  int normalized(const DataType& bits) {
    const bool big_endian = m_.organization().big_endian;
    int effective = std::min(8 * length(bits.target), bits.bit_size);
    int bit_offset = bits.bit_offset;
    if (effective == 0) {
      effective = 1;
      bit_offset = big_endian ? (bit_offset | 7) : (bit_offset & ~7);
    }
    return big_endian ? 8 * bits.storage_size - effective - bit_offset : bit_offset;
  }
  Result<void> merge_bitfield(const Component& c) {
    const DataType& bits = *c.type;
    for (const Component& w : m_.components_containing(*working, c.offset)) {
      if (!is_bitfield(w.type)) {
        error(std::format("Conflict at offset {}. Existing component exists at this offset.", c.offset));
        return {};
      }
      // BitFieldDataType.intersects, both at offset 0 as Java asks it.
      const int a = normalized(bits), b = normalized(*w.type);
      if (a < b ? a + bits.bit_size > b : b + w.type->bit_size > a) {
        error(std::format("Conflict at offset {}. Conflicting bit field exists at this offset.", c.offset));
        return {};
      }
    }
    if (auto r = m_.insert_bitfield_at(*working, c.offset, c.length, bits.bit_offset, bits.target, bits.bit_size, c.name, c.comment); !r) {
      error("Unexpected error merging bit field: " + r.error().message);
    }
    return {};
  }

  TypeMaker& m_;
  DataTypePtr to_, from_;
  bool terminate_;
};

}  // namespace

namespace {

Result<Editor::TypeMergeResult> run_merge(TypeMaker& m, std::int64_t to, std::int64_t from, bool all_conflicts) {
  if (to == from) return fail(Errc::InvalidArgument, "You can't merge a datatype with itself!");
  auto target = m.stored(to);
  if (!target) return std::unexpected(target.error());
  auto source = m.stored(from);
  if (!source) return std::unexpected(source.error());
  if (*target == nullptr || *source == nullptr) return fail(Errc::InvalidArgument, "Merge source must be a program datatype.");
  const DataType& a = **target;
  const DataType& b = **source;
  // DataTypeUtilities.getMerger.
  const auto mismatch = [&](std::string_view kind) {
    return fail(Errc::InvalidArgument, std::format("Can't merge non-{} '{}' datatype into structure '{}' ", kind, b.name, a.name));
  };
  if (a.kind == K::Structure && b.kind != K::Structure) return mismatch("structure");
  if (a.kind == K::Union && b.kind != K::Union) return mismatch("union");
  if (a.kind == K::Enum && b.kind != K::Enum) return mismatch("enum");
  if (a.kind != K::Structure && a.kind != K::Union && a.kind != K::Enum) return fail(Errc::InvalidArgument, "Merge target must be one of structure, union, or enum.");
  Merger merger(m, *target, *source, !all_conflicts);
  if (auto r = merger.run(); !r) return std::unexpected(r.error());
  return Editor::TypeMergeResult{merger.working, std::move(merger.warnings), std::move(merger.errors)};
}

}  // namespace

Result<Editor::TypeMergeResult> Editor::preview_type_merge(std::int64_t to, std::int64_t from, bool all_conflicts) {
  TypeMaker m(*this);
  return run_merge(m, to, from, all_conflicts);
}

Result<std::vector<std::string>> Editor::merge_types(std::int64_t to, std::int64_t from) {
  TypeMaker m(*this);
  auto merged = run_merge(m, to, from, false);
  if (!merged) return std::unexpected(merged.error());
  if (!merged->conflicts.empty()) return fail(Errc::InvalidArgument, merged->conflicts.front());
  // performMerge: the first takes the merge's definition, then replaces the second everywhere.
  if (auto r = m.replace_stored_with(to, merged->merged); !r) return std::unexpected(r.error());
  if (auto r = replace_type(from, TypeSpec::stored(to), false); !r) return std::unexpected(r.error());
  return std::move(merged->warnings);
}

}  // namespace geryon::edit
