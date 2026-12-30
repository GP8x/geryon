// Edits of a stored data type's members, as Ghidra's DB types make them: StructureDB.replaceAtOffset
// and add on a structure that isn't packed, UnionDB.add, and FunctionDefinitionDB's return type and
// arguments. Each reads the type as the last step left it.

#include <algorithm>
#include <chrono>
#include <set>

#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/type_layout.hh"
#include "records.hh"
#include "type_resolve.hh"
#include "type_util.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::TypeKind;

namespace {

constexpr std::string_view kComposites = "Composite Data Types";
constexpr std::string_view kComponents = "Component Data Types";
constexpr std::string_view kArrays = "Arrays";
constexpr std::string_view kTypedefs = "Typedefs";
constexpr std::string_view kFunctionDefs = "Function Definitions";
constexpr std::string_view kFunctionParameters = "Function Parameters";
constexpr std::string_view kParentChild = "DT_PARENT_CHILD";
constexpr int kKindShift = 56;
constexpr std::int64_t kComponent = 2;  // DataTypeManagerDB.COMPONENT
// Composite Data Types' columns.
constexpr std::size_t kLengthColumn = 4, kCountColumn = 6, kChangeColumn = 9;
// Component Data Types' columns.
constexpr std::size_t kSizeColumn = 5, kOrdinalColumn = 6;

std::int64_t key_of(std::int64_t kind, std::int64_t table_key) { return (kind << kKindShift) | table_key; }
std::int64_t now_ms() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }


db::Value text_or_null(const std::optional<std::string>& s) { return s ? string_value(*s) : null_of(db::FieldKind::String); }

/// A defined component, as StructureDB keeps it.
struct Part {
  std::int64_t key = 0;  ///< its record's; 0 for one not stored yet
  int offset = 0, length = 0, ordinal = 0;
  std::int64_t type = 0;
  [[nodiscard]] int end() const { return offset + length - 1; }
};

}  // namespace

Result<const program::DataTypeRecord*> Editor::stored_type(std::int64_t id, TypeKind kind) {
  const program::DataTypeRecord* t = types().find(id);
  if (t == nullptr || t->kind != kind) return fail(Errc::NotFound, "no such data type");
  return t;
}

// The built-in a type is, given by its definition or stored.
const compat::BuiltinType* Editor::builtin_of(const TypeSpec& type) {
  if (type.kind == TypeSpec::Kind::Builtin) return type.builtin;
  if (type.kind != TypeSpec::Kind::Stored || type.id == 0) return nullptr;
  const program::DataTypeRecord* t = types().find(type.id);
  return t != nullptr && t->kind == TypeKind::Builtin ? t->builtin : nullptr;
}

Result<void> Editor::unlink_parent(std::int64_t parent, std::int64_t child) {
  // ParentChildDBAdapterV0.removeRecord: the first of the child's links (by its index) from the
  // parent, which is the parent's first link to the child: both indexes order equal values by key.
  if (writer_->find_table(kParentChild) == nullptr) return {};
  auto keys = writer_->keys_where(kParentChild, 0, long_value(parent));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& key : *keys) {
    auto row = writer_->get(kParentChild, key);
    if (!row) return std::unexpected(row.error());
    if (!*row || (**row).values[1].integer != child) continue;
    auto gone = writer_->erase(kParentChild, key);
    if (!gone) return std::unexpected(gone.error());
    return {};
  }
  return {};
}

// DataTypeUtilities.checkAncestry: a type can't hold one that holds it (isSecondPartOfFirst: through
// arrays, typedefs and composites' components, not pointers). Read from the rows as they are, as a
// resolve that's made types the index hasn't yet needs (a conflict copy of the member, say).
Result<void> Editor::check_ancestry(std::int64_t composite, std::int64_t member) {
  std::vector<std::int64_t> pending{member};
  std::set<std::int64_t> seen;
  const auto row = [&](std::string_view table, std::int64_t id) -> Result<std::optional<Record>> {
    if (writer_->find_table(table) == nullptr) return std::optional<Record>{};
    auto r = writer_->get(table, long_value(id));
    if (!r) return std::unexpected(r.error());
    return *r ? std::optional<Record>(**r) : std::nullopt;
  };
  while (!pending.empty()) {
    const std::int64_t at = pending.back();
    pending.pop_back();
    if (at == composite) {
      // getDisplayName, of types the index may not have yet.
      const auto display = [&](std::int64_t id) {
        if (types().find(id) != nullptr) return types().display_name(id);
        Resolver resolver(*this);
        auto v = resolver.view_shallow(id);
        return v && *v ? java_name(v->get()) : types().display_name(id);
      };
      return fail(Errc::InvalidArgument, "Data type " + display(member) + " has " + display(composite) + " within it.");
    }
    if (!seen.insert(at).second) continue;
    switch (program::type_kind(at)) {
      case TypeKind::Composite: {
        if (writer_->find_table(kComponents) == nullptr) break;
        auto keys = writer_->keys_where(kComponents, 0, long_value(at));
        if (!keys) return std::unexpected(keys.error());
        for (const db::Value& key : *keys) {
          auto c = writer_->get(kComponents, key);
          if (!c) return std::unexpected(c.error());
          if (*c) pending.push_back((**c).values[2].integer);
        }
        break;
      }
      case TypeKind::Array:
      case TypeKind::Typedef: {
        auto r = row(program::type_kind(at) == TypeKind::Array ? kArrays : kTypedefs, at);
        if (!r) return std::unexpected(r.error());
        if (*r) pending.push_back((**r).values[0].integer);
        break;
      }
      default: break;
    }
  }
  return {};
}

// CompositeDB.validateDataType: what can't be a component.
Result<std::int64_t> Editor::component_type(const TypeSpec& type, bool is_union) {
  if (type.kind == TypeSpec::Kind::Stored && type.id == 0) return std::int64_t{0};  // DEFAULT, Undefined1 in a union
  const int length = type_length(type);
  const bool dynamic = builtin_of(type) != nullptr && length < 0;
  if (!dynamic && length <= 0) {
    // Named before it's resolved: what's refused leaves no record.
    const std::string name = type.kind == TypeSpec::Kind::Builtin ? std::string(type.builtin->name)
                             : type.kind == TypeSpec::Kind::Stored ? types().name(type.id)
                                                                   : std::string("?");
    return fail(Errc::InvalidArgument, "The \"" + name + "\" data type is not allowed in a composite data type.");
  }
  (void)is_union;
  return resolve_type(type);
}

Result<void> Editor::replace_struct_component(std::int64_t id, int offset, const TypeSpec& type, int length, const std::optional<std::string>& name,
                                              const std::optional<std::string>& comment) {
  // Structure.replaceAtOffset, as StructureDB does it.
  return edit_composite(id, [&](detail::Resolver& r, TypeMaker& maker, DataType& c) -> Result<void> {
    if (c.kind != DataType::Kind::Structure) return fail(Errc::InvalidArgument, "a component at an offset is a structure's");
    auto member = r.of(type);
    if (!member) return std::unexpected(member.error());
    auto replaced = maker.replace_at_offset(c, offset, *member, length, name, comment);
    if (!replaced) return std::unexpected(replaced.error());
    return {};
  });
}

Result<DataTypePtr> Editor::view_now(std::int64_t id) {
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  detail::Resolver own(*this);
  auto view = own.view_with_shallow_members(id);
  if (!view) return std::unexpected(view.error());
  if (*view == nullptr) return fail(Errc::NotFound, "no type " + std::to_string(id));
  return std::make_shared<DataType>(**view);
}

SizeNotice Editor::union_if_changed(const DataType& c) { return c.kind == DataType::Kind::Union ? SizeNotice::IfChanged : SizeNotice::Always; }

Result<void> Editor::edit_composite(std::int64_t id, const std::function<Result<void>(detail::Resolver&, TypeMaker&, DataType&)>& edit,
                                    const std::function<SizeNotice(const DataType&)>& notice, const std::function<bool(const DataType&)>& stamps) {
  // CompositeDB's edits are StructureDataType's and UnionDataType's, made on its records: a copy
  // edited so, then replaceWith (which tells the composites that hold it of a new size).
  if (program::type_kind(id) != TypeKind::Composite) return fail(Errc::NotFound, "no structure or union " + std::to_string(id));
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  const bool outermost = resolver_ == nullptr;
  if (outermost) resolver_ = std::make_unique<detail::Resolver>(*this);
  detail::Resolver& r = *resolver_;
  TypeMaker& maker = r.maker();
  // The composite as it is with what it holds by their own records only: the edit measures them by
  // id, and viewing each one's own members again on every edit costs as the archive grows.
  detail::Resolver own(*this);
  Result<void> done = [&]() -> Result<void> {
    auto view = own.view_with_shallow_members(id);
    if (!view) return std::unexpected(view.error());
    if (*view == nullptr) return fail(Errc::NotFound, "no structure or union " + std::to_string(id));
    // The DB object as it stands, components as stored (not as a copy would lay them out again).
    DataTypePtr copy = std::make_shared<DataType>(**view);
    copy->program_id.reset();
    if (auto e = edit(r, maker, *copy); !e) return e;
    // Asked of the type as it was, once the edit has said what it did.
    const SizeNotice told = notice ? notice(**view) : SizeNotice::Always;
    return r.store_edited(id, copy, told, stamps ? stamps(**view) : true);
  }();
  if (outermost) {
    if (done) {
      if (auto f = r.finish(id, detail::Handler{ConflictHandler::Default}); !f) done = std::unexpected(f.error());
    }
    r.cut_views();
    resolver_.reset();
  }
  own.cut_views();
  return done;
}

Result<void> Editor::add_composite_component(std::int64_t id, const TypeSpec& type, int length, const std::optional<std::string>& name,
                                             const std::optional<std::string>& comment) {
  // Composite.add, as StructureDB and UnionDB do it.
  return edit_composite(id, [&](detail::Resolver& r, TypeMaker& maker, DataType& c) -> Result<void> {
    auto member = r.of(type);
    if (!member) return std::unexpected(member.error());
    return maker.add(c, *member, length, name, comment);
  }, union_if_changed, stamps_always);
}

Result<void> Editor::edit_stored_composite(std::int64_t id, const std::function<Result<void>(TypeMaker&, DataType&)>& edit) {
  return edit_composite(id, [&](detail::Resolver&, TypeMaker& maker, DataType& c) { return edit(maker, c); }, union_if_changed, stamps_always);
}

Result<void> Editor::insert_composite_component(std::int64_t id, int ordinal, const TypeSpec& type, int length, const std::optional<std::string>& name,
                                                const std::optional<std::string>& comment) {
  return edit_composite(id, [&](detail::Resolver& r, TypeMaker& maker, DataType& c) -> Result<void> {
    auto member = r.of(type);
    if (!member) return std::unexpected(member.error());
    return maker.insert(c, ordinal, *member, length, name, comment);
  }, union_if_changed, stamps_always);
}

Result<void> Editor::delete_composite_components(std::int64_t id, const std::vector<int>& ordinals) {
  // delete(Set) of more than one in a packed structure repacks, telling of what changed; a
  // union's always does.
  const std::set<int> distinct(ordinals.begin(), ordinals.end());
  return edit_composite(id, [&](detail::Resolver&, TypeMaker& maker, DataType& c) { return maker.delete_components(c, ordinals); },
                        [&](const DataType& c) {
                          if (distinct.empty()) return SizeNotice::None;
                          return c.kind == DataType::Kind::Union || (c.packing >= 0 && distinct.size() > 1) ? SizeNotice::IfChanged : SizeNotice::Always;
                        },
                        // UnionDB.delete(Set) of more than one, not packed, updates its record with
                        // its time; the rest of a union's repack.
                        [&](const DataType& c) { return c.kind != DataType::Kind::Union || (c.packing < 0 && distinct.size() > 1); });
}

namespace {
Result<void> structure_only(const DataType& c) {
  if (c.kind != DataType::Kind::Structure) return fail(Errc::InvalidArgument, "java.lang.ClassCastException: " + c.name + " isn't a structure");
  return {};
}
}  // namespace

Result<void> Editor::clear_struct_component(std::int64_t id, int ordinal) {
  return edit_composite(id, [&](detail::Resolver&, TypeMaker& maker, DataType& c) -> Result<void> {
    if (auto s = structure_only(c); !s) return s;
    return maker.clear_component(c, ordinal);
  }, [](const DataType& c) {
    // A packed structure's clearComponent is delete(ordinal); the other's tells of no new size.
    return c.packing >= 0 ? SizeNotice::Always : SizeNotice::None;
  });
}

Result<void> Editor::insert_composite_bitfield(std::int64_t id, const BitFieldPlace& at, const TypeSpec& base, int bits, const std::optional<std::string>& name,
                                               const std::optional<std::string>& comment) {
  return edit_composite(id, [&](detail::Resolver& r, TypeMaker& maker, DataType& c) -> Result<void> {
    auto b = r.of(base);
    if (!b) return std::unexpected(b.error());
    if (at.offset) {
      if (auto s = structure_only(c); !s) return s;
      // StructureDB.insertBitFieldAt inserts into a packed structure twice, the second time as
      // if it weren't packed, and leaves it inconsistent: refused here.
      if (c.packing >= 0) return fail(Errc::InvalidArgument, "a packed structure takes a bit-field by ordinal, not at an offset");
      return maker.insert_bitfield_at(c, *at.offset, at.byte_width, at.bit_offset, *b, bits, name, comment);
    }
    if (at.ordinal) return maker.insert_bitfield(c, *at.ordinal, at.byte_width, at.bit_offset, *b, bits, name, comment);
    return maker.add_bitfield(c, *b, bits, name, comment);
  }, union_if_changed, stamps_always);
}

Result<void> Editor::set_composite_packing(std::int64_t id, std::optional<int> packing) {
  // setStoredPackingValue (and setPackingEnabled) return at once where it's so already: nothing
  // written, the change time kept.
  if (!packing || *packing >= 0) {
    auto stored = stored_layout(id);
    if (!stored) return std::unexpected(stored.error());
    if (*stored && (!packing ? (*stored)->first < 0 : (*stored)->first == *packing)) return {};
  }
  return edit_composite(id, [&](detail::Resolver&, TypeMaker& maker, DataType& c) -> Result<void> {
    if (!packing) {
      maker.set_packing_enabled(c, false);
      return {};
    }
    if (*packing == 0) {
      maker.set_default_packing(c);
      return {};
    }
    return maker.set_explicit_packing(c, *packing);
  }, [](const DataType&) { return SizeNotice::IfChanged; });
}

Result<void> Editor::set_composite_alignment(std::int64_t id, int alignment) {
  // setStoredMinimumAlignment returns at once where it's so already.
  {
    auto stored = stored_layout(id);
    if (!stored) return std::unexpected(stored.error());
    if (*stored && (*stored)->second == (alignment < 0 ? -1 : alignment)) return {};
  }
  return edit_composite(id, [&](detail::Resolver&, TypeMaker& maker, DataType& c) -> Result<void> {
    if (alignment < 0) {
      maker.set_machine_aligned(c);
      return {};
    }
    if (alignment == 0) {
      maker.set_default_aligned(c);
      return {};
    }
    return maker.set_explicit_min_alignment(c, alignment);
  }, [](const DataType&) { return SizeNotice::IfChanged; });
}

Result<void> Editor::replace_composite_component(std::int64_t id, int ordinal, const TypeSpec& type, int length, const std::optional<std::string>& name,
                                                 const std::optional<std::string>& comment) {
  // StructureDB.replace(ordinal, ...): doComponentReplacement's quick update tells only of a
  // change; the rest repack and tell of a new size.
  bool quick = false;
  return edit_composite(id, [&](detail::Resolver& r, TypeMaker& maker, DataType& c) -> Result<void> {
    if (auto s = structure_only(c); !s) return s;
    auto member = r.of(type);
    if (!member) return std::unexpected(member.error());
    const std::vector<DataType::Component> before = c.components;
    const int before_length = c.length;
    auto replaced = maker.replace(c, ordinal, *member, length, name, comment);
    if (!replaced) return std::unexpected(replaced.error());
    // An undefined byte left undefined changes nothing; one component retyped in place is the quick update.
    if (!*replaced) {
      quick = true;
      return {};
    }
    quick = c.components.size() == before.size() && c.length == before_length &&
            std::ranges::equal(c.components, before, [](const DataType::Component& a, const DataType::Component& b) {
              return a.offset == b.offset && a.length == b.length && a.ordinal == b.ordinal;
            });
    return {};
  }, [&](const DataType&) { return quick ? SizeNotice::None : SizeNotice::Always; });
}

Result<void> Editor::insert_struct_component_at(std::int64_t id, int offset, const TypeSpec& type, int length, const std::optional<std::string>& name,
                                                const std::optional<std::string>& comment) {
  // StructureDB.insertAtOffset: what's at the offset and after moves along; it always tells of a new size.
  return edit_composite(id, [&](detail::Resolver& r, TypeMaker& maker, DataType& c) -> Result<void> {
    if (auto s = structure_only(c); !s) return s;
    auto member = r.of(type);
    if (!member) return std::unexpected(member.error());
    return maker.insert_at_offset(c, offset, *member, length, name, comment);
  });
}

Result<void> Editor::set_component_text(std::int64_t id, int ordinal, const std::optional<std::optional<std::string>>& name,
                                        const std::optional<std::optional<std::string>>& comment) {
  // CompositeDB.setFieldName and setComment on the component of that ordinal: an undefined byte has
  // no record and is left as it is; InternalDataTypeComponent.cleanupFieldName trims a name and a
  // blank one is the default; a blank comment is none. A change sets the composite's last change
  // time (updateRecord(true)) and tells of it (dataTypeChanged).
  // Read as this step has it: an edit before it in the step may have laid the members out again.
  if (program::type_kind(id) != TypeKind::Composite) return fail(Errc::NotFound, "no such data type");
  auto composite = writer_->get(kComposites, long_value(id));
  if (!composite) return std::unexpected(composite.error());
  if (!composite->has_value()) return fail(Errc::NotFound, "no such data type");
  const auto count = static_cast<int>((**composite).values[kCountColumn].integer);
  if (ordinal < 0 || ordinal >= count) return fail(Errc::InvalidArgument, "Index " + std::to_string(ordinal) + " out of bounds for length " + std::to_string(count));
  auto keys = writer_->keys_where(kComponents, 0, long_value(id));
  if (!keys) return std::unexpected(keys.error());
  std::optional<Record> found;
  for (const db::Value& key : *keys) {
    auto row = writer_->get(kComponents, key);
    if (!row) return std::unexpected(row.error());
    if (*row && (**row).values[kOrdinalColumn].integer == ordinal) {
      found = **row;
      break;
    }
  }
  if (!found) return {};
  Record c = *found;
  bool changed = false;
  if (name) {
    const std::optional<std::string> want = *name ? program::layout::field_name(**name) : std::nullopt;
    const std::optional<std::string> old = c.values[3].null ? std::nullopt : std::optional<std::string>(c.values[3].bytes);
    if (want != old) {
      c.values[3] = text_or_null(want);
      changed = true;
    }
  }
  if (comment) {
    const std::optional<std::string> want = *comment ? program::layout::comment_of(**comment) : std::nullopt;
    const std::optional<std::string> old = c.values[4].null ? std::nullopt : std::optional<std::string>(c.values[4].bytes);
    if (want != old) {
      c.values[4] = text_or_null(want);
      changed = true;
    }
  }
  if (!changed) return {};
  if (auto w = writer_->put(kComponents, c); !w) return w;
  if (auto times = set_type_times(id, now_ms(), std::nullopt); !times) return times;
  forget_types();
  return note_type_change(id);
}

Result<void> Editor::fit_components(std::int64_t id, std::int64_t member) {
  // StructureDB.dataTypeSizeChanged(member) of this composite alone, as the editors call it for a
  // component whose type is longer than it (consumeByComponent).
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  const bool outermost = resolver_ == nullptr;
  if (outermost) resolver_ = std::make_unique<detail::Resolver>(*this);
  Result<void> done = resolver_->holder_size_changed(id, member);
  if (outermost) {
    resolver_->cut_views();
    resolver_.reset();
  }
  return done;
}

Result<std::optional<std::pair<int, int>>> Editor::stored_layout(std::int64_t id) {
  // getStoredPackingValue and getStoredMinimumAlignment of a composite.
  if (program::type_kind(id) != TypeKind::Composite) return std::optional<std::pair<int, int>>{};
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  detail::Resolver own(*this);
  auto view = own.view_with_shallow_members(id);
  std::optional<std::pair<int, int>> out;
  if (view && *view != nullptr) out = std::pair{(*view)->packing, (*view)->min_alignment};
  own.cut_views();
  if (!view) return std::unexpected(view.error());
  return out;
}

Result<void> Editor::set_struct_length(std::int64_t id, int length) {
  // StructureDB.setLength returns at once for a packed structure, or the length it has: nothing
  // written, its change time kept.
  if (program::type_kind(id) == TypeKind::Composite && length >= 0) {
    if (auto r = index_types(); !r) return r;
    detail::Resolver own(*this);
    auto view = own.view_with_shallow_members(id);
    const bool nothing = view && *view != nullptr && (*view)->kind == DataType::Kind::Structure && ((*view)->packing >= 0 || (*view)->length == length);
    own.cut_views();
    if (nothing) return {};
  }
  return edit_composite(id, [&](detail::Resolver&, TypeMaker& maker, DataType& c) -> Result<void> {
    if (auto s = structure_only(c); !s) return s;
    return maker.set_length(c, length);
  }, [&](const DataType& c) {
    // setLength returns at once for a packed structure, or the length it has.
    return c.packing >= 0 || length == c.length ? SizeNotice::None : SizeNotice::Always;
  });
}

// notifySizeChanged: what holds the type fits it again. A structure that isn't packed gives a
// component of it the bytes after it that are undefined, or takes back what it no longer needs
// (StructureDB.dataTypeSizeChanged); a union's component is the type's length, and the union as long
// as its longest (UnionDB.dataTypeSizeChanged); a typedef of it changes size with it.
Result<void> Editor::type_size_changed(std::int64_t id, int new_length) {
  const auto now = long_value(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  std::vector<std::pair<std::int64_t, int>> next;
  for (const program::DataTypeRecord& t : types().all()) {
    if (t.kind == TypeKind::Typedef && t.target == id) {
      next.emplace_back(t.id, new_length);
      continue;
    }
    if (t.kind != TypeKind::Composite || t.packing >= 0) continue;
    if (std::ranges::none_of(t.components, [&](const program::TypeComponent& c) { return c.type == id; })) continue;
    auto composite = writer_->get(kComposites, long_value(t.id));
    if (!composite) return std::unexpected(composite.error());
    if (!composite->has_value()) continue;
    Record crec = **composite;
    std::vector<Part> parts;
    for (const program::TypeComponent& c : t.components) parts.push_back({c.key, c.offset, c.length, c.ordinal, c.type});
    std::ranges::sort(parts, {}, &Part::ordinal);
    std::vector<int> old_lengths;
    for (const Part& p : parts) old_lengths.push_back(p.length);
    int length = t.length;
    if (t.is_union) {
      length = 0;
      for (Part& p : parts) {
        if (p.type == id) p.length = new_length;
        length = std::max(length, p.length);
      }
    } else {
      for (std::size_t i = 0; i < parts.size(); ++i) {
        Part& p = parts[i];
        if (p.type != id) continue;
        const int end = i + 1 < parts.size() ? parts[i + 1].offset : t.length;
        // getPreferredComponentLength with getAvailableComponentSpace as the most it can have.
        p.length = std::min(new_length, end - p.offset);
      }
    }
    // The ordinals as the undefined bytes now make them.
    int ordinal = 0, at = 0;
    for (std::size_t i = 0; i < parts.size(); ++i) {
      Part& p = parts[i];
      if (!t.is_union && p.offset > at) ordinal += p.offset - at;
      at = p.offset + p.length;
      const int wanted = ordinal++;
      if (p.length == old_lengths[i] && p.ordinal == wanted) continue;
      p.ordinal = wanted;
      auto row = writer_->get(kComponents, long_value(p.key));
      if (!row) return std::unexpected(row.error());
      if (!row->has_value()) continue;
      Record c = **row;
      c.values[kSizeColumn] = int_value(p.length);
      c.values[kOrdinalColumn] = int_value(p.ordinal);
      if (auto w = writer_->put(kComponents, c); !w) return w;
    }
    const int count = t.is_union ? static_cast<int>(parts.size()) : ordinal + std::max(0, length - at);
    crec.values[kCountColumn] = int_value(count);
    crec.values[kLengthColumn] = int_value(length);
    crec.values[kChangeColumn] = now;
    if (auto w = writer_->put(kComposites, crec); !w) return w;
    if (length != t.length) next.emplace_back(t.id, length);
  }
  for (const auto& [parent, size] : next) {
    if (auto r = type_size_changed(parent, size); !r) return r;
  }
  return {};
}

// FunctionDefinitionDB.setReturnType, after ParameterDefinitionImpl.validateDataType.
Result<void> Editor::set_definition_return(std::int64_t id, const TypeSpec& type) {
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  auto stored = stored_type(id, TypeKind::FunctionDef);
  if (!stored) return std::unexpected(stored.error());
  TypeSpec given = type;
  if (given.kind == TypeSpec::Kind::Array && given.count == 0 && given.target) given = TypeSpec::pointer(*given.target);
  if (given.kind == TypeSpec::Kind::Stored && given.id != 0) {
    const TypeKind kind = program::type_kind(types().typedef_base(given.id));
    if (kind == TypeKind::FunctionDef) given = TypeSpec::pointer(given);
  }
  const int length = type_length(given);
  const compat::BuiltinType* builtin = builtin_of(given);
  const bool is_void = builtin != nullptr && builtin->name == "void";
  if (builtin != nullptr && length < 0) return fail(Errc::InvalidArgument, "Dynamic and Factory data types are not permitted: " + std::string(builtin->name));
  if (!is_void && length <= 0 && !(given.kind == TypeSpec::Kind::Stored && given.id == 0)) {
    auto rid = resolve_type(given);
    return fail(Errc::InvalidArgument, "Unsupported data type length (" + std::to_string(length) + "): " + (rid ? types().name(*rid) : std::string("?")));
  }
  auto result = resolve_type(given);
  if (!result) return std::unexpected(result.error());
  auto row = writer_->get(kFunctionDefs, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no such function definition");
  Record r = **row;
  const std::int64_t old = r.values[3].integer;
  r.values[3] = long_value(*result);
  if (auto w = writer_->put(kFunctionDefs, r); !w) return w;
  if (auto u = unlink_parent(id, old); !u) return u;
  return parent_child(id, *result, false);
}

Result<TypeSpec> Editor::checked_variable_type(const TypeSpec& type, bool void_ok) {
  // VariableUtilities.checkDataType: dynamic types refused; a function definition (or a typedef of
  // one) or an array of none a pointer; void only where it's allowed; no other type of no length.
  TypeSpec given = type;
  const compat::BuiltinType* builtin = builtin_of(given);
  if (builtin != nullptr && type_length(given) < 0) return fail(Errc::InvalidArgument, "Dynamic and Factory data types are not permitted: " + std::string(builtin->name));
  if (given.kind == TypeSpec::Kind::Stored && given.id != 0) {
    const std::int64_t base = types().typedef_base(given.id);
    if (program::type_kind(base) == TypeKind::FunctionDef) {
      given = TypeSpec::pointer(given);
    } else if (const program::DataTypeRecord* a = types().find(base); a != nullptr && a->kind == TypeKind::Array && a->count == 0) {
      given = TypeSpec::pointer(TypeSpec::stored(a->target));
    }
  } else if (given.kind == TypeSpec::Kind::Array && given.count == 0 && given.target) {
    given = TypeSpec::pointer(*given.target);
  }
  const compat::BuiltinType* now = builtin_of(given);
  if (now != nullptr && now->name == "void") {
    if (!void_ok) return fail(Errc::InvalidArgument, "The void type is not permitted - allowed for function return use only");
    return given;
  }
  const int length = type_length(given);
  if (length <= 0 && !(given.kind == TypeSpec::Kind::Stored && given.id == 0)) {
    return fail(Errc::InvalidArgument, "Unsupported data type length (" + std::to_string(length) + "): " + type_text(given));
  }
  return given;
}

Result<void> Editor::set_definition_arguments(std::int64_t id, const std::vector<DefinitionArgument>& args) {
  // doSetArguments: the old ones let go of and their records gone, then each made in order (its
  // length the checked type's), the record's change time, dataTypeChanged.
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  auto stored = stored_type(id, TypeKind::FunctionDef);
  if (!stored) return std::unexpected(stored.error());
  for (const program::TypeParameter& old : (*stored)->params) {
    if (auto u = unlink_parent(id, old.type); !u) return u;
    if (auto gone = writer_->erase(kFunctionParameters, long_value(old.key)); !gone) return std::unexpected(gone.error());
  }
  for (std::size_t i = 0; i < args.size(); ++i) {
    auto checked = checked_variable_type(args[i].type, false);
    if (!checked) return std::unexpected(checked.error());
    const int length = type_length(*checked);
    auto resolved = resolve_type(*checked);
    if (!resolved) return std::unexpected(resolved.error());
    auto key = writer_->next_key(kFunctionParameters);
    if (!key) return std::unexpected(key.error());
    Record p;
    p.key = long_value(key_of(static_cast<std::int64_t>(TypeKind::Parameter), *key));
    p.values = {long_value(id), long_value(*resolved), string_value(args[i].name), text_or_null(args[i].comment), int_value(static_cast<int>(i)), int_value(length)};
    if (auto w = writer_->put(kFunctionParameters, p); !w) return w;
    if (auto r = parent_child(id, *resolved, false); !r) return r;
  }
  auto row = writer_->get(kFunctionDefs, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no such function definition");
  Record r = **row;
  r.values[9] = long_value(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  if (auto w = writer_->put(kFunctionDefs, r); !w) return w;
  return note_type_change(id);
}

Result<void> Editor::set_definition_varargs(std::int64_t id, bool varargs) {
  // doSetVarArgs: the flags byte, its record's change time, dataTypeChanged.
  auto row = writer_->get(kFunctionDefs, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no such function definition");
  Record r = **row;
  const auto flags = static_cast<std::uint8_t>(r.values[4].integer);
  const std::uint8_t now = varargs ? (flags | 1U) : (flags & ~1U);
  if (now == flags) return {};
  r.values[4] = byte_value(static_cast<std::int8_t>(now));
  r.values[9] = long_value(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  if (auto w = writer_->put(kFunctionDefs, r); !w) return w;
  return note_type_change(id);
}

Result<void> Editor::set_definition_noreturn(std::int64_t id, bool noreturn) {
  // doSetNoReturn: the flags byte, its record's change time, dataTypeChanged.
  auto row = writer_->get(kFunctionDefs, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no such function definition");
  Record r = **row;
  const auto flags = static_cast<std::uint8_t>(r.values[4].integer);
  const std::uint8_t now = noreturn ? (flags | 2U) : (flags & ~2U);
  if (now == flags) return {};
  r.values[4] = byte_value(static_cast<std::int8_t>(now));
  r.values[9] = long_value(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  if (auto w = writer_->put(kFunctionDefs, r); !w) return w;
  return note_type_change(id);
}

Result<void> Editor::set_definition_convention(std::int64_t id, std::string_view convention) {
  // doSetCallingConvention(name, restrictive, notify): the convention's id, its record's change
  // time, dataTypeChanged.
  auto cid = convention_id(convention, true);
  if (!cid) return std::unexpected(cid.error());
  auto row = writer_->get(kFunctionDefs, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no such function definition");
  Record r = **row;
  r.values[5] = byte_value(static_cast<std::int8_t>(*cid));
  r.values[9] = long_value(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  if (auto w = writer_->put(kFunctionDefs, r); !w) return w;
  return note_type_change(id);
}

Result<void> Editor::replace_definition_argument(std::int64_t id, int ordinal, const std::optional<std::string>& name, const TypeSpec& type,
                                                 const std::optional<std::string>& comment) {
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  auto stored = stored_type(id, TypeKind::FunctionDef);
  if (!stored) return std::unexpected(stored.error());
  const program::DataTypeRecord& def = **stored;
  const int length = type_length(type);
  if (length <= 0) return fail(Errc::InvalidArgument, "Fixed length data type expected");
  const auto count = static_cast<int>(def.params.size());
  const auto put = [&](std::int64_t param_type, int at, const std::optional<std::string>& param_name, const std::optional<std::string>& param_comment,
                       int size) -> Result<void> {
    auto row = writer_->next_key(kFunctionParameters);
    if (!row) return std::unexpected(row.error());
    Record p;
    p.key = long_value(key_of(static_cast<std::int64_t>(TypeKind::Parameter), *row));
    p.values = {long_value(id), long_value(param_type), text_or_null(param_name), text_or_null(param_comment), int_value(at), int_value(size)};
    return writer_->put(kFunctionParameters, p);
  };
  if (ordinal >= count) {
    for (int i = count; i < ordinal; ++i) {
      if (auto r = put(0, i, "param_" + std::to_string(i + 1), std::nullopt, 1); !r) return r;
    }
  } else {
    if (ordinal < 0) return fail(Errc::InvalidArgument, "Index " + std::to_string(ordinal) + " out of bounds for length " + std::to_string(count));
    const program::TypeParameter& old = def.params[static_cast<std::size_t>(ordinal)];
    if (auto u = unlink_parent(id, old.type); !u) return u;
    if (auto gone = writer_->erase(kFunctionParameters, long_value(old.key)); !gone) return std::unexpected(gone.error());
  }
  auto resolved = resolve_type(type);
  if (!resolved) return std::unexpected(resolved.error());
  if (auto r = parent_child(id, *resolved, false); !r) return r;
  return put(*resolved, ordinal, name, comment, length);
}

}  // namespace geryon::edit
