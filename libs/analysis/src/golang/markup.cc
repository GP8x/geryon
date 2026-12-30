// MarkupSession (ghidra.app.util.bin.format.golang.structmapping) and the DWARFDataInstanceHelper
// it decides with: structures laid down where they fit, labeled, their fields commented and
// referenced, and the Golang warning bookmarks.

#include <algorithm>

#include "geryon/edit/types.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "golang.hh"

namespace geryon::analysis::golang {

namespace {

using K = DataType::Kind;

bool builtin_is(const DataTypePtr& t, std::string_view cls) {
  return t != nullptr && t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->class_name == std::string("ghidra.program.model.data.") + std::string(cls);
}
bool is_char(const DataTypePtr& t) { return builtin_is(t, "CharDataType") || builtin_is(t, "SignedCharDataType") || builtin_is(t, "UnsignedCharDataType"); }
bool is_string(const DataTypePtr& t) { return builtin_is(t, "StringDataType"); }
bool is_undefined(const DataTypePtr& t) {
  return t == nullptr || t->kind == K::Default || (t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->class_name.starts_with("ghidra.program.model.data.Undefined"));
}
bool is_float(const DataTypePtr& t) { return t != nullptr && t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->repr == "AbstractFloatDataType"; }

/// DWARFDataInstanceHelper: whether a type can go at an address, over what's there now.
class DataInstanceHelper {
 public:
  DataInstanceHelper(Mapper& g, bool allow_truncating) : g_(g), truncating_(allow_truncating) {}

  /// isDataTypeCompatibleWithAddress.
  bool compatible_with_address(const DataTypePtr& dt, Address a) {
    if (undefined_range(a, plus(a, g_.maker().length(*dt) - 1))) return true;
    // getDataContaining: an instruction there gives none.
    if (g_.model().is_instruction(a) || g_.model().instruction_over(a)) return false;
    const program::DefinedData* d = g_.model().defined_data_containing(a);
    if (d == nullptr) return in_memory(a) ? true : false;  // undefined data: not defined, so compatible
    if (d->address != a) return false;
    return compatible_with_data(dt, *d);
  }

 private:
  Address plus(Address a, std::int64_t n) const { return Address{a.space, a.offset + static_cast<std::uint64_t>(n)}; }
  bool in_memory(Address a) const { return g_.program().block_at(a) != nullptr; }

  /// DataUtilities.isUndefinedRange.
  bool undefined_range(Address start, Address end) {
    const program::MemoryBlock* block = g_.program().block_at(start);
    if (block == nullptr || g_.program().block_at(end) != block || start > end) return false;
    const auto undefined = [&](const listing::ListingModel::DefinedUnit& unit) {
      if (unit.instruction) return false;
      const program::DefinedData* data = g_.model().defined_data_containing(unit.first);
      return data == nullptr || program::is_undefined_type(g_.model().types(), data->type);
    };
    if (const auto here = g_.model().defined_unit(start); here && !undefined(*here)) return false;
    return std::ranges::all_of(g_.model().defined_units(start, end), undefined);
  }

  DataTypePtr existing_base(const program::DefinedData& d) { return edit::TypeMaker::typedef_base(*g_.maker().stored(d.type)); }

  /// isDataTypeCompatibleWithExistingData.
  bool compatible_with_data(const DataTypePtr& dt, const program::DefinedData& d) {
    if (program::is_undefined_type(g_.model().types(), d.type)) return true;  // not defined
    switch (dt->kind) {
      case K::Array: return array_compatible(dt, d);
      case K::Pointer: {
        const DataTypePtr existing = existing_base(d);
        const bool right = existing != nullptr && (existing->kind == K::Pointer || edit::TypeMaker::is_integer(*existing));
        return right && g_.maker().length(*existing) == g_.maker().length(*dt);
      }
      case K::Structure: {
        const DataTypePtr existing = existing_base(d);
        if (existing != nullptr && existing->kind == K::Structure) return *g_.editor().equivalent(d.type, dt);
        for (const DataType::Component& c : dt->components) {
          const Address member = plus(d.address, c.offset);
          const program::DefinedData* m = data_at(member);
          if (m != nullptr && !compatible_with_data(c.type, *m)) return false;
        }
        const bool truncating = g_.maker().length(*dt) < d.length;
        return !truncating || truncating_;
      }
      case K::Typedef: return compatible_with_data(edit::TypeMaker::typedef_base(dt), d);
      case K::Enum: {
        const DataTypePtr existing = existing_base(d);
        if (existing == nullptr || (existing->kind != K::Enum && !edit::TypeMaker::is_integer(*existing))) return false;
        if (builtin_is(existing, "BooleanDataType")) return false;
        return g_.maker().length(*existing) == g_.maker().length(*dt);
      }
      case K::BuiltIn: {
        const bool simple = edit::TypeMaker::is_integer(*dt) || is_float(dt) || is_string(dt) || builtin_is(dt, "WideCharDataType") ||
                            builtin_is(dt, "WideChar16DataType") || builtin_is(dt, "WideChar32DataType");
        if (!simple) return false;
        const DataTypePtr existing = existing_base(d);
        const bool same_length = d.length == g_.maker().length(*dt) || g_.maker().is_dynamic(*dt);
        if (is_char(dt) && is_string(existing)) return same_length || truncating_;
        if (is_undefined(existing) && same_length) return true;
        // simpleDT.getClass().isInstance(existingDT): the same built-in.
        return existing != nullptr && existing->kind == K::BuiltIn && existing->builtin == dt->builtin && same_length;
      }
      default: return false;
    }
  }

  /// listing.getDataAt: defined data starting there.
  const program::DefinedData* data_at(Address a) {
    const program::DefinedData* d = g_.model().defined_data_containing(a);
    return d != nullptr && d->address == a ? d : nullptr;
  }

  bool array_compatible(const DataTypePtr& dt, const program::DefinedData& d) {
    const DataTypePtr existing = existing_base(d);
    if (existing != nullptr && existing->program_id && *g_.editor().equivalent(*existing->program_id, dt)) return true;
    DataTypePtr element = edit::TypeMaker::typedef_base(dt->target);
    DataTypePtr existing_element = existing != nullptr && existing->kind == K::Array ? existing->target : nullptr;
    if (is_char(element) && is_string(existing)) existing_element = element;
    if (existing_element != nullptr && existing_element->kind == K::Typedef) existing_element = edit::TypeMaker::typedef_base(existing_element);
    if ((existing != nullptr && existing->kind == K::Array) || is_string(existing)) {
      if (existing_element == nullptr || element == nullptr) return false;
      const bool same = existing_element->program_id ? *g_.editor().equivalent(*existing_element->program_id, element)
                                                      : (element->program_id ? *g_.editor().equivalent(*element->program_id, existing_element)
                                                                             : existing_element->builtin == element->builtin && existing_element->kind == element->kind);
      if (!same) return false;
      const int length = g_.maker().length(*dt);
      if (length == d.length) return true;
      if (length < d.length) return truncating_;
      return undefined_range(plus(d.address, d.length), plus(d.address, length - 1));
    }
    const int element_length = g_.maker().aligned_length(*dt->target);
    for (int i = 0; i < dt->count; ++i) {
      const program::DefinedData* m = data_at(plus(d.address, static_cast<std::int64_t>(element_length) * i));
      if (m != nullptr && !compatible_with_data(element, *m)) return false;
    }
    return true;
  }

  Mapper& g_;
  bool truncating_;
};

/// DWARFUtil.getCodeUnitForComment: the instruction, the innermost component of the data there,
/// or the undefined byte; none outside memory.
std::optional<Address> comment_address(Mapper& g, Address a) {
  if (g.program().block_at(a) == nullptr) return std::nullopt;
  if (auto unit = g.model().defined_unit(a)) {
    if (unit->instruction) return unit->first;
    if (unit->first != a) return g.model().primitive_at(a);
    return a;
  }
  return a;
}

bool blank(const std::string& s) { return s.find_first_not_of(" \t\n\v\f\r\x1c\x1d\x1e\x1f") == std::string::npos; }

// A field the mapping left out (presentWhen another version, or optional and missing) has no
// FieldMappingInfo, so none of its markup functions run: its getter isn't called either.
bool mapped(const Mapped& obj, std::string_view field) { return obj.mapping != nullptr && obj.mapping->field(field) != nullptr; }

}  // namespace

/// DWARFUtil.appendComment.
void append_comment(Mapper& g, Address a, edit::CommentKind kind, const std::string& prefix, const std::string& text, std::string_view separator) {
  if (blank(text)) return;
  const std::optional<Address> at = comment_address(g, a);
  if (at) {
    const std::optional<std::string> existing = [&] {
      auto r = g.editor().unit_comment(a, kind, g.model());
      if (!r) throw EditFailure(r.error());
      return *r;
    }();
    if (existing && existing->find(text) != std::string::npos) return;
  }
  // AppendCommentCmd: nothing where there's no code unit.
  if (!at) return;
  g.edit([&]() -> Result<void> {
    auto existing = g.editor().unit_comment(a, kind, g.model());
    if (!existing) return std::unexpected(existing.error());
    const std::string added = prefix + text;
    return g.editor().set_comment(*at, kind, *existing ? **existing + std::string(separator) + added : added);
  });
}

void append_comments(Mapper& g, Address a, edit::CommentKind kind, const std::vector<std::pair<std::string, std::string>>& items, std::string_view separator) {
  // AppendCommentCmd: nothing where there's no code unit.
  const std::optional<Address> at = comment_address(g, a);
  if (!at) return;
  auto r = g.editor().unit_comment(a, kind, g.model());
  if (!r) throw EditFailure(r.error());
  const std::optional<std::string> before = *r;
  std::optional<std::string> text = before;
  for (const auto& [prefix, item] : items) {
    if (blank(item)) continue;
    if (text && text->find(item) != std::string::npos) continue;  // don't add the same comment twice
    const std::string added = prefix + item;
    text = text ? *text + std::string(separator) + added : added;
  }
  if (!text || text == before) return;
  g.edit([&]() -> Result<void> { return g.editor().set_comment(*at, kind, *text); });
}

bool data_type_fits(Mapper& g, const DataTypePtr& dt, Address a, bool allow_truncating) { return DataInstanceHelper(g, allow_truncating).compatible_with_address(dt, a); }

void MarkupSession::markup(const MappedPtr& obj, bool nested) {
  g_.check_canceled();
  if (obj == nullptr) return;
  if (obj->mapping == nullptr) throw JavaError("IllegalArgumentException", "");
  markup_structure(*obj, nested);
}

void MarkupSession::markup_structure(Mapped& obj, bool nested) {
  const Mapper::Depth depth(g_);
  const Address a = obj.address();
  if (!nested && !marked_up_structs_.insert(a).second) return;
  if (!nested) {
    try {
      const DataTypePtr dt = obj.structure_type();
      markup_address(a, dt);
    } catch (const IoError& e) {
      throw IoError("Markup failed for structure " + obj.mapping->description() + " at " + program::ghidra_address_string(a, {}, false) + ": " + e.what());
    }
    if (obj.is_structure_markup()) {
      const std::optional<std::string> label = obj.structure_label();
      const std::optional<std::string> ns = obj.structure_namespace();
      if (label && !blank(*label)) label_address(a, *label, ns);
    }
  }
  obj.markup_fields(*this);
  if (obj.is_structure_markup()) obj.additional_markup(*this);
}

void MarkupSession::markup_address(Address a, const DataTypePtr& dt, int length) {
  if (!DataInstanceHelper(g_, false).compatible_with_address(dt, a)) return;
  // DataUtilities.createData(..., CLEAR_ALL_CONFLICT_DATA). The type is resolved in a step of its
  // own first, as the editor's data references only see types a step before has made (Java
  // resolves it as the data's made, after the checks a failure comes from, so a failure here
  // keeps the type where Java's wouldn't; none happens on the corpus).
  int made = 0;
  const DataTypePtr stored = g_.resolve(dt);
  auto r = g_.attempt([&]() -> Result<void> {
    std::optional<int> given;
    if (length > 0) given = length;
    if (auto applied = g_.editor().apply_data(a, edit::TypeSpec::stored(*stored->program_id), g_.model(), edit::ClearData::All, given); !applied) {
      return std::unexpected(applied.error());
    }
    made = length > 0 && g_.maker().is_dynamic(*stored) ? length : g_.maker().length(*stored);
    return {};
  });
  if (!r) {
    log_warning(a, "Failed to apply data type [" + edit::TypeMaker::name_of(*dt) + "]: " + r.error().message);
    return;
  }
  // The data there now: what it covers.
  if (const program::DefinedData* d = g_.model().defined_data_containing(a); d != nullptr && d->address == a) made = d->length;
  marked_up_addrs_.add(a, Address{a.space, a.offset + static_cast<std::uint64_t>(std::max(made, 1) - 1)});
}

void MarkupSession::markup_address_if_undefined(Address a, const DataTypePtr& dt) {
  const program::DefinedData* d = g_.model().defined_data_containing(a);
  if (d == nullptr || d->address != a || program::is_undefined_type(g_.model().types(), d->type)) markup_address(a, dt);
}

void MarkupSession::label_structure(Mapped& obj, const std::string& name, const std::optional<std::string>& ns) {
  const std::optional<Address> a = Mapper::address_of(&obj);
  if (!a) throw JavaError("NullPointerException", "");
  label_address(*a, name, ns);
}

void MarkupSession::label_address(Address a, const std::string& name, const std::optional<std::string>& ns) {
  edit::Editor& ed = g_.editor();
  const int imported = ed.imported_source();
  std::int64_t parent = 0;
  // getOrCreateNameSpace: a namespace (any namespace symbol) of the name, else one made; a
  // DuplicateNameException is the global namespace, an InvalidInputException a warning.
  if (ns && !blank(*ns)) {
    auto found = ed.find_namespace(0, *ns, true);
    if (!found) throw EditFailure(found.error());
    if (*found) {
      parent = **found;
    } else {
      std::int64_t made = 0;
      auto r = g_.attempt([&]() -> Result<void> {
        auto c = ed.create_namespace(0, *ns, imported);
        if (!c) return std::unexpected(c.error());
        made = *c;
        return {};
      });
      if (!r) {
        if (r.error().message.find("already exists") != std::string::npos) {  // DuplicateNameException
          parent = 0;
        } else {
          log_warning(a, "Failed to label [" + name + "]: " + r.error().message);
          return;
        }
      } else {
        parent = made;
      }
    }
  }
  const std::string fixed = g_.program().profile().replace_invalid_symbol_chars(name);
  auto r = g_.attempt([&]() -> Result<void> {
    auto id = ed.create_label(a, fixed, parent, imported);
    if (!id) return std::unexpected(id.error());
    auto p = ed.set_primary(*id);
    if (!p) return std::unexpected(p.error());
    return {};
  });
  if (!r) log_warning(a, "Failed to label [" + fixed + "]: " + r.error().message);
}

void MarkupSession::field_comment(Mapped& obj, std::string_view field, edit::CommentKind kind, const std::optional<std::string>& text, std::string_view separator) {
  if (!mapped(obj, field) || !text) return;
  const std::optional<int> offset = obj.field_offset(field);
  if (!offset) throw JavaError("NullPointerException", "");
  const Address a = obj.address();
  append_comment(g_, Address{a.space, a.offset + static_cast<std::uint64_t>(*offset)}, kind, "", *text, separator);
}

void MarkupSession::structure_comment(Mapped& obj, edit::CommentKind kind, const std::string& prefix, const std::string& text, std::string_view separator) {
  append_comment(g_, obj.address(), kind, prefix, text, separator);
}

void MarkupSession::field_reference(Mapped& obj, std::string_view field, const std::function<std::optional<Address>()>& target) {
  if (!mapped(obj, field)) return;
  const std::optional<Address> to = target();
  if (!to) return;
  const std::optional<int> offset = obj.field_offset(field);
  if (!offset) throw JavaError("NullPointerException", "");
  const Address a = obj.address();
  const Address from{a.space, a.offset + static_cast<std::uint64_t>(*offset)};
  edit::Editor& ed = g_.editor();
  g_.edit([&] { return ed.add_memory_reference(from, *to, ed.ref_type("DATA"), ed.imported_source(), 0); });
}

void MarkupSession::markup_array_element_references(Address array, int element_size, const std::vector<std::optional<Address>>& targets) {
  edit::Editor& ed = g_.editor();
  for (const std::optional<Address>& target : targets) {
    if (target) g_.edit([&] { return ed.add_memory_reference(array, *target, ed.ref_type("DATA"), ed.imported_source(), 0); });
    array = Address{array.space, array.offset + static_cast<std::uint64_t>(element_size)};
  }
}

void MarkupSession::log_warning(Address a, const std::string& message) { log_warning_at(g_, a, message); }

void log_warning_at(Mapper& g, Address a, const std::string& message) {
  edit::Editor& ed = g.editor();
  auto existing = ed.bookmark_comment(a, "Warning", "Golang");
  if (!existing) throw EditFailure(existing.error());
  const std::string text = existing->value_or("");
  if (text.find(message) != std::string::npos) return;
  const std::string comment = !text.empty() ? text + "; " + message : message;
  g.edit([&] { return ed.set_bookmark(a, "Warning", "Golang", comment); });
}

}  // namespace geryon::analysis::golang
