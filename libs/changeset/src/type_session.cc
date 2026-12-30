// A structure or union editor's model: Ghidra 12.2's CompEditorModel, StructureEditorModel and
// UnionEditorModel (compositeeditor) over edit::TypeView. Each action is the type ops StructureDB
// and UnionDB would be asked for, on the copy, as one step; their messages are Ghidra's.

#include "geryon/changeset/type_session.hh"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <limits>
#include <map>
#include <set>

#include "geryon/changeset/apply.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_view.hh"
#include "geryon/program/data_types.hh"

namespace geryon::changeset {

using program::TypeKind;

bool RowSelection::contains(int r) const {
  return std::ranges::any_of(ranges, [r](const auto& range) { return r >= range.first && r < range.second; });
}

std::vector<int> RowSelection::rows() const {
  std::vector<int> out;
  for (const auto& [from, to] : ranges) {
    for (int r = from; r < to; ++r) out.push_back(r);
  }
  return out;
}

std::string type_text_of(const program::DataTypeManager& types, std::int64_t id) {
  if (id == 0) return "undefined";
  return types.path(id);
}

namespace {

Item make(std::string op, Value::Object fields) {
  Item item;
  item.op = std::move(op);
  item.fields = std::move(fields);
  return item;
}

Value text(std::string s) { return Value::text(std::move(s)); }
Value number(std::int64_t n) { return Value::integer(n); }

std::string hex(int n) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%x", n);
  return buf;
}

/// What a type as written is, as the editor weighs it before an edit.
struct Measured {
  std::string text;
  int length = 0;  ///< getLength; < 0 for a dynamic one or a function definition
  bool is_default = false;
  bool pointer = false, default_pointer = false;
  bool function = false;
  bool builtin_dynamic = false;
  std::optional<std::int64_t> id;  ///< the copy's, where it has it
  std::string display;
};

}  // namespace

TypeSession::~TypeSession() = default;

Result<std::unique_ptr<TypeSession>> TypeSession::open(edit::Editor& target, std::int64_t id) {
  auto view = edit::TypeView::open(target, id);
  if (!view) return std::unexpected(view.error());
  std::unique_ptr<TypeSession> out(new TypeSession());
  out->target_ = &target;
  out->view_ = std::move(*view);
  out->loaded_ = out->fingerprint();
  return out;
}

Result<std::unique_ptr<TypeSession>> TypeSession::open_new(edit::Editor& target, bool is_union, const std::vector<std::string>& category,
                                                           const std::string& name) {
  auto view = edit::TypeView::open_new(target, is_union, category, name);
  if (!view) return std::unexpected(view.error());
  std::unique_ptr<TypeSession> out(new TypeSession());
  out->target_ = &target;
  out->view_ = std::move(*view);
  out->is_new_ = true;
  out->new_kind_ = is_union ? "union" : "struct";
  std::string path;
  for (const std::string& part : category) path += "/" + part;
  out->new_path_ = path + "/" + name;
  out->loaded_ = out->fingerprint();
  return out;
}

const program::DataTypeManager& TypeSession::types() { return view_->editor().types(); }
std::int64_t TypeSession::composite() const { return focus_.value_or(view_->composite()); }
std::int64_t TypeSession::outer() const { return view_->composite(); }

std::optional<std::int64_t> TypeSession::nested_of(std::int64_t type) {
  const program::DataTypeManager& t = types();
  std::int64_t at = type;
  for (int depth = 0; depth < 64 && at > 0; ++depth) {
    const program::DataTypeRecord* r = t.find(at);
    if (r == nullptr) return std::nullopt;
    if (r->kind == TypeKind::Composite) return at;
    if (r->kind != TypeKind::Typedef) return std::nullopt;
    at = r->target;
  }
  return std::nullopt;
}

std::vector<std::pair<std::int64_t, std::int64_t>> TypeSession::changed_nested() {
  if (nested_at_ != changes_) {
    nested_ = view_->changed_nested();
    nested_at_ = changes_;
  }
  return nested_;
}

std::string TypeSession::unused_name(const std::string& category, const std::string& name) {
  const auto taken = [&](const std::string& n) {
    const std::string at = (category == "/" ? std::string() : category) + "/" + n;
    return types().listed_named(at) != nullptr || view_->target().types().listed_named(at) != nullptr;
  };
  if (!taken(name)) return name;
  for (int i = 1;; ++i) {
    const std::string n = name + "_" + std::to_string(i);
    if (!taken(n)) return n;
  }
}
std::optional<std::int64_t> TypeSession::original() const { return view_->original(); }

bool TypeSession::is_union() {
  const program::DataTypeRecord* r = types().find(composite());
  return r != nullptr && r->is_union;
}

bool TypeSession::packed() {
  const program::DataTypeRecord* r = types().find(composite());
  return r != nullptr && r->packing >= 0;
}

std::string TypeSession::name() { return types().name(composite()); }
std::string TypeSession::path() { return types().path(composite()); }
std::string TypeSession::category() { return types().type_category(composite()); }

std::optional<std::string> TypeSession::description() {
  const program::DataTypeRecord* r = types().find(composite());
  return r != nullptr ? r->description : std::nullopt;
}

int TypeSession::length() {
  const program::DataTypeRecord* r = types().find(composite());
  return r != nullptr ? r->length : 0;
}

int TypeSession::alignment() { return types().alignment(composite()); }

int TypeSession::packing() {
  const program::DataTypeRecord* r = types().find(composite());
  return r != nullptr ? r->packing : -1;
}

int TypeSession::min_alignment() {
  const program::DataTypeRecord* r = types().find(composite());
  return r != nullptr ? r->min_alignment : 0;
}

std::vector<EditorRow> TypeSession::rows() {
  const program::DataTypeManager& t = types();
  std::vector<EditorRow> out;
  const program::DataTypeRecord* rec = t.find(composite());
  if (rec == nullptr) return out;
  const bool unpacked_struct = !rec->is_union && rec->packing < 0;
  std::vector<program::TypeComponent> parts = rec->components;
  std::ranges::sort(parts, {}, &program::TypeComponent::ordinal);
  const auto row_of = [&](const program::TypeComponent& c) {
    EditorRow r;
    r.ordinal = c.ordinal;
    r.offset = rec->is_union ? 0 : c.offset;
    r.length = c.length;
    r.type = c.type;
    r.type_name = c.type == 0 ? std::string("undefined") : t.display_name(c.type);
    r.type_path = type_text_of(t, c.type);
    r.name = c.name;
    r.comment = c.comment;
    if (const auto bits = t.bitfield(c.type)) {
      r.bitfield = true;
      r.bit_size = bits->bit_size;
      r.bit_offset = bits->bit_offset;
      r.bitfield_base = bits->base.value_or(0);
      r.bitfield_base_length = bits->base ? t.length(*bits->base) : 0;
      r.bitfield_base_path = type_text_of(t, bits->base.value_or(0));
    }
    r.type_length = c.type == 0 ? 1 : r.bitfield ? c.length : t.length(c.type);
    r.too_big = !r.bitfield && r.type_length > 0 && c.length > 0 && r.type_length > c.length;
    // getDefaultFieldName: none for a zero-width bit-field.
    if (!(r.bitfield && r.bit_size == 0)) r.default_name = "field" + std::to_string(c.ordinal) + (rec->is_union ? std::string() : "_0x" + hex(r.offset));
    return r;
  };
  if (unpacked_struct) {
    std::map<int, const program::TypeComponent*> by_ordinal;
    for (const program::TypeComponent& c : parts) by_ordinal[c.ordinal] = &c;
    const program::TypeComponent* before = nullptr;
    for (int o = 0; o < rec->num_components; ++o) {
      if (const auto it = by_ordinal.find(o); it != by_ordinal.end()) {
        out.push_back(row_of(*it->second));
        before = it->second;
        continue;
      }
      // An undefined byte: StructureDB's offset for an ordinal no component has.
      EditorRow r;
      r.ordinal = o;
      r.offset = o;
      if (before != nullptr) {
        const int end = before->length == 0 ? before->offset : before->offset + before->length - 1;
        r.offset = end + o - before->ordinal - (before->length == 0 ? 1 : 0);
      }
      r.length = 1;
      r.type_name = "undefined";
      r.type_path = "undefined";
      r.undefined = true;
      r.type_length = 1;
      r.default_name = "field" + std::to_string(o) + "_0x" + hex(r.offset);
      out.push_back(std::move(r));
    }
  } else {
    for (const program::TypeComponent& c : parts) out.push_back(row_of(c));
  }
  EditorRow blank;
  blank.ordinal = static_cast<int>(out.size());
  blank.offset = rec->is_union ? 0 : rec->length;
  blank.blank = true;
  blank.undefined = true;
  out.push_back(std::move(blank));
  return out;
}

std::string TypeSession::fingerprint() {
  // The edited type's, whatever's in focus.
  const std::optional<std::int64_t> was = focus_;
  focus_.reset();
  std::string out = name() + "|" + category() + "|" + description().value_or("") + "|" + std::to_string(length()) + "|" + std::to_string(packing()) + "|" +
                    std::to_string(min_alignment());
  for (const EditorRow& r : rows()) {
    out += "\n" + std::to_string(r.ordinal) + ":" + std::to_string(r.offset) + ":" + std::to_string(r.length) + ":" + r.type_path + ":" + r.name.value_or("\x01") +
           ":" + r.comment.value_or("\x01");
  }
  focus_ = was;
  return out;
}

bool TypeSession::has_changes() { return is_new_ || fingerprint() != loaded_ || !changed_nested().empty(); }

int TypeSession::undefined_after(int row) {
  // getNumUndefinedBytesAfter: from its end to the next defined member, or to the end.
  const std::vector<EditorRow> all = rows();
  if (row < 0 || row + 1 >= static_cast<int>(all.size()) || packed() || is_union()) return 0;
  const EditorRow& at = all[static_cast<std::size_t>(row)];
  if (at.blank) return 0;
  const int end = at.offset + at.length;
  int next = length();
  for (std::size_t i = static_cast<std::size_t>(row) + 1; i + 1 < all.size(); ++i) {
    if (!all[i].undefined && all[i].offset >= end) {
      next = all[i].offset;
      break;
    }
  }
  return std::max(0, next - end);
}

int TypeSession::max_add_length(int row, const RowSelection& selection) {
  const std::vector<EditorRow> all = rows();
  const int count = static_cast<int>(all.size()) - 1;
  if (is_union() || packed() || row >= count - 1) return std::numeric_limits<int>::max();
  for (const auto& [from, to] : selection.ranges) {
    if (row >= from && row < to && to - from > 1) {
      const EditorRow& last = all[static_cast<std::size_t>(std::min(to, count) - 1)];
      return last.offset + last.length - all[static_cast<std::size_t>(from)].offset;
    }
  }
  if (row < 0) return 0;
  return all[static_cast<std::size_t>(row)].length + undefined_after(row);
}

int TypeSession::max_replace_length(int row) { return max_add_length(row, {}); }

int TypeSession::max_duplicates(int row) {
  // getMaxDuplicates.
  const std::vector<EditorRow> all = rows();
  const int count = static_cast<int>(all.size()) - 1;
  if (row < 0 || row >= count) return 0;
  const EditorRow& r = all[static_cast<std::size_t>(row)];
  constexpr int kMax = std::numeric_limits<int>::max();
  const int room = kMax - length();
  if (r.length == 0) return room;
  if (!is_union() && !packed() && row < count - 1 && !r.undefined) return undefined_after(row) / r.length;
  return room / r.length;
}

int TypeSession::max_elements(const RowSelection& selection) {
  // getMaxElements: one row, its most duplicates and itself; a range, the bytes in it by the element.
  const std::vector<EditorRow> all = rows();
  if (selection.ranges.size() != 1) return 0;
  const auto [from, to] = selection.ranges.front();
  if (to - from == 1) return max_duplicates(from) + 1;
  const EditorRow& first = all[static_cast<std::size_t>(from)];
  const EditorRow& last = all[static_cast<std::size_t>(to - 1)];
  const int element = first.type_length > 0 ? first.type_length : first.length;
  if (element <= 0) return 0;
  return (last.offset + last.length - first.offset) / element;
}

Result<void> TypeSession::run(const std::string& name, std::vector<Item> items) {
  if (items.empty()) return {};
  ++changes_;
  ChangeSet changes;
  changes.label = name;
  changes.items = items;
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::One;
  options.name = name;
  options.type_sources = sources_;
  auto applied = apply_to_archive(view_->editor(), changes, options);
  if (!applied) {
    // The applier names the item; Ghidra's status line has the message alone.
    std::string message = applied.error().message;
    if (message.starts_with("item ")) {
      if (const auto colon = message.find(": "); colon != std::string::npos) message = message.substr(colon + 2);
    }
    return fail(applied.error().code, message);
  }
  done_.push_back(Step{name, std::move(items)});
  undone_.clear();
  return {};
}

Result<void> TypeSession::edit(const std::string& name, std::vector<Item> items) { return run(name, std::move(items)); }

bool TypeSession::can_undo() const { return !done_.empty(); }
bool TypeSession::can_redo() const { return !undone_.empty(); }
std::string TypeSession::undo_name() const { return done_.empty() ? std::string() : done_.back().name; }
std::string TypeSession::redo_name() const { return undone_.empty() ? std::string() : undone_.back().name; }

Result<void> TypeSession::undo() {
  if (done_.empty()) return {};
  ++changes_;
  for (int i = 0; i < done_.back().view_steps; ++i) {
    auto r = view_->editor().undo();
    if (!r) return std::unexpected(r.error());
  }
  undone_.push_back(std::move(done_.back()));
  done_.pop_back();
  return {};
}

Result<void> TypeSession::redo() {
  if (undone_.empty()) return {};
  ++changes_;
  for (int i = 0; i < undone_.back().view_steps; ++i) {
    auto r = view_->editor().redo();
    if (!r) return std::unexpected(r.error());
  }
  done_.push_back(std::move(undone_.back()));
  undone_.pop_back();
  return {};
}

Result<RowSelection> TypeSession::compound(const std::string& name, const std::function<Result<RowSelection>()>& body) {
  const std::size_t before = done_.size();
  const std::vector<Step> redo = undone_;
  Result<RowSelection> out = body();
  const auto taken = static_cast<int>(done_.size() - before);
  if (!out) {
    // All or nothing: what it did goes.
    for (int i = 0; i < taken; ++i) {
      if (auto r = undo(); !r) return std::unexpected(r.error());
    }
    done_.resize(before);
    undone_ = redo;
    return out;
  }
  if (taken <= 1) {
    if (taken == 1) done_.back().name = name;
    return out;
  }
  Step joined{name, {}, 0};
  for (std::size_t i = before; i < done_.size(); ++i) {
    joined.items.insert(joined.items.end(), done_[i].items.begin(), done_[i].items.end());
    joined.view_steps += done_[i].view_steps;
  }
  done_.resize(before);
  done_.push_back(std::move(joined));
  return out;
}

Result<RowSelection> TypeSession::move_to(const RowSelection& selection, int to) {
  // Each row past it a Move Up or Move Down, as one step.
  if (selection.ranges.size() != 1) return fail(Errc::InvalidArgument, "Can only move a contiguous selection.");
  const auto [from, end] = selection.ranges.front();
  if (to >= from && to <= end) return RowSelection::span(from, end);
  return compound("Move Components", [&]() -> Result<RowSelection> {
    RowSelection at = RowSelection::span(from, end);
    if (to < from) {
      for (int i = from; i > to; --i) {
        auto r = move_up(at);
        if (!r) return r;
        at = *r;
      }
    } else {
      for (int i = end; i < to; ++i) {
        auto r = move_down(at);
        if (!r) return r;
        at = *r;
      }
    }
    return at;
  });
}

Result<RowSelection> TypeSession::swap(int a, int b) {
  if (a == b) return RowSelection::row(a);
  const int lo = std::min(a, b), hi = std::max(a, b);
  return compound("Swap Components", [&]() -> Result<RowSelection> {
    // The later one up to the earlier's place, then the earlier (now a row on) down to the later's.
    auto r = move_to(RowSelection::row(hi), lo);
    if (!r) return r;
    auto s = move_to(RowSelection::row(lo + 1), hi + 1);
    if (!s) return s;
    return RowSelection::row(a == lo ? hi : lo);
  });
}

Result<RowSelection> TypeSession::place_at(int row, int offset, bool push) {
  // The layout map's drag: a structure that isn't packed.
  if (is_union() || packed()) return fail(Errc::InvalidArgument, "Members are placed at offsets only in a structure that isn't packed.");
  const std::vector<EditorRow> all = rows();
  if (row < 0 || row >= static_cast<int>(all.size()) - 1) return fail(Errc::InvalidArgument, "no member there");
  const EditorRow m = all[static_cast<std::size_t>(row)];
  if (m.undefined) return fail(Errc::InvalidArgument, "an undefined byte isn't moved");
  if (offset < 0) return fail(Errc::InvalidArgument, "Offset cannot be negative.");
  if (offset == m.offset) return RowSelection::row(row);
  const std::string me = path();
  const auto put = [&](std::vector<Item>& items, bool insert) {
    Value::Object f{{"type", text(me)}, {"offset", number(offset)}};
    if (m.bitfield) {
      f.emplace_back("base", text(m.bitfield_base_path));
      f.emplace_back("bits", number(m.bit_size));
      f.emplace_back("byte_width", number(m.length));
      f.emplace_back("bit_offset", number(m.bit_offset));
    } else {
      f.emplace_back("member", text(m.type_path));
      f.emplace_back("length", number(m.length));
    }
    if (m.name) f.emplace_back("name", text(*m.name));
    if (m.comment) f.emplace_back("comment", text(*m.comment));
    items.push_back(make(m.bitfield ? "type_bitfield_insert" : insert ? "type_member_insert" : "type_member_replace", std::move(f)));
  };
  std::vector<Item> items;
  if (push) {
    // Taken out (what's after it moving up), then inserted at the offset (what's there moving along).
    const int at = offset > m.offset ? offset - m.length : offset;
    items.push_back(make("type_member_delete", {{"type", text(me)}, {"ordinals", Value::list({number(m.ordinal)})}}));
    const int wanted = offset;
    offset = at;
    put(items, true);
    offset = wanted;
  } else {
    // Over undefined bytes only, never over another member.
    const int end = offset + m.length;
    for (const EditorRow& r : all) {
      if (r.blank || r.undefined || r.ordinal == m.ordinal) continue;
      const int r_end = r.offset + std::max(r.length, 1);
      if (offset < r_end && end > r.offset) return fail(Errc::InvalidArgument, "It would overlap " + (r.name ? *r.name : r.default_name) + ".");
    }
    items.push_back(make("type_member_clear", {{"type", text(me)}, {"ordinal", number(m.ordinal)}}));
    // Past the end the structure grows to hold it (replaceAtOffset needs the offset inside it).
    if (end > length()) items.push_back(make("type_length", {{"type", text(me)}, {"length", number(end)}}));
    put(items, false);
  }
  if (auto r = run(push ? "Move Component" : "Place Component", std::move(items)); !r) return std::unexpected(r.error());
  const std::vector<EditorRow> now = rows();
  for (std::size_t i = 0; i + 1 < now.size(); ++i) {
    if (!now[i].undefined && now[i].offset == (push && offset > m.offset ? offset - m.length : offset)) return RowSelection::row(static_cast<int>(i));
  }
  return RowSelection::row(row);
}

std::vector<Item> TypeSession::edits() const {
  std::vector<Item> out;
  for (const Step& s : done_) out.insert(out.end(), s.items.begin(), s.items.end());
  return out;
}

Item TypeSession::apply_item() {
  Value::List list;
  for (const Item& item : edits()) {
    Value::Object o{{"op", text(item.op)}};
    o.insert(o.end(), item.fields.begin(), item.fields.end());
    list.push_back(Value::object(std::move(o)));
  }
  if (is_new_ || !original() || target_->types().find(*original()) == nullptr) {
    return make("type_edit", {{"new", Value::object({{"kind", text(new_kind_.empty() ? (is_union() ? "union" : "struct") : new_kind_)},
                                                       {"path", text(new_path_.empty() ? path() : new_path_)}})},
                              {"edits", Value::list(std::move(list))}});
  }
  return make("type_edit", {{"type", text(target_->types().path(*original()))}, {"edits", Value::list(std::move(list))}});
}

namespace {

/// Weighs a type as written: in the copy, else the target (which the copy would bring it from).
Result<Measured> measure(edit::TypeView& view, std::string_view written) {
  view.set_bringing(false);
  auto spec = view.editor().parse_type(written);
  view.set_bringing(true);
  edit::Editor* in = &view.editor();
  if (!spec && spec.error().code == Errc::NotFound) {
    spec = view.target().parse_type(written);
    in = &view.target();
  }
  if (!spec) return std::unexpected(spec.error());
  Measured m;
  m.text = std::string(written);
  m.display = m.text;
  m.length = in->type_length(*spec);
  using K = edit::TypeSpec::Kind;
  if (spec->kind == K::Pointer) {
    m.pointer = true;
    m.default_pointer = spec->target == nullptr;
  } else if (spec->kind == K::Builtin) {
    m.builtin_dynamic = m.length < 0;
  } else if (spec->kind == K::Stored) {
    if (spec->id == 0) {
      m.is_default = true;
      m.length = 1;
    } else {
      const program::DataTypeManager& types = in->types();
      const program::DataTypeRecord* r = types.find(spec->id);
      if (r != nullptr) {
        if (r->kind == TypeKind::Pointer) {
          m.pointer = true;
          m.default_pointer = r->target == -1;
        }
        const program::DataTypeRecord* base = types.find(types.typedef_base(spec->id));
        if (base != nullptr && base->kind == TypeKind::FunctionDef) m.function = true;
        if (r->kind == TypeKind::Builtin && m.length < 0) m.builtin_dynamic = true;
      }
      if (in == &view.editor()) m.id = spec->id;
      m.display = types.display_name(spec->id);
    }
  }
  return m;
}

}  // namespace

std::optional<int> TypeSession::length_of(std::string_view written) {
  auto m = measure(*view_, written);
  if (!m) return std::nullopt;
  return m->length;
}

Result<std::int64_t> TypeSession::type_of(std::string_view written) {
  auto m = measure(*view_, written);
  if (!m) return std::unexpected(m.error());
  return m->id.value_or(-1);
}

Result<void> TypeSession::allowed(std::int64_t type) {
  // checkIsAllowableDataType: not itself, not one that holds it.
  if (type == composite()) return fail(Errc::InvalidArgument, "Data type \"" + types().display_name(type) + "\" can't contain itself.");
  std::vector<std::int64_t> pending{type};
  std::set<std::int64_t> seen;
  const program::DataTypeManager& t = types();
  while (!pending.empty()) {
    const std::int64_t at = pending.back();
    pending.pop_back();
    if (!seen.insert(at).second) continue;
    if (at == composite() && at != type) {
      return fail(Errc::InvalidArgument, "Data type \"" + t.display_name(type) + "\" has \"" + t.display_name(composite()) + "\" within it.");
    }
    const program::DataTypeRecord* r = t.find(at);
    if (r == nullptr) continue;
    if (r->kind == TypeKind::Composite) {
      for (const program::TypeComponent& c : r->components) pending.push_back(c.type);
    } else if (r->kind == TypeKind::Array || r->kind == TypeKind::Typedef) {
      pending.push_back(r->target);
    }
  }
  return {};
}

// --- Replacing ---------------------------------------------------------------------------------

Result<RowSelection> TypeSession::set_type(int row, std::string_view written, std::optional<int> given) { return replace_text(row, written, given, true); }

Result<RowSelection> TypeSession::replace_text(int row, std::string_view written, std::optional<int> given, bool typed) {
  // ComponentDataTypeCellEditor and setComponentDataType ("Set Datatype") when typed; replace(row,
  // dt, len) for a drop, which leaves the room to checkForReplace.
  // A bit-field written T:n (DataTypeParser's; no space after the colon).
  if (const auto colon = written.rfind(':'); colon != std::string_view::npos && colon + 1 < written.size() &&
                                              std::all_of(written.begin() + static_cast<std::ptrdiff_t>(colon) + 1, written.end(), [](char c) { return c >= '0' && c <= '9'; })) {
    std::string base(written.substr(0, colon));
    while (!base.empty() && base.back() == ' ') base.pop_back();
    return bitfield_text(row, base, std::stoi(std::string(written.substr(colon + 1))));
  }
  const std::vector<EditorRow> all = rows();
  if (row < 0 || row >= static_cast<int>(all.size())) return fail(Errc::InvalidArgument, "no row " + std::to_string(row));
  const EditorRow& at = all[static_cast<std::size_t>(row)];
  auto m = measure(*view_, written);
  if (!m) return fail(Errc::InvalidArgument, "Unrecognized data type of \"" + std::string(written) + "\" entered.");
  if (m->id) {
    if (auto a = allowed(*m->id); !a) return std::unexpected(a.error());
  }
  std::string written_type = m->text;
  int new_length = m->length;
  if (m->function) {
    // A function definition is never sized: a pointer to it.
    written_type += " *";
    auto p = measure(*view_, written_type);
    new_length = p ? p->length : -1;
  } else if (new_length < 0) {
    if (!given) return fail(Errc::InvalidArgument, "Can't currently add this data type.");
    new_length = *given;
  }
  if (new_length <= 0 && !m->is_default) {
    // A flexible array (T[0]) measures 1 here and 0 in the structure.
    if (new_length < 0) return fail(Errc::InvalidArgument, "Can't currently add this data type.");
  }
  const bool union_ = is_union();
  const bool np = !union_ && !packed();
  const std::string me = path();
  if (at.blank) {
    // setComponentDataTypeInstance on the blank row: insert (an append).
    if (m->is_default && union_) return fail(Errc::InvalidArgument, "Inserting undefined bytes is not allowed in a union.");
    Value::Object f{{"type", text(me)}, {"ordinal", number(at.ordinal)}, {"member", text(m->is_default && !np ? "undefined1" : written_type)}};
    if (!m->is_default) f.emplace_back("length", number(new_length));
    if (auto r = run("Set Datatype", {make("type_member_insert", std::move(f))}); !r) return std::unexpected(r.error());
    return RowSelection::row(static_cast<int>(rows().size()) - 1);
  }
  // Equivalent and as long: no change.
  if (m->id && *m->id == at.type && new_length == at.length) return RowSelection::row(row);
  const int max = max_replace_length(row);
  if (typed && new_length > max) {
    return fail(Errc::InvalidArgument, m->display + " doesn't fit within " + std::to_string(max) + " bytes, need " + std::to_string(new_length) + " bytes");
  }
  if (m->is_default) {
    // undefined: a structure that isn't packed clears it; otherwise undefined1.
    if (np) {
      if (auto r = run("Set Datatype", {make("type_member_clear", {{"type", text(me)}, {"ordinal", number(at.ordinal)}})}); !r) return std::unexpected(r.error());
      return RowSelection::span(row, row + std::max(1, at.length));
    }
    written_type = "undefined1";
    new_length = 1;
  }
  const bool last = row >= static_cast<int>(all.size()) - 2;
  if (np && !last && new_length > at.length) {
    // checkForReplace.
    const int room = at.length + undefined_after(row);
    if (new_length > room) {
      const int shortfall = new_length - room;
      bool defined_after = false;
      for (std::size_t i = static_cast<std::size_t>(row) + 1; i + 1 < all.size(); ++i) defined_after = defined_after || !all[i].undefined;
      if (!defined_after) {
        return fail(Errc::InvalidArgument, std::to_string(new_length) + " byte replacement at 0x" + hex(at.offset) + " requires structure length of " +
                                               std::to_string(length() + shortfall) + "-bytes.");
      }
      return fail(Errc::InvalidArgument, std::to_string(new_length) + " byte replacement at 0x" + hex(at.offset) + " requires " + std::to_string(shortfall) +
                                             " additional undefined bytes.");
    }
  }
  std::vector<Item> items;
  if (union_) {
    // UnionEditorModel.replace: delete and insert at the same ordinal, the name and comment kept.
    items.push_back(make("type_member_delete", {{"type", text(me)}, {"ordinals", Value::list({number(at.ordinal)})}}));
    Value::Object f{{"type", text(me)}, {"ordinal", number(at.ordinal)}, {"member", text(written_type)}, {"length", number(new_length)}};
    if (at.name) f.emplace_back("name", text(*at.name));
    if (at.comment) f.emplace_back("comment", text(*at.comment));
    items.push_back(make("type_member_insert", std::move(f)));
    if (auto r = run("Replace Component", std::move(items)); !r) return std::unexpected(r.error());
    return RowSelection::row(row);
  }
  if (np && last) {
    // The last member grows the structure as far as it needs (growStructure).
    const int room = at.length + undefined_after(row);
    if (new_length > room) items.push_back(make("type_length", {{"type", text(me)}, {"length", number(length() + new_length - room)}}));
  }
  Value::Object f{{"type", text(me)}, {"ordinal", number(at.ordinal)}, {"member", text(written_type)}, {"length", number(new_length)}};
  if (at.name) f.emplace_back("name", text(*at.name));
  if (at.comment) f.emplace_back("comment", text(*at.comment));
  items.push_back(make("type_member_replace", std::move(f)));
  if (auto r = run("Set Datatype", std::move(items)); !r) return std::unexpected(r.error());
  // A shorter one leaves undefined bytes after it, selected with it.
  if (np && new_length < at.length) return RowSelection::span(row, row + 1 + (at.length - std::max(new_length, 0)));
  return RowSelection::row(row);
}

Result<RowSelection> TypeSession::bitfield_text(int row, const std::string& base, int bits) {
  // A bit-field typed into a row: in a packed structure or a union, the member there replaced by it
  // (its name and comment kept), at the end on the blank row; in one that isn't packed, at the row's
  // offset in storage of its base's size.
  const std::vector<EditorRow> all = rows();
  if (row < 0 || row >= static_cast<int>(all.size())) return fail(Errc::InvalidArgument, "no row " + std::to_string(row));
  const EditorRow& at = all[static_cast<std::size_t>(row)];
  auto m = measure(*view_, base);
  if (!m) return fail(Errc::InvalidArgument, "Unrecognized data type of \"" + base + "\" entered.");
  const std::string me = path();
  std::vector<Item> items;
  Value::Object f{{"type", text(me)}, {"base", text(base)}, {"bits", number(bits)}};
  if (at.name) f.emplace_back("name", text(*at.name));
  if (at.comment) f.emplace_back("comment", text(*at.comment));
  if (is_union() || packed()) {
    if (!at.blank) {
      items.push_back(make("type_member_delete", {{"type", text(me)}, {"ordinals", Value::list({number(at.ordinal)})}}));
      f.emplace_back("ordinal", number(at.ordinal));
    }
  } else if (!at.blank) {
    if (!at.undefined) items.push_back(make("type_member_clear", {{"type", text(me)}, {"ordinal", number(at.ordinal)}}));
    f.emplace_back("offset", number(at.offset));
    f.emplace_back("byte_width", number(std::max(1, m->length)));
    f.emplace_back("bit_offset", number(0));
  }
  items.push_back(make("type_bitfield_insert", std::move(f)));
  if (auto r = run("Set Datatype", std::move(items)); !r) return std::unexpected(r.error());
  return RowSelection::row(row);
}

Result<RowSelection> TypeSession::insert(int row, std::string_view written, std::optional<int> given) {
  // CompEditorModel.insert (a Ctrl drop): before the row, nothing consumed.
  const std::vector<EditorRow> all = rows();
  if (row < 0 || row >= static_cast<int>(all.size())) return fail(Errc::InvalidArgument, "no row " + std::to_string(row));
  auto m = measure(*view_, written);
  if (!m) return fail(Errc::InvalidArgument, "Unrecognized data type of \"" + std::string(written) + "\" entered.");
  if (m->id) {
    if (auto a = allowed(*m->id); !a) return std::unexpected(a.error());
  }
  if (m->is_default && is_union()) return fail(Errc::InvalidArgument, "Inserting undefined bytes is not allowed in a union.");
  int new_length = m->length;
  std::string written_type = m->text;
  if (m->function) {
    written_type += " *";
    auto p = measure(*view_, written_type);
    new_length = p ? p->length : -1;
  } else if (new_length < 0) {
    if (!given) return fail(Errc::InvalidArgument, "Can't currently add this data type.");
    new_length = *given;
  }
  Value::Object f{{"type", text(path())}, {"ordinal", number(all[static_cast<std::size_t>(row)].ordinal)}, {"member", text(written_type)}};
  if (!m->is_default) f.emplace_back("length", number(new_length));
  std::vector<Item> items{make("type_member_insert", std::move(f))};
  // consumeByComponent(row - 1): one before it longer than it takes the new bytes.
  if (row > 0 && !is_union() && all[static_cast<std::size_t>(row) - 1].too_big) {
    items.push_back(make("type_member_fit", {{"type", text(path())}, {"member", text(all[static_cast<std::size_t>(row) - 1].type_path)}}));
  }
  if (auto r = run("Insert Component", std::move(items)); !r) return std::unexpected(r.error());
  return RowSelection::row(row + 1);
}

Result<RowSelection> TypeSession::add(const RowSelection& selection, int row, std::string_view written, std::optional<int> given) {
  // CompEditorModel.add(row, dt): a drop, a favorite, Create Pointer.
  std::vector<EditorRow> all = rows();
  if (row < 0 || row >= static_cast<int>(all.size())) return std::unexpected(Error{Errc::InvalidArgument, "no row " + std::to_string(row)});
  // The selected range holding the row is the target.
  int from = row, to = row + 1;
  for (const auto& [a, b] : selection.ranges) {
    if (row >= a && row < b) {
      from = a;
      to = std::min(b, static_cast<int>(all.size()) - 1);
      break;
    }
  }
  const EditorRow& at = all[static_cast<std::size_t>(from)];
  auto m = measure(*view_, written);
  if (!m) return fail(Errc::InvalidArgument, "Unrecognized data type of \"" + std::string(written) + "\" entered.");
  // DataUtilities.reconcileAppliedDataType(current, new, true): pointers stack.
  std::string result = m->text;
  bool current_pointer = false;
  std::int64_t inner = at.type;
  int levels = 0;
  if (!at.blank && at.type > 0) {
    const program::DataTypeRecord* r = types().find(at.type);
    current_pointer = r != nullptr && r->kind == TypeKind::Pointer;
    while (r != nullptr && r->kind == TypeKind::Pointer) {
      ++levels;
      inner = r->target;
      r = types().find(inner);
    }
  }
  if (m->is_default) {
    result = "undefined";
  } else if (current_pointer && m->pointer) {
    if (m->default_pointer) result = at.type_path + " *";
  } else if (current_pointer) {
    result = m->text;
    for (int i = 0; i < levels; ++i) result += " *";
  } else if (m->function) {
    result = m->text + " *";
  }
  if (!current_pointer && m->id) {
    if (auto a = allowed(*m->id); !a) return std::unexpected(a.error());
  }
  auto r = measure(*view_, result);
  int new_length = r ? r->length : m->length;
  if (new_length < 0) {
    if (!given) return fail(Errc::InvalidArgument, "Can't currently add this data type.");
    new_length = *given;
  }
  if (new_length == 0 && !m->is_default) return fail(Errc::InvalidArgument, "Data types of size 0 are not allowed.");
  if (at.blank) return insert(from, result, new_length);
  if (to - from > 1) return replace_range_text(from, to, result, new_length);
  return replace_text(from, result, new_length, false);
}


Result<RowSelection> TypeSession::replace_range_text(int from, int to, const std::string& type, int len) {
  // replaceComponentRange: StructureEditorModel.replaceRange ("Replace Multiple") or the union's.
  const std::vector<EditorRow> all = rows();
  const EditorRow& first = all[static_cast<std::size_t>(from)];
  const EditorRow& last = all[static_cast<std::size_t>(to - 1)];
  const std::string me = path();
  auto m = measure(*view_, type);
  const std::string display = m ? m->display : type;
  Value::List doomed;
  for (int r = from; r < to; ++r) doomed.push_back(number(all[static_cast<std::size_t>(r)].ordinal));
  std::vector<Item> items{make("type_member_delete", {{"type", text(me)}, {"ordinals", Value::list(doomed)}})};
  const auto copy = [&](int ordinal, bool named) {
    Value::Object f{{"type", text(me)}, {"ordinal", number(ordinal)}, {"member", text(type)}, {"length", number(len)}};
    if (named && first.name) f.emplace_back("name", text(*first.name));
    if (named && first.comment) f.emplace_back("comment", text(*first.comment));
    return make("type_member_insert", std::move(f));
  };
  if (is_union()) {
    if (len <= 0) return fail(Errc::InvalidArgument, "Can not replace a range with a " + std::to_string(len) + " length data type.");
    items.push_back(copy(first.ordinal, true));
    if (auto r = run("Insert Multiple", std::move(items)); !r) return std::unexpected(r.error());
    return RowSelection::row(from);
  }
  const int bytes = last.offset + last.length - first.offset;
  if (len > bytes) return fail(Errc::InvalidArgument, "\"" + display + "\" does not fit in selection.");
  const int count = len > 0 ? bytes / len : 0;
  for (int i = 0; i < count; ++i) items.push_back(copy(first.ordinal + i, i == 0));
  int filler = 0;
  if (!packed()) {
    filler = bytes - count * len;
    for (int i = 0; i < filler; ++i) {
      items.push_back(make("type_member_insert", {{"type", text(me)}, {"ordinal", number(first.ordinal + count + i)}, {"member", text("undefined")}, {"length", number(1)}}));
    }
  }
  if (auto r = run("Replace Multiple", std::move(items)); !r) return std::unexpected(r.error());
  return RowSelection::span(from, from + count + filler);
}

Result<void> TypeSession::set_field_name(int row, const std::optional<std::string>& wanted) {
  // CompEditorModel.setComponentName ("Set Field Name"): trimmed, blank the default, the default
  // name itself the default.
  const std::vector<EditorRow> all = rows();
  if (row < 0 || row >= static_cast<int>(all.size())) return fail(Errc::InvalidArgument, "no row " + std::to_string(row));
  const EditorRow& at = all[static_cast<std::size_t>(row)];
  if (at.undefined) return fail(Errc::InvalidArgument, "Name field is not editable for Undefined byte.");
  std::optional<std::string> name;
  if (wanted) {
    std::string t = *wanted;
    const auto a = t.find_first_not_of(" \t\r\n\f\v");
    t = a == std::string::npos ? std::string() : t.substr(a, t.find_last_not_of(" \t\r\n\f\v") - a + 1);
    for (char& c : t) {
      if (std::isspace(static_cast<unsigned char>(c)) != 0) c = '_';
    }
    if (!t.empty() && t != at.default_name) name = t;
  }
  if (name == at.name) return {};
  return run("Set Field Name", {make("type_member_edit", {{"type", text(path())}, {"ordinal", number(at.ordinal)}, {"name", name ? text(*name) : Value()}})});
}

Result<void> TypeSession::set_field_comment(int row, const std::optional<std::string>& comment) {
  const std::vector<EditorRow> all = rows();
  if (row < 0 || row >= static_cast<int>(all.size())) return fail(Errc::InvalidArgument, "no row " + std::to_string(row));
  const EditorRow& at = all[static_cast<std::size_t>(row)];
  if (at.undefined) return fail(Errc::InvalidArgument, "Comment field is not editable for Undefined byte.");
  const std::optional<std::string> want = comment && !comment->empty() ? comment : std::nullopt;
  if (want == at.comment) return {};
  return run("Set Component Comment",
             {make("type_member_edit", {{"type", text(path())}, {"ordinal", number(at.ordinal)}, {"comment", want ? text(*want) : Value()}})});
}

Result<RowSelection> TypeSession::insert_undefined(const RowSelection& selection) {
  // InsertUndefinedAction: one undefined byte before the first selected row ("Insert Component").
  if (is_union()) return fail(Errc::InvalidArgument, "Inserting undefined bytes is not allowed in a union.");
  const std::vector<EditorRow> all = rows();
  const int row = std::max(0, selection.first());
  if (row >= static_cast<int>(all.size())) return fail(Errc::InvalidArgument, "no row " + std::to_string(row));
  std::vector<Item> items{make("type_member_insert", {{"type", text(path())},
                                                       {"ordinal", number(all[static_cast<std::size_t>(row)].ordinal)},
                                                       {"member", text(packed() ? "undefined1" : "undefined")},
                                                       {"length", number(1)}})};
  if (row > 0 && all[static_cast<std::size_t>(row) - 1].too_big) {
    items.push_back(make("type_member_fit", {{"type", text(path())}, {"member", text(all[static_cast<std::size_t>(row) - 1].type_path)}}));
  }
  if (auto r = run("Insert Component", std::move(items)); !r) return std::unexpected(r.error());
  // The selected rows move down with what they were on.
  RowSelection out;
  for (const auto& [a, b] : selection.ranges) out.ranges.emplace_back(a >= row ? a + 1 : a, b > row ? b + 1 : b);
  return out;
}

namespace {

/// The items that put back a member taken out of a structure or union (its type, length, name and
/// comment), before the member at `ordinal`.
Item reinsert(const std::string& owner, const EditorRow& m, int ordinal, bool unpacked_struct) {
  if (m.bitfield) {
    Value::Object f{{"type", text(owner)}, {"base", text(m.bitfield_base_path)}, {"bits", number(m.bit_size)}, {"ordinal", number(ordinal)}};
    if (unpacked_struct) {
      f.emplace_back("byte_width", number(m.length));
      f.emplace_back("bit_offset", number(m.bit_offset));
    }
    if (m.name) f.emplace_back("name", text(*m.name));
    if (m.comment) f.emplace_back("comment", text(*m.comment));
    return make("type_bitfield_insert", std::move(f));
  }
  Value::Object f{{"type", text(owner)}, {"ordinal", number(ordinal)}, {"member", text(m.type_path)}, {"length", number(m.length)}};
  if (m.name) f.emplace_back("name", text(*m.name));
  if (m.comment) f.emplace_back("comment", text(*m.comment));
  return make("type_member_insert", std::move(f));
}

}  // namespace

Result<RowSelection> TypeSession::move_up(const RowSelection& selection) {
  const std::vector<EditorRow> all = rows();
  const int count = static_cast<int>(all.size()) - 1;
  if (selection.ranges.size() != 1) return fail(Errc::InvalidArgument, "Can only move a contiguous selection.");
  const auto [from, to_raw] = selection.ranges.front();
  const int to = std::min(to_raw, count);
  if (from <= 0 || from >= count) return fail(Errc::InvalidArgument, "Can't move up from here.");
  return move_block(from, to, true);
}

Result<RowSelection> TypeSession::move_down(const RowSelection& selection) {
  const std::vector<EditorRow> all = rows();
  const int count = static_cast<int>(all.size()) - 1;
  if (selection.ranges.size() != 1) return fail(Errc::InvalidArgument, "Can only move a contiguous selection.");
  const auto [from, to] = selection.ranges.front();
  if (to >= count || from >= count) return fail(Errc::InvalidArgument, "Can't move down from here.");
  return move_block(from, to, false);
}

Result<RowSelection> TypeSession::move_block(int from, int to, bool up) {
  // shiftComponentsUp and shiftComponentsDown ("Shift Up", "Shift Down"): the row past the block
  // taken out (with the undefined bytes a bit-field leaves, deleteComponentAndResidual) and put back
  // at the block's other end.
  const std::vector<EditorRow> all = rows();
  const std::string me = path();
  const bool unpacked_struct = !is_union() && !packed();
  const int neighbor = up ? from - 1 : to;
  const EditorRow& n = all[static_cast<std::size_t>(neighbor)];
  std::vector<Item> items{make("type_member_delete", {{"type", text(me)}, {"ordinals", Value::list({number(n.ordinal)})}})};
  int residual = 0;
  if (unpacked_struct && n.bitfield) {
    // The rows as the delete leaves them: the bit-field's bytes no other member covers become
    // undefined bytes in its place, and those from its row down within its length go.
    std::set<int> covered;
    for (const EditorRow& r : all) {
      if (r.blank || r.undefined || r.ordinal == n.ordinal) continue;
      for (int b = r.offset; b < r.offset + r.length; ++b) covered.insert(b);
    }
    std::vector<int> freed;
    for (int b = n.offset; b < n.offset + n.length; ++b) {
      if (!covered.contains(b)) freed.push_back(b);
    }
    std::vector<std::pair<int, bool>> after;  // offset, undefined
    for (const EditorRow& r : all) {
      if (r.blank || r.ordinal == n.ordinal) continue;
      after.emplace_back(r.offset, r.undefined);
    }
    for (int b : freed) after.emplace_back(b, true);
    std::ranges::stable_sort(after, {}, &std::pair<int, bool>::first);
    for (int i = neighbor + n.length - 1; i >= neighbor; --i) {
      if (i < static_cast<int>(after.size()) && after[static_cast<std::size_t>(i)].second && after[static_cast<std::size_t>(i)].first >= n.offset) {
        items.push_back(make("type_member_delete", {{"type", text(me)}, {"ordinals", Value::list({number(i)})}}));
        ++residual;
      }
    }
  }
  // Where it goes back: after the block (now a row up) or before it.
  const int at = up ? all[static_cast<std::size_t>(to - 1)].ordinal : all[static_cast<std::size_t>(from)].ordinal;
  for (int i = 0; i < residual; ++i) {
    items.push_back(make("type_member_insert", {{"type", text(me)}, {"ordinal", number(at)}, {"member", text("undefined")}, {"length", number(1)}}));
  }
  items.push_back(reinsert(me, n, at, unpacked_struct));
  if (auto r = run(up ? "Shift Up" : "Shift Down", std::move(items)); !r) return std::unexpected(r.error());
  return up ? RowSelection::span(from - 1, to - 1) : RowSelection::span(from + 1, to + 1);
}

Result<RowSelection> TypeSession::clear(const RowSelection& selection) {
  // StructureEditorModel.clearComponents ("Clear Components"): back to front, each member's bytes
  // undefined, nothing moved; one before it longer than it takes them.
  if (is_union()) return fail(Errc::InvalidArgument, "Clearing is not allowed.");
  if (packed()) return fail(Errc::InvalidArgument, "Clearing is not allowed.");
  const std::vector<EditorRow> all = rows();
  const int count = static_cast<int>(all.size()) - 1;
  std::vector<int> picked;
  for (int r : selection.rows()) {
    if (r < count) picked.push_back(r);
  }
  if (picked.empty()) return fail(Errc::InvalidArgument, "Only selections can be cleared.");
  std::vector<Item> items;
  for (auto it = picked.rbegin(); it != picked.rend(); ++it) {
    const EditorRow& at = all[static_cast<std::size_t>(*it)];
    if (at.undefined) continue;
    items.push_back(make("type_member_clear", {{"type", text(path())}, {"ordinal", number(at.ordinal)}}));
    if (*it > 0 && all[static_cast<std::size_t>(*it) - 1].too_big) {
      items.push_back(make("type_member_fit", {{"type", text(path())}, {"member", text(all[static_cast<std::size_t>(*it) - 1].type_path)}}));
    }
  }
  if (auto r = run("Clear Components", std::move(items)); !r) return std::unexpected(r.error());
  // Each cleared row its undefined bytes, the rows after moved along.
  RowSelection out;
  int shift = 0;
  for (int r = 0; r < count; ++r) {
    const EditorRow& at = all[static_cast<std::size_t>(r)];
    const bool chosen = std::ranges::contains(picked, r);
    const int span = at.undefined ? 1 : std::max(1, at.length);
    if (chosen) {
      if (!out.ranges.empty() && out.ranges.back().second == r + shift) {
        out.ranges.back().second += span;
      } else {
        out.ranges.emplace_back(r + shift, r + shift + span);
      }
    }
    if (chosen && !at.undefined) shift += span - 1;
  }
  return out;
}

Result<RowSelection> TypeSession::duplicate(int row, int copies) {
  // duplicateMultiple ("Duplicate Components"): copies after it of its type and length, without
  // its name or comment; in a structure that isn't packed they take the undefined bytes after it.
  const std::vector<EditorRow> all = rows();
  const int count = static_cast<int>(all.size()) - 1;
  if (row < 0 || row >= count || copies <= 0) return fail(Errc::InvalidArgument, "nothing to duplicate");
  const EditorRow& at = all[static_cast<std::size_t>(row)];
  const bool union_ = is_union();
  const bool np = !union_ && !packed();
  const bool last = row == count - 1;
  if (at.bitfield && np && !last) return fail(Errc::InvalidArgument, "A bit-field can't be duplicated here.");
  if (copies > max_duplicates(row)) return fail(Errc::InvalidArgument, "There isn't room for " + std::to_string(copies) + " copies.");
  std::vector<Item> items;
  if (np && !last && at.length > 0 && !at.undefined) {
    Value::List doomed;
    for (int i = 0; i < at.length * copies; ++i) doomed.push_back(number(at.ordinal + 1 + i));
    items.push_back(make("type_member_delete", {{"type", text(path())}, {"ordinals", Value::list(doomed)}}));
  }
  for (int i = 0; i < copies; ++i) {
    if (at.bitfield) {
      EditorRow plain = at;
      plain.name.reset();
      plain.comment.reset();
      items.push_back(reinsert(path(), plain, at.ordinal + 1, np));
      continue;
    }
    Value::Object f{{"type", text(path())}, {"ordinal", number(at.ordinal + 1)}, {"member", text(at.type_path)}};
    if (!at.undefined) f.emplace_back("length", number(at.length));
    items.push_back(make("type_member_insert", std::move(f)));
  }
  if (auto r = run(union_ ? "Insert Multiple" : "Duplicate Components", std::move(items)); !r) return std::unexpected(r.error());
  return RowSelection::row(row + copies);
}

Result<RowSelection> TypeSession::remove(const RowSelection& selection) {
  // deleteSelectedComponents ("Delete Components").
  const std::vector<EditorRow> all = rows();
  const int count = static_cast<int>(all.size()) - 1;
  Value::List doomed;
  int first = -1;
  for (int r : selection.rows()) {
    if (r >= count) continue;
    doomed.push_back(number(all[static_cast<std::size_t>(r)].ordinal));
    if (first < 0) first = r;
  }
  if (doomed.empty()) return fail(Errc::InvalidArgument, "Deleting is not allowed.");
  if (auto r = run("Delete Components", {make("type_member_delete", {{"type", text(path())}, {"ordinals", Value::list(doomed)}})}); !r) {
    return std::unexpected(r.error());
  }
  return RowSelection::row(std::min(first, static_cast<int>(rows().size()) - 1));
}

Result<RowSelection> TypeSession::create_pointer(const RowSelection& selection) {
  if (selection.ranges.size() != 1) return fail(Errc::InvalidArgument, "Replace data type only works on a contiguous selection");
  return add(selection, selection.first(), "pointer");
}

Result<RowSelection> TypeSession::create_array(const RowSelection& selection, int elements) {
  // createArray ("Create Array"): of the first member's type, each element its length.
  const std::vector<EditorRow> all = rows();
  const int count = static_cast<int>(all.size()) - 1;
  if (selection.ranges.size() != 1) return fail(Errc::InvalidArgument, "Can only create arrays on a contiguous selection.");
  const auto [from, to_raw] = selection.ranges.front();
  const int to = std::min(to_raw, count);
  if (from >= count) return fail(Errc::InvalidArgument, "A component must be selected.");
  const EditorRow& at = all[static_cast<std::size_t>(from)];
  if (at.bitfield) return fail(Errc::InvalidArgument, "Array not permitted in current context");
  if (at.type_length >= 0 && at.type_length != at.length && !at.undefined) return fail(Errc::InvalidArgument, "Array not permitted in current context");
  const std::string element = at.type_path;
  if (to - from > 1) {
    if (is_union()) return fail(Errc::InvalidArgument, "Select an individual component to create an array.");
    const int most = max_elements(selection);
    if (most <= 1) return RowSelection::span(from, to);
    const std::string array = element + "[" + std::to_string(most) + "]";
    return replace_range_text(from, to, array, most * at.length);
  }
  const std::string array = element + "[" + std::to_string(elements) + "]";
  return set_type(from, array, std::max(0, elements * at.length));
}

Result<RowSelection> TypeSession::unpackage(int row) {
  // StructureEditorModel.unpackage ("Unpack Component"): an array's elements, or a structure's
  // defined members, in its place; the first takes its name and comment where it has none.
  const std::vector<EditorRow> all = rows();
  const int count = static_cast<int>(all.size()) - 1;
  if (row < 0 || row >= count) return fail(Errc::InvalidArgument, "Can only unpackage an array or structure.");
  const EditorRow& at = all[static_cast<std::size_t>(row)];
  const program::DataTypeManager& t = types();
  const std::int64_t base = at.type > 0 ? t.typedef_base(at.type) : 0;
  const program::DataTypeRecord* inner = t.find(base);
  if (inner == nullptr || at.length != at.type_length) return fail(Errc::InvalidArgument, "Can only unpackage an array or structure.");
  const std::string me = path();
  const bool np = !is_union() && !packed();
  std::vector<Item> items{make("type_member_delete", {{"type", text(me)}, {"ordinals", Value::list({number(at.ordinal)})}})};
  int made = 0;
  if (inner->kind == TypeKind::Array) {
    const std::string element = type_text_of(t, inner->target);
    const int element_length = inner->count > 0 ? at.length / inner->count : 0;
    for (int i = 0; i < inner->count; ++i) {
      items.push_back(make("type_member_insert", {{"type", text(me)}, {"ordinal", number(at.ordinal + i)}, {"member", text(element)}, {"length", number(element_length)}}));
    }
    made = inner->count;
  } else if (inner->kind == TypeKind::Composite && !inner->is_union) {
    std::vector<program::TypeComponent> parts = inner->components;
    std::ranges::sort(parts, {}, &program::TypeComponent::ordinal);
    for (std::size_t i = 0; i < parts.size(); ++i) {
      const program::TypeComponent& c = parts[i];
      Value::Object f{{"type", text(me)}};
      const auto bits = t.bitfield(c.type);
      if (np) {
        f.emplace_back("offset", number(at.offset + c.offset));
      } else {
        f.emplace_back("ordinal", number(at.ordinal + static_cast<int>(i)));
      }
      if (bits) {
        f.emplace_back("base", text(type_text_of(t, bits->base.value_or(0))));
        f.emplace_back("bits", number(bits->bit_size));
        f.emplace_back("byte_width", number(c.length));
        f.emplace_back("bit_offset", number(bits->bit_offset));
      } else {
        f.emplace_back("member", text(type_text_of(t, c.type)));
        f.emplace_back("length", number(c.length));
      }
      if (c.name) f.emplace_back("name", text(*c.name));
      if (c.comment) f.emplace_back("comment", text(*c.comment));
      items.push_back(make(bits ? "type_bitfield_insert" : "type_member_insert", std::move(f)));
    }
    made = inner->num_components;
  } else {
    return fail(Errc::InvalidArgument, "Can only unpackage an array or structure.");
  }
  if (auto r = run("Unpack Component", std::move(items)); !r) return std::unexpected(r.error());
  // The first takes the old name and comment where it has none.
  const std::vector<EditorRow> now = rows();
  if (row < static_cast<int>(now.size()) - 1) {
    const EditorRow& first = now[static_cast<std::size_t>(row)];
    Value::Object f{{"type", text(path())}, {"ordinal", number(first.ordinal)}};
    if (!first.name && at.name) f.emplace_back("name", text(*at.name));
    if (!first.comment && at.comment) f.emplace_back("comment", text(*at.comment));
    if (f.size() > 2) {
      // Joined to the unpack's step, as Ghidra does it in one transaction.
      Step joined = std::move(done_.back());
      done_.pop_back();
      if (auto r = view_->editor().undo(); !r) return std::unexpected(r.error());
      joined.items.push_back(make("type_member_edit", std::move(f)));
      if (auto r = run(joined.name, std::move(joined.items)); !r) return std::unexpected(r.error());
    }
  }
  return RowSelection::span(row, std::max(row + 1, row + made));
}

Result<RowSelection> TypeSession::create_structure(const RowSelection& selection, const std::string& name) {
  // CreateInternalStructureAction: a structure of the selected members, made in the copy (Ghidra
  // adds it to the original at once, outside the editor's undo; here Apply makes it), in their
  // place.
  if (is_union()) return fail(Errc::InvalidArgument, "Can only create structure on a contiguous selection.");
  if (selection.ranges.size() != 1) return fail(Errc::InvalidArgument, "Can only create structure on a contiguous selection.");
  if (name.empty()) return fail(Errc::InvalidArgument, "A name must be specified.");
  if (name == this->name()) return fail(Errc::InvalidArgument, "The name cannot match the external structure name.");
  const std::string category = this->category();
  const std::string new_path = (category == "/" ? std::string() : category) + "/" + name;
  if (types().listed_named(new_path) != nullptr || view_->target().types().listed_named(new_path) != nullptr) {
    return fail(Errc::InvalidArgument, "A data type named \"" + name + "\" already exists.");
  }
  const std::vector<EditorRow> all = rows();
  const int count = static_cast<int>(all.size()) - 1;
  const auto [from, to_raw] = selection.ranges.front();
  const int to = std::min(to_raw, count);
  if (from >= to) return fail(Errc::InvalidArgument, "Can only create structure on a contiguous selection.");
  const std::string me = path();
  const bool np = !packed();
  std::vector<Item> items{make("type_define", {{"kind", text("struct")}, {"path", text(new_path)}, {"members", Value::list({})}})};
  if (!np) items.push_back(make("type_packing", {{"type", text(new_path)}, {"packing", packing() > 0 ? number(packing()) : text("default")}}));
  const int first_offset = all[static_cast<std::size_t>(from)].offset;
  for (int r = from; r < to; ++r) {
    const EditorRow& m = all[static_cast<std::size_t>(r)];
    if (m.bitfield && np) {
      Value::Object f{{"type", text(new_path)}, {"base", text(type_text_of(types(), m.bitfield_base))}, {"bits", number(m.bit_size)},
                      {"offset", number(m.offset - first_offset)}, {"byte_width", number(m.length)}, {"bit_offset", number(m.bit_offset)}};
      if (m.name) f.emplace_back("name", text(*m.name));
      if (m.comment) f.emplace_back("comment", text(*m.comment));
      items.push_back(make("type_bitfield_insert", std::move(f)));
      continue;
    }
    Value::Object f{{"type", text(new_path)}, {"member", text(m.type_path)}};
    if (!m.undefined) f.emplace_back("length", number(m.length));
    if (m.name) f.emplace_back("name", text(*m.name));
    if (m.comment) f.emplace_back("comment", text(*m.comment));
    items.push_back(make("type_member_add", std::move(f)));
  }
  const EditorRow& last = all[static_cast<std::size_t>(to - 1)];
  const int span = last.offset + last.length - first_offset;
  if (np) {
    // Cleared, then the first undefined byte replaced by the structure, which takes the rest.
    for (int r = to - 1; r >= from; --r) {
      const EditorRow& m = all[static_cast<std::size_t>(r)];
      if (!m.undefined) items.push_back(make("type_member_clear", {{"type", text(me)}, {"ordinal", number(m.ordinal)}}));
    }
    items.push_back(make("type_member_replace", {{"type", text(me)}, {"ordinal", number(all[static_cast<std::size_t>(from)].ordinal)}, {"member", text(new_path)},
                                                  {"length", number(span)}}));
  } else {
    Value::List doomed;
    for (int r = from; r < to; ++r) doomed.push_back(number(all[static_cast<std::size_t>(r)].ordinal));
    items.push_back(make("type_member_delete", {{"type", text(me)}, {"ordinals", Value::list(doomed)}}));
    items.push_back(make("type_member_insert", {{"type", text(me)}, {"ordinal", number(all[static_cast<std::size_t>(from)].ordinal)}, {"member", text(new_path)}}));
  }
  if (auto r = run("Replace w/Structure", std::move(items)); !r) return std::unexpected(r.error());
  return np ? RowSelection::row(from) : RowSelection::row(from + 1);
}

namespace {

/// A type name made of a holder's and a field's: what a type's name can't have, an underscore.
std::string name_from(std::string text) {
  for (char& c : text) {
    if (c == '/' || std::isspace(static_cast<unsigned char>(c)) != 0) c = '_';
  }
  return text;
}

}  // namespace

std::vector<Item> TypeSession::copy_items(std::int64_t source, const std::string& path) {
  // As its members, packing and alignment have it now, each as the editors would add it.
  const std::optional<std::int64_t> was = focus_;
  focus_ = source;
  const bool is_union = this->is_union();
  const bool np = !is_union && !packed();
  const int packing = this->packing();
  const int min = min_alignment();
  const std::optional<std::string> description = this->description();
  const std::vector<EditorRow> all = rows();
  focus_ = was;
  std::vector<Item> items{make("type_define", {{"kind", text(is_union ? "union" : "struct")}, {"path", text(path)}, {"members", Value::list({})}})};
  if (packing >= 0) items.push_back(make("type_packing", {{"type", text(path)}, {"packing", packing > 0 ? number(packing) : text("default")}}));
  if (min != 0) items.push_back(make("type_alignment", {{"type", text(path)}, {"alignment", min < 0 ? text("machine") : number(min)}}));
  if (description) items.push_back(make("type_description", {{"type", text(path)}, {"description", text(*description)}}));
  for (const EditorRow& m : all) {
    if (m.blank) continue;
    if (m.bitfield) {
      Value::Object f{{"type", text(path)}, {"base", text(m.bitfield_base_path)}, {"bits", number(m.bit_size)}};
      if (np) {
        f.emplace_back("offset", number(m.offset));
        f.emplace_back("byte_width", number(m.length));
        f.emplace_back("bit_offset", number(m.bit_offset));
      }
      if (m.name) f.emplace_back("name", text(*m.name));
      if (m.comment) f.emplace_back("comment", text(*m.comment));
      items.push_back(make("type_bitfield_insert", std::move(f)));
      continue;
    }
    Value::Object f{{"type", text(path)}, {"member", text(m.type_path)}};
    if (!m.undefined) f.emplace_back("length", number(m.length));
    if (m.name) f.emplace_back("name", text(*m.name));
    if (m.comment) f.emplace_back("comment", text(*m.comment));
    items.push_back(make("type_member_add", std::move(f)));
  }
  return items;
}

Result<RowSelection> TypeSession::private_copy(int row) {
  // What the field lays out (through arrays and typedefs), copied for it alone.
  const std::vector<EditorRow> all = rows();
  constexpr std::string_view kWhich = "Make a Private Copy Here takes a field of a structure or union, or of an array or typedef of one.";
  if (row < 0 || row + 1 >= static_cast<int>(all.size())) return fail(Errc::InvalidArgument, std::string(kWhich));
  const EditorRow& m = all[static_cast<std::size_t>(row)];
  if (m.undefined || m.bitfield) return fail(Errc::InvalidArgument, std::string(kWhich));
  const program::DataTypeManager& t = types();
  std::int64_t at = m.type;
  std::string counts;
  for (int depth = 0; depth < 64; ++depth) {
    const program::DataTypeRecord* r = t.find(at);
    if (r == nullptr) return fail(Errc::InvalidArgument, std::string(kWhich));
    if (r->kind == TypeKind::Composite) break;
    if (r->kind == TypeKind::Array) {
      counts += "[" + std::to_string(r->count) + "]";
    } else if (r->kind != TypeKind::Typedef) {
      return fail(Errc::InvalidArgument, std::string(kWhich));
    }
    at = r->target;
  }
  if (program::type_kind(at) != TypeKind::Composite) return fail(Errc::InvalidArgument, std::string(kWhich));
  const std::string category = this->category();
  const std::string name = unused_name(category, name_from(this->name() + "_" + m.name.value_or(m.default_name)));
  const std::string path = (category == "/" ? std::string() : category) + "/" + name;
  return compound("Make Private Copy", [&]() -> Result<RowSelection> {
    if (auto r = run("Make Private Copy", copy_items(at, path)); !r) return std::unexpected(r.error());
    auto done = set_type(row, path + counts);
    if (!done) return done;
    return RowSelection::row(row);
  });
}

Result<RowSelection> TypeSession::split_union(const RowSelection& selection) {
  // Create Structure from Selection's structure the first variant of a union put where the fields
  // were, an empty structure of their size the second.
  if (is_union()) return fail(Errc::InvalidArgument, "Split into a Union of Variants takes fields of a structure.");
  if (selection.ranges.size() != 1) return fail(Errc::InvalidArgument, "Can only split a contiguous selection.");
  const std::vector<EditorRow> all = rows();
  const int count = static_cast<int>(all.size()) - 1;
  const auto [from, to_raw] = selection.ranges.front();
  const int to = std::min(to_raw, count);
  if (from < 0 || from >= to) return fail(Errc::InvalidArgument, "Can only split a contiguous selection.");
  const EditorRow& head = all[static_cast<std::size_t>(from)];
  const EditorRow& last = all[static_cast<std::size_t>(to - 1)];
  const int span = last.offset + last.length - head.offset;
  if (span <= 0) return fail(Errc::InvalidArgument, "There are no bytes to split.");
  const std::string category = this->category();
  const std::string stem = name_from(name() + "_" + head.name.value_or(head.default_name));
  // One number for the three, the first free for all of them.
  std::string prefix = stem;
  for (int i = 1; unused_name(category, prefix + "_u") != prefix + "_u" || unused_name(category, prefix + "_v0") != prefix + "_v0" ||
                  unused_name(category, prefix + "_v1") != prefix + "_v1";
       ++i) {
    prefix = stem + "_" + std::to_string(i);
  }
  const std::string where = category == "/" ? std::string() : category;
  const std::string u = where + "/" + prefix + "_u", v1 = where + "/" + prefix + "_v1";
  const int holder_packing = packing();
  return compound("Split into Union of Variants", [&]() -> Result<RowSelection> {
    auto made = create_structure(selection, prefix + "_v0");
    if (!made) return made;
    std::vector<Item> items{make("type_define", {{"kind", text("struct")}, {"path", text(v1)}, {"members", Value::list({})}}),
                            make("type_length", {{"type", text(v1)}, {"length", number(span)}}),
                            make("type_define", {{"kind", text("union")}, {"path", text(u)}, {"members", Value::list({})}})};
    if (holder_packing >= 0) {
      items.push_back(make("type_packing", {{"type", text(u)}, {"packing", holder_packing > 0 ? number(holder_packing) : text("default")}}));
    }
    items.push_back(make("type_member_add", {{"type", text(u)}, {"member", text(where + "/" + prefix + "_v0")}, {"name", text("v0")}}));
    items.push_back(make("type_member_add", {{"type", text(u)}, {"member", text(v1)}, {"name", text("v1")}}));
    if (auto r = run("Split into Union of Variants", std::move(items)); !r) return std::unexpected(r.error());
    auto done = set_type(from, u);
    if (!done) return done;
    return RowSelection::row(from);
  });
}

Result<RowSelection> TypeSession::place_bitfield(std::optional<int> replaced, int byte_offset, int byte_width, int bit_offset, std::string_view base, int bits,
                                                 const std::optional<std::string>& name, const std::optional<std::string>& comment) {
  // BitFieldEditorPanel's apply in a structure that isn't packed: the bit-field edited goes, then
  // insertBitFieldAt.
  if (is_union() || packed()) return fail(Errc::InvalidArgument, "Bit-fields are placed by offset only in a structure that isn't packed.");
  const std::vector<EditorRow> all = rows();
  std::vector<Item> items;
  if (replaced) {
    if (*replaced < 0 || *replaced >= static_cast<int>(all.size()) - 1) return fail(Errc::InvalidArgument, "no row " + std::to_string(*replaced));
    items.push_back(make("type_member_delete", {{"type", text(path())}, {"ordinals", Value::list({number(all[static_cast<std::size_t>(*replaced)].ordinal)})}}));
  }
  Value::Object f{{"type", text(path())}, {"base", text(std::string(base))}, {"bits", number(bits)}, {"offset", number(byte_offset)},
                  {"byte_width", number(byte_width)}, {"bit_offset", number(bit_offset)}};
  if (name) f.emplace_back("name", text(*name));
  if (comment) f.emplace_back("comment", text(*comment));
  items.push_back(make("type_bitfield_insert", std::move(f)));
  if (auto r = run(replaced ? "Edit Bitfield" : "Add Bitfield", std::move(items)); !r) return std::unexpected(r.error());
  const std::vector<EditorRow> now = rows();
  for (std::size_t i = 0; i < now.size(); ++i) {
    if (now[i].bitfield && now[i].offset == byte_offset && now[i].bit_offset == bit_offset) return RowSelection::row(static_cast<int>(i));
  }
  return RowSelection::row(0);
}

Result<RowSelection> TypeSession::cycle(int row, const std::vector<std::string>& group, std::optional<int> given) {
  // CompositeEditorModel.cycleDataType: the group's next type that fits; a pointer cycles what it
  // points to.
  const std::vector<EditorRow> all = rows();
  if (row < 0 || row >= static_cast<int>(all.size()) || group.empty()) return fail(Errc::InvalidArgument, "Can only cycle when a single row is selected.");
  const EditorRow& at = all[static_cast<std::size_t>(row)];
  if (at.blank) return set_type(row, group.front(), given);
  std::string current = at.type_name;
  std::string suffix;
  if (at.type > 0) {
    const program::DataTypeRecord* r = types().find(at.type);
    while (r != nullptr && r->kind == TypeKind::Pointer) {
      suffix += " *";
      current = r->target > 0 ? types().display_name(r->target) : std::string("void");
      r = types().find(r->target);
    }
  }
  const auto found = std::ranges::find(group, current);
  const int start = found == group.end() ? -1 : static_cast<int>(found - group.begin());
  const int room = (is_union() || packed() || row == static_cast<int>(all.size()) - 2) ? std::numeric_limits<int>::max() : at.length + undefined_after(row);
  for (std::size_t step = 1; step <= group.size(); ++step) {
    const int i = static_cast<int>((start + static_cast<int>(step) + static_cast<int>(group.size())) % static_cast<int>(group.size()));
    if (i == start) break;
    const std::string candidate = (suffix.empty() || current == "void" ? group[static_cast<std::size_t>(i)] : group[static_cast<std::size_t>(i)]) + suffix;
    auto m = measure(*view_, candidate);
    if (!m) continue;
    const int len = m->length < 0 ? given.value_or(-1) : m->length;
    if (len < 0) continue;
    if (len > room) continue;
    return set_type(row, candidate, len);
  }
  return fail(Errc::InvalidArgument, "No new data type in the cycle group fits.");
}

Result<void> TypeSession::set_name(const std::string& name) {
  if (name == this->name()) return {};
  return run("Set Name", {make("type_rename", {{"type", text(path())}, {"name", text(name)}})});
}

Result<void> TypeSession::set_description(const std::optional<std::string>& description) {
  if (description.value_or("") == this->description().value_or("")) return {};
  return run("Set Description", {make("type_description", {{"type", text(path())}, {"description", text(description.value_or(""))}})});
}

Result<void> TypeSession::set_category(const std::string& to) {
  if (to == category()) return {};
  return run("Set Category", {make("type_move", {{"type", text(path())}, {"category", text(to)}})});
}

Result<void> TypeSession::set_length(int to) {
  // CompEditorPanel's size: a structure that isn't packed.
  if (is_union() || packed()) return fail(Errc::InvalidArgument, "Only a structure that isn't packed takes a size.");
  if (to == length()) return {};
  return run("Set Size", {make("type_length", {{"type", text(path())}, {"length", number(to)}})});
}

Result<void> TypeSession::set_alignment(int to) {
  if (to == min_alignment()) return {};
  const Value v = to == 0 ? text("default") : to < 0 ? text("machine") : number(to);
  return run("Set Alignment", {make("type_alignment", {{"type", text(path())}, {"alignment", v}})});
}

Result<void> TypeSession::set_packing(int to) {
  // Turning packing on or off sets the minimum alignment back to the default, as the editor does.
  const int now = packing();
  if (to == now) return {};
  std::vector<Item> items{make("type_packing", {{"type", text(path())}, {"packing", to < 0 ? text("disabled") : to == 0 ? text("default") : number(to)}})};
  if ((to < 0) != (now < 0) && min_alignment() != 0) items.push_back(make("type_alignment", {{"type", text(path())}, {"alignment", text("default")}}));
  return run("Set Packing", std::move(items));
}

}  // namespace geryon::changeset
