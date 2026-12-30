// A type editor's private copy (CompositeViewerDataTypeManager), and its Apply (CompEditorModel).

#include "geryon/edit/type_view.hh"

#include <chrono>
#include <functional>
#include <set>

#include "geryon/edit/create.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "type_resolve.hh"

namespace geryon::edit {

namespace {

std::int64_t now_ms() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

std::vector<std::string> split_path(const std::string& path) {
  std::vector<std::string> parts;
  std::size_t at = 1;
  while (at < path.size()) {
    const std::size_t slash = path.find('/', at);
    parts.push_back(path.substr(at, slash == std::string::npos ? std::string::npos : slash - at));
    if (slash == std::string::npos) break;
    at = slash + 1;
  }
  return parts;
}

bool named_kind(DataType::Kind k) {
  using K = DataType::Kind;
  return k == K::Structure || k == K::Union || k == K::Enum || k == K::Typedef || k == K::Function;
}

}  // namespace

namespace {

/// What tells a structure's or union's layout apart, read the same from either manager:
/// its length, packing, alignment and members.
std::string layout_print(const program::DataTypeManager& types, std::int64_t id) {
  const program::DataTypeRecord* r = types.find(id);
  if (r == nullptr) return {};
  std::string out = std::to_string(static_cast<int>(r->is_union)) + "|" + std::to_string(r->length) + "|" + std::to_string(r->packing) + "|" +
                    std::to_string(r->min_alignment) + "|" + std::to_string(r->num_components);
  std::vector<program::TypeComponent> parts = r->components;
  std::ranges::sort(parts, {}, &program::TypeComponent::ordinal);
  for (const program::TypeComponent& c : parts) {
    out += "\n" + std::to_string(c.ordinal) + ":" + std::to_string(r->is_union ? 0 : c.offset) + ":" + std::to_string(c.length) + ":";
    if (const auto bits = types.bitfield(c.type)) {
      out += "bits:" + (bits->base ? types.path(*bits->base) : std::string("undefined")) + ":" + std::to_string(bits->bit_size) + ":" + std::to_string(bits->bit_offset);
    } else {
      out += c.type == 0 ? std::string("undefined") : types.path(c.type);
    }
    out += ":" + c.name.value_or("\x01") + ":" + c.comment.value_or("\x01");
  }
  return out;
}

/// The types a type refers to: its members' (a bit-field's base), what a pointer, array or typedef
/// names, a function definition's return and parameters. With `by_value`, only what's laid out in
/// it: not through pointers or function definitions.
std::vector<std::int64_t> referred(const program::DataTypeManager& types, std::int64_t id, bool by_value) {
  std::vector<std::int64_t> out;
  const auto add = [&](std::int64_t t) {
    if (t <= 0) return;
    if (const auto bits = types.bitfield(t)) {
      if (bits->base && *bits->base > 0) out.push_back(*bits->base);
      return;
    }
    out.push_back(t);
  };
  const program::DataTypeRecord* r = types.find(id);
  if (r == nullptr) return out;
  switch (r->kind) {
    case program::TypeKind::Composite: {
      std::vector<program::TypeComponent> parts = r->components;
      std::ranges::sort(parts, {}, &program::TypeComponent::ordinal);
      for (const program::TypeComponent& c : parts) add(c.type);
      break;
    }
    case program::TypeKind::Pointer:
      if (!by_value) add(r->target);
      break;
    case program::TypeKind::Array:
    case program::TypeKind::Typedef: add(r->target); break;
    case program::TypeKind::FunctionDef:
      if (by_value) break;
      add(r->target);
      for (const program::TypeParameter& p : r->params) add(p.type);
      break;
    default: break;
  }
  return out;
}

}  // namespace

TypeView::~TypeView() = default;

Result<std::unique_ptr<TypeView>> TypeView::make(Editor& target) {
  // CompositeViewerDataTypeManager(rootName, originalDTM): the original's data organization and
  // program architecture, its own universal id, its name the original's.
  const compat::Profile& profile = target.profile();
  const std::int64_t now = now_ms();
  Result<std::shared_ptr<db::Store>> store = fail(Errc::Internal, "no store");
  if (const program::Program* p = target.program(); p != nullptr) {
    store = create_file_archive_database(ArchiveArchitecture{p->language_id(), p->language_version(), p->compiler_spec_id()}, profile, now);
    if (!store) store = create_file_archive_database(static_cast<std::size_t>(target.types().organization_index()), profile, now);
  } else if (const auto& arch = target.types().architecture(); arch) {
    store = create_file_archive_database(ArchiveArchitecture{arch->first, "1.0", arch->second}, profile, now);
  } else {
    store = create_file_archive_database(static_cast<std::size_t>(target.types().organization_index()), profile, now);
  }
  if (!store) return std::unexpected(store.error());
  // Its own types say they're of the original's kind (getType), so applied back a program's take
  // no source with them and an archive's keep it.
  auto editor = Editor::open_archive(*store, target.manager_name(), target.manager_kind(), profile);
  if (!editor) return std::unexpected(editor.error());
  std::unique_ptr<TypeView> out(new TypeView());
  out->target_ = &target;
  out->view_ = std::move(*editor);
  TypeView* self = out.get();
  // What an edit names that the copy hasn't: the original manager's, cloned into it as the
  // editors clone what's typed or dropped (DataType.clone(viewDTM), then resolved).
  out->view_->set_type_fallback([self](std::string_view wanted) -> Result<std::optional<std::int64_t>> {
    if (!self->bringing_) return std::optional<std::int64_t>{};
    Editor& t = *self->target_;
    const program::DataTypeManager& types = t.types();
    const program::DataTypeRecord* found = nullptr;
    if (wanted.starts_with("/")) {
      found = types.listed_named(wanted);
    } else {
      const auto named = types.named_like(wanted);
      if (named.size() == 1) found = named.front();
    }
    if (found == nullptr || found->kind == program::TypeKind::Builtin) return std::optional<std::int64_t>{};
    std::map<std::int64_t, DataTypePtr> made;
    auto type = archive_type(types, found->id, made);
    if (!type) {
      release_archive_types(made);
      return std::unexpected(type.error());
    }
    // CompositeViewerDataTypeManager.resolve: the original composite, wherever what's brought holds
    // it (a pointer's target too), resolves to the copy being edited.
    std::vector<DataTypePtr> kept;
    if (self->original_ && self->composite_ != 0) {
      if (const auto it = made.find(*self->original_); it != made.end()) {
        it->second->program_id = self->composite_;
        kept.push_back(it->second);
      }
    }
    const DataTypePtr copy = cloned_type(*type, kept);
    auto id = self->view_->resolve(copy, ConflictHandler::Default);
    // The view's resolve maps what it brings from the original to what it made of it (IDMapDB.put),
    // and what came is noted before the edit that brought it changes it.
    Result<std::vector<std::int64_t>> mapped = std::vector<std::int64_t>{};
    if (id) mapped = self->map_originals(made);
    release_archive_types(made);
    if (!id) return std::unexpected(id.error());
    if (!mapped) return std::unexpected(mapped.error());
    if (auto noted = self->note_opened(*mapped); !noted) return std::unexpected(noted.error());
    return std::optional<std::int64_t>{*id};
  });
  return out;
}

Result<std::vector<std::int64_t>> TypeView::map_originals(const std::map<std::int64_t, DataTypePtr>& made) {
  // By where they are, from the resolve index: inside an edit's step the types read don't show what
  // it's made yet.
  std::vector<std::int64_t> out;
  for (const auto& [original, t] : made) {
    if (!named_kind(t->kind) || (original_ && original == *original_ && composite_ != 0)) continue;
    auto here = view_->type_at_path(t->category, t->name);
    if (!here) return std::unexpected(here.error());
    if (*here && original_ids_.try_emplace(**here, original).second) out.push_back(**here);
  }
  return out;
}

namespace {

std::string settings_print(const std::vector<std::map<std::string, Editor::SettingValue>>& settings) {
  std::string out;
  for (const auto& member : settings) {
    out += "\n#";
    for (const auto& [key, value] : member) {
      out += key + "=" + (std::holds_alternative<std::int64_t>(value) ? std::to_string(std::get<std::int64_t>(value)) : std::get<std::string>(value)) + ";";
    }
  }
  return out;
}

}  // namespace

std::string TypeView::state_print(std::int64_t mine) {
  std::string out = layout_print(view_->types(), mine);
  if (target_->keeps_member_settings()) {
    if (auto settings = view_->member_settings(mine)) out += settings_print(*settings);
  }
  return out;
}

Result<void> TypeView::note_opened(const std::vector<std::int64_t>& mine) {
  // As it came: the target's own, which the copy is of (its own isn't readable inside the step
  // that brought it), with its members' settings, which it's given (cloneAllComponentSettings, as
  // its own editor would have them).
  for (const std::int64_t here : mine) {
    if (here == composite_ || program::type_kind(here) != program::TypeKind::Composite || opened_.contains(here)) continue;
    const auto it = original_ids_.find(here);
    if (it == original_ids_.end()) continue;
    std::string print = layout_print(target_->types(), it->second);
    if (target_->keeps_member_settings()) {
      auto settings = target_->member_settings(it->second);
      if (!settings) return std::unexpected(settings.error());
      if (auto r = view_->set_member_settings(here, *settings, false); !r) return r;
      print += settings_print(*settings);
    }
    opened_.emplace(here, std::move(print));
  }
  return {};
}

Result<std::int64_t> TypeView::bring(const DataTypePtr& type, bool map_ids, std::map<std::int64_t, DataTypePtr>* made) {
  std::int64_t id = 0;
  auto done = view_->step("Setup for Edit", [&]() -> Result<void> {
    auto r = view_->resolve(type, ConflictHandler::Default);
    if (!r) return std::unexpected(r.error());
    id = *r;
    return {};
  });
  if (!done) return std::unexpected(done.error());
  // IDMapDB: the copy's types that came from the original.
  if (map_ids && made != nullptr) {
    if (auto mapped = map_originals(*made); !mapped) return std::unexpected(mapped.error());
  }
  view_->clear_history();
  return id;
}

Result<std::unique_ptr<TypeView>> TypeView::open(Editor& target, std::int64_t id) {
  const program::DataTypeRecord* t = target.types().find(id);
  if (t == nullptr || t->kind != program::TypeKind::Composite) return fail(Errc::NotFound, "no structure or union " + std::to_string(id));
  auto view = make(target);
  if (!view) return std::unexpected(view.error());
  std::map<std::int64_t, DataTypePtr> made;
  auto type = archive_type(target.types(), id, made);
  if (!type) {
    release_archive_types(made);
    return std::unexpected(type.error());
  }
  auto here = (*view)->bring(*type, true, &made);
  release_archive_types(made);
  if (!here) return std::unexpected(here.error());
  (*view)->composite_ = *here;
  (*view)->original_ = id;
  // cloneAllComponentSettings: the members' default settings, which resolve doesn't bring.
  if (target.keeps_member_settings()) {
    auto settings = target.member_settings(id);
    if (!settings) return std::unexpected(settings.error());
    Editor& copy = (*view)->editor();
    auto done = copy.step("Setup for Edit", [&]() -> Result<void> { return copy.set_member_settings(*here, *settings, false); });
    if (!done) return std::unexpected(done.error());
    copy.clear_history();
  }
  // The nested ones' too, and what they were.
  std::vector<std::int64_t> nested;
  for (const auto& [mine, theirs] : (*view)->original_ids_) nested.push_back(mine);
  Editor& copy = (*view)->editor();
  auto noted = copy.step("Setup for Edit", [&]() -> Result<void> { return (*view)->note_opened(nested); });
  if (!noted) return std::unexpected(noted.error());
  copy.clear_history();
  return view;
}

Result<std::unique_ptr<TypeView>> TypeView::open_new(Editor& target, bool is_union, const std::vector<std::string>& category, const std::string& name) {
  auto view = make(target);
  if (!view) return std::unexpected(view.error());
  // new StructureDataType(category, name, 0, originalDTM) or UnionDataType: no members, not packed,
  // an identity of its own and the original manager's own archive as its source, so applied it's
  // the original's own. Ghidra 12.2's has none, so the copy makes it its own, and applied to an
  // archive it keeps the copy as a source archive no one can open.
  auto type = std::make_shared<DataType>();
  type->kind = is_union ? DataType::Kind::Union : DataType::Kind::Structure;
  type->name = name;
  type->category = category;
  type->universal_id = detail::new_universal_id();
  type->source = SourceArchive{target.manager_id(), target.manager_name(), target.manager_kind(), std::nullopt, 0, false};
  type->last_change = now_ms();
  type->length = 0;
  type->packing = -1;
  type->not_yet_defined = true;
  type->empty = true;
  auto here = (*view)->bring(type, false, nullptr);
  if (!here) return std::unexpected(here.error());
  (*view)->composite_ = *here;
  return view;
}

std::optional<std::int64_t> TypeView::original_of(std::int64_t mine) {
  if (mine == composite_) return original_;
  const auto it = original_ids_.find(mine);
  if (it == original_ids_.end()) return std::nullopt;
  // An id the copy's undo freed may name another type since: only the same kind at the same path.
  const program::DataTypeRecord* here = view_->types().find(mine);
  const program::DataTypeRecord* there = target_->types().find(it->second);
  if (here == nullptr || there == nullptr || here->kind != there->kind || here->is_union != there->is_union) return std::nullopt;
  if (view_->types().path(mine) != target_->types().path(it->second)) return std::nullopt;
  return it->second;
}


std::vector<std::pair<std::int64_t, std::int64_t>> TypeView::changed_nested() {
  std::vector<std::pair<std::int64_t, std::int64_t>> out;
  const program::DataTypeManager& vt = view_->types();
  // What the edited type reaches; of those, the target's structures and unions that differ here.
  std::set<std::int64_t> reached;
  std::vector<std::int64_t> todo{composite_};
  while (!todo.empty()) {
    const std::int64_t at = todo.back();
    todo.pop_back();
    if (!reached.insert(at).second) continue;
    for (const std::int64_t next : referred(vt, at, false)) {
      if (!reached.contains(next)) todo.push_back(next);
    }
  }
  std::map<std::int64_t, std::int64_t> changed;
  for (const std::int64_t mine : reached) {
    if (mine == composite_ || program::type_kind(mine) != program::TypeKind::Composite) continue;
    const std::optional<std::int64_t> theirs = original_of(mine);
    if (!theirs) continue;
    // Edited here: unlike what came (a change made to it elsewhere since isn't undone).
    const auto was = opened_.find(mine);
    if (was != opened_.end() && state_print(mine) != was->second) changed.emplace(mine, *theirs);
  }
  if (changed.empty()) return out;
  // Innermost first: each after what it holds by value (its members, through arrays and typedefs).
  std::set<std::int64_t> visited;
  const std::function<void(std::int64_t)> visit = [&](std::int64_t at) {
    if (!visited.insert(at).second) return;
    for (const std::int64_t inner : referred(vt, at, true)) visit(inner);
    if (const auto it = changed.find(at); it != changed.end()) out.emplace_back(it->first, it->second);
  };
  visit(composite_);
  for (const auto& [mine, theirs] : changed) {
    if (!visited.contains(mine)) visit(mine);
  }
  return out;
}

Result<void> TypeView::apply_nested(std::int64_t mine, std::int64_t theirs) {
  // Its own editor's Apply: replaceWith of the copy. What it points to resolves by name (a pointer's
  // equivalence), so a pointer back to the edited type, not yet applied, is to the target's.
  Editor& t = *target_;
  std::map<std::int64_t, DataTypePtr> made;
  auto type = archive_type(view_->types(), mine, made);
  if (!type) {
    release_archive_types(made);
    return std::unexpected(type.error());
  }
  const DataTypePtr copy = *type;
  Result<void> done = t.replace_type_with(theirs, copy);
  if (done && t.keeps_member_settings()) {
    auto settings = view_->member_settings(mine);
    done = settings ? t.set_member_settings(theirs, *settings, true) : Result<void>(std::unexpected(settings.error()));
  }
  release_archive_types(made);
  return done;
}

Result<std::int64_t> TypeView::apply() {
  Editor& t = *target_;
  const program::DataTypeManager& vt = view_->types();
  const program::DataTypeRecord* vc = vt.find(composite_);
  if (vc == nullptr) return fail(Errc::NotFound, "the edited type is gone");
  // The nested types edited here first, innermost first.
  for (const auto& [mine, theirs] : changed_nested()) {
    if (auto r = apply_nested(mine, theirs); !r) return std::unexpected(r.error());
  }
  const std::string name = vt.name(composite_);
  const std::vector<std::string> category = split_path(vt.category_path(vc->category));
  const std::optional<std::string> description = vc->description;
  std::map<std::int64_t, DataTypePtr> made;
  auto type = archive_type(vt, composite_, made);
  if (!type) {
    release_archive_types(made);
    return std::unexpected(type.error());
  }
  const DataTypePtr copy = *type;
  const program::DataTypeRecord* original = original_ ? t.types().find(*original_) : nullptr;
  Result<std::int64_t> out = [&]() -> Result<std::int64_t> {
    if (original == nullptr || original->kind != program::TypeKind::Composite) {
      // Create: originalDTM.resolve(viewComposite, null).
      return t.resolve(copy, ConflictHandler::Default);
    }
    const std::int64_t id = *original_;
    if (t.types().name(id) != name) {
      if (auto r = t.set_type_name(id, name); !r) {
        const bool taken = r.error().message.find("already exists") != std::string::npos;
        return fail(Errc::InvalidArgument, taken ? "Apply failed. A data type named \"" + name + "\" already exists."
                                                 : "Apply failed. The data type name \"" + name + "\" is not valid.");
      }
    }
    // setDescription(getDescription()): the copy's, "" for none.
    if (auto r = t.set_type_description(id, description.value_or("")); !r) return std::unexpected(r.error());
    if (auto r = t.replace_type_with(id, copy); !r) return std::unexpected(r.error());
    // updateOriginalComponentSettings: what the copy's members have, where it differs.
    if (t.keeps_member_settings()) {
      auto settings = view_->member_settings(composite_);
      if (!settings) return std::unexpected(settings.error());
      if (auto r = t.set_member_settings(id, *settings, true); !r) return std::unexpected(r.error());
    }
    // Geryon's header can move it too; Ghidra's doesn't.
    const program::DataTypeRecord* now = t.types().find(id);
    if (now != nullptr && split_path(t.types().category_path(now->category)) != category) {
      if (auto r = t.set_type_category(id, category); !r) return std::unexpected(r.error());
    }
    return id;
  }();
  release_archive_types(made);
  return out;
}

}  // namespace geryon::edit
