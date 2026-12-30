#pragma once

// A type editor's private copy of the type it edits: CompositeViewerDataTypeManager. The
// structure or union, and every type it refers to, is resolved into an archive of its own in
// memory, with its original's data organization and architecture and whose own types say they're
// its original's kind; it's edited there with the type ops, each a step of its own undo; and
// applied back as CompEditorModel.apply does.

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/editor.hh"

namespace geryon::edit {

class TypeView {
 public:
  /// A copy of `target`'s stored structure or union `id`. `target` must outlive the view.
  [[nodiscard]] static Result<std::unique_ptr<TypeView>> open(Editor& target, std::int64_t id);
  /// A new structure or union, named and placed as given, of no members: what New
  /// Structure edits until Apply makes it in `target` (new StructureDataType(category, name, 0,
  /// originalDTM)).
  [[nodiscard]] static Result<std::unique_ptr<TypeView>> open_new(Editor& target, bool is_union, const std::vector<std::string>& category,
                                                                   const std::string& name);
  ~TypeView();
  TypeView(const TypeView&) = delete;
  TypeView& operator=(const TypeView&) = delete;

  /// The copy's editor, whose undo is the tab's.
  [[nodiscard]] Editor& editor() { return *view_; }
  /// The edited type's id in the copy.
  [[nodiscard]] std::int64_t composite() const { return composite_; }
  /// The edited type's id in the target; none for a new one.
  [[nodiscard]] std::optional<std::int64_t> original() const { return original_; }
  /// The target's ids of the copy's types that came from it, by their ids here (IDMapDB).
  [[nodiscard]] const std::map<std::int64_t, std::int64_t>& original_ids() const { return original_ids_; }
  /// The target's type a type of the copy came from, while it's still that one (the same kind at
  /// the same path; the edited type itself whatever it's called now); none for one made here.
  [[nodiscard]] std::optional<std::int64_t> original_of(std::int64_t mine);
  /// The structures and unions the edited type holds or points to (at any depth) that came from the
  /// target and were edited here in place, as they differ from what came: each the copy's id
  /// and the target's, innermost first, as Apply applies them before the edited type.
  [[nodiscard]] std::vector<std::pair<std::int64_t, std::int64_t>> changed_nested();

  /// CompEditorModel.apply into the target, inside the caller's step: first each nested type edited
  /// in place (changed_nested), as its own editor's Apply would, replaceWith of its copy;
  /// then an existing type renamed (where the
  /// copy's name differs), its description set, replaceWith of the copy and, where the copy's
  /// category differs, moved there; a new one resolved with the default handler. The id of
  /// what it applied to.
  [[nodiscard]] Result<std::int64_t> apply();

  /// Whether a type the copy hasn't is brought in from the target as it's named (on: an edit's); off,
  /// it's left unfound (a look before an edit, which mustn't change the copy).
  void set_bringing(bool on) { bringing_ = on; }
  [[nodiscard]] Editor& target() { return *target_; }

 private:
  TypeView() = default;
  [[nodiscard]] static Result<std::unique_ptr<TypeView>> make(Editor& target);
  [[nodiscard]] Result<std::int64_t> bring(const DataTypePtr& type, bool map_ids, std::map<std::int64_t, DataTypePtr>* made);
  /// The target's ids of what was made, by where it is here (IDMapDB.put); the ids newly mapped.
  [[nodiscard]] Result<std::vector<std::int64_t>> map_originals(const std::map<std::int64_t, DataTypePtr>& made);
  /// A structure or union of the target's as it came here: its members' default settings cloned in
  /// (a program's, as the edited type's are), and its state kept to tell an edit here by.
  [[nodiscard]] Result<void> note_opened(const std::vector<std::int64_t>& mine);
  /// Its layout, and in a program its members' default settings.
  [[nodiscard]] std::string state_print(std::int64_t mine);
  [[nodiscard]] Result<void> apply_nested(std::int64_t mine, std::int64_t theirs);

  Editor* target_ = nullptr;
  std::unique_ptr<Editor> view_;
  std::int64_t composite_ = 0;
  std::optional<std::int64_t> original_;
  std::map<std::int64_t, std::int64_t> original_ids_;
  std::map<std::int64_t, std::string> opened_;  ///< state_print as each came here
  bool bringing_ = true;
};

}  // namespace geryon::edit
