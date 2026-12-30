#pragma once

// A structure or union editor's model: Ghidra's CompEditorModel,
// StructureEditorModel and UnionEditorModel over a private copy of the type (edit::TypeView).
// Each action is a few type ops on the copy, applied as one step of its own undo and kept, so that
// Apply is one type_edit item: the type ops replayed on a fresh copy, then applied back as Ghidra's
// editor applies. Actions say what they select afterwards, as Ghidra's editor selects.

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"

namespace geryon::edit {
class Editor;
class TypeView;
}  // namespace geryon::edit
namespace geryon::program {
class DataTypeManager;
}

namespace geryon::changeset {

/// A table row (CompositeViewerModel): a member by ordinal (in a structure that isn't packed, one
/// for each undefined byte too), or the blank row after the last.
struct EditorRow {
  int ordinal = 0;
  int offset = 0;
  int length = 0;
  std::int64_t type = 0;  ///< the copy's id; 0 for an undefined byte (DEFAULT)
  std::string type_name;  ///< getDisplayName
  std::string type_path;  ///< as the type ops name it
  std::optional<std::string> name, comment;
  std::string default_name;  ///< getDefaultFieldName
  bool undefined = false;    ///< an undefined byte, or the blank row
  bool blank = false;
  bool bitfield = false;
  int bit_offset = 0, bit_size = 0, bitfield_base_length = 0;
  std::int64_t bitfield_base = 0;
  std::string bitfield_base_path;  ///< as the type ops name it
  int type_length = 0;  ///< the type's own length (-1 for a dynamic one)
  bool too_big = false;  ///< its type is longer than it ("TooBig")
};

/// Rows selected, as half-open ranges in order (FieldSelection).
struct RowSelection {
  std::vector<std::pair<int, int>> ranges;
  [[nodiscard]] static RowSelection row(int r) { return RowSelection{{{r, r + 1}}}; }
  [[nodiscard]] static RowSelection span(int from, int to) { return RowSelection{{{from, to}}}; }
  [[nodiscard]] bool empty() const { return ranges.empty(); }
  [[nodiscard]] int first() const { return ranges.empty() ? -1 : ranges.front().first; }
  [[nodiscard]] bool contains(int r) const;
  [[nodiscard]] std::vector<int> rows() const;
};

class TypeSession {
 public:
  /// The editor of `target`'s stored structure or union `id`. `target` must outlive it.
  [[nodiscard]] static Result<std::unique_ptr<TypeSession>> open(edit::Editor& target, std::int64_t id);
  /// The editor of a new one, not in `target` until Apply.
  [[nodiscard]] static Result<std::unique_ptr<TypeSession>> open_new(edit::Editor& target, bool is_union, const std::vector<std::string>& category,
                                                                      const std::string& name);
  ~TypeSession();
  TypeSession(const TypeSession&) = delete;
  TypeSession& operator=(const TypeSession&) = delete;

  /// The host's other managers by name, for types brought in from them (type_copy's `from`).
  void set_type_sources(std::function<const program::DataTypeManager*(const std::string&)> sources) { sources_ = std::move(sources); }

  [[nodiscard]] edit::TypeView& view() { return *view_; }
  /// The copy's types as they are now.
  [[nodiscard]] const program::DataTypeManager& types();
  /// The structure or union the rows and the actions are of: the edited one, or the one in focus.
  [[nodiscard]] std::int64_t composite() const;
  /// The edited type's id in the copy, whatever's in focus.
  [[nodiscard]] std::int64_t outer() const;
  /// A structure or union the edited type holds, to edit in place: rows(), the limits, the
  /// actions and what they name are then its; none for the edited type. The header's getters
  /// follow it too; has_changes and Apply are the edited type's.
  void set_focus(std::optional<std::int64_t> nested) { focus_ = nested; }
  [[nodiscard]] std::optional<std::int64_t> focus() const { return focus_; }
  /// What a member of this type expands to in place: the structure or union it is, through
  /// typedefs; none for anything else.
  [[nodiscard]] std::optional<std::int64_t> nested_of(std::int64_t type);
  /// The nested types edited in place that Apply applies first, innermost first: the
  /// copy's id and the target's.
  [[nodiscard]] std::vector<std::pair<std::int64_t, std::int64_t>> changed_nested();
  /// A name of a type free in a category of the copy and of the target: `name`, else `name_1`, ...
  [[nodiscard]] std::string unused_name(const std::string& category, const std::string& name);
  [[nodiscard]] std::optional<std::int64_t> original() const;
  [[nodiscard]] bool is_new() const { return is_new_; }
  [[nodiscard]] bool is_union();
  [[nodiscard]] bool packed();
  [[nodiscard]] std::string name();
  [[nodiscard]] std::string path();
  [[nodiscard]] std::string category();
  [[nodiscard]] std::optional<std::string> description();
  [[nodiscard]] int length();
  [[nodiscard]] int alignment();
  [[nodiscard]] int packing();        ///< < 0 disabled, 0 default, > 0 explicit
  [[nodiscard]] int min_alignment();  ///< 0 default, -1 machine, > 0 explicit
  [[nodiscard]] std::vector<EditorRow> rows();
  /// Whether Apply would change anything (hasChanges): always for a new type.
  [[nodiscard]] bool has_changes();

  // Ghidra's limits for its prompts, and what's allowed.
  [[nodiscard]] int max_add_length(int row, const RowSelection& selection);
  [[nodiscard]] int max_replace_length(int row);
  [[nodiscard]] int max_duplicates(int row);
  [[nodiscard]] int max_elements(const RowSelection& selection);
  [[nodiscard]] int undefined_after(int row);
  /// A type as written, measured as the copy (or the target it'd come from) has it; none if there's
  /// no such type. Below 0 for one of no fixed length.
  [[nodiscard]] std::optional<int> length_of(std::string_view type);
  /// The copy's type of that name or path; -1 for one it'd take from the target.
  [[nodiscard]] Result<std::int64_t> type_of(std::string_view text);

  // The actions. Each is one step of the copy's undo named as Ghidra names its transaction; the
  // error is in Ghidra's words. What they select afterwards comes back.
  /// The DataType cell (setComponentDataType): a type as written, `length` for a dynamic one.
  [[nodiscard]] Result<RowSelection> set_type(int row, std::string_view type, std::optional<int> length = std::nullopt);
  /// A type dropped on a row, a favorite or Create Pointer (CompEditorModel.add): pointers stack,
  /// a range is filled.
  [[nodiscard]] Result<RowSelection> add(const RowSelection& selection, int row, std::string_view type, std::optional<int> length = std::nullopt);
  /// Ctrl and drop (CompEditorModel.insert): before the row, nothing consumed.
  [[nodiscard]] Result<RowSelection> insert(int row, std::string_view type, std::optional<int> length = std::nullopt);
  [[nodiscard]] Result<void> set_field_name(int row, const std::optional<std::string>& name);
  [[nodiscard]] Result<void> set_field_comment(int row, const std::optional<std::string>& comment);
  [[nodiscard]] Result<RowSelection> insert_undefined(const RowSelection& selection);
  [[nodiscard]] Result<RowSelection> move_up(const RowSelection& selection);
  [[nodiscard]] Result<RowSelection> move_down(const RowSelection& selection);
  [[nodiscard]] Result<RowSelection> clear(const RowSelection& selection);
  [[nodiscard]] Result<RowSelection> duplicate(int row, int count);
  [[nodiscard]] Result<RowSelection> remove(const RowSelection& selection);
  [[nodiscard]] Result<RowSelection> create_pointer(const RowSelection& selection);
  /// Create Array: `count` elements on one row (0 a flexible array); a range takes the most that fit.
  [[nodiscard]] Result<RowSelection> create_array(const RowSelection& selection, int count);
  [[nodiscard]] Result<RowSelection> unpackage(int row);
  /// Create Structure from Selection, its structure made in the copy and applied with it.
  [[nodiscard]] Result<RowSelection> create_structure(const RowSelection& selection, const std::string& name);
  /// Make a Private Copy Here: the row's structure or union (an array's element, a typedef's
  /// base) copied as `<holder>_<field>` in the holder's category, the field retyped to it.
  [[nodiscard]] Result<RowSelection> private_copy(int row);
  /// Split into a Union of Variants: the selected fields a union where they are, of a
  /// structure of them and an empty one of their size.
  [[nodiscard]] Result<RowSelection> split_union(const RowSelection& selection);
  /// A bit-field in a structure that isn't packed (BitFieldEditorPanel's apply): at a byte offset,
  /// over a storage of `byte_width` bytes, `bit_offset` bits up; replacing the one at `ordinal`.
  [[nodiscard]] Result<RowSelection> place_bitfield(std::optional<int> replaced, int byte_offset, int byte_width, int bit_offset, std::string_view base,
                                                    int bits, const std::optional<std::string>& name, const std::optional<std::string>& comment);
  /// The cycle groups (CycleGroupAction): the next of the group's types that fits the row.
  [[nodiscard]] Result<RowSelection> cycle(int row, const std::vector<std::string>& group, std::optional<int> length = std::nullopt);

  // The header.
  [[nodiscard]] Result<void> set_name(const std::string& name);
  [[nodiscard]] Result<void> set_description(const std::optional<std::string>& description);
  [[nodiscard]] Result<void> set_category(const std::string& path);
  [[nodiscard]] Result<void> set_length(int length);
  /// 0 default, -1 machine, > 0 explicit.
  [[nodiscard]] Result<void> set_alignment(int alignment);
  /// < 0 disabled, 0 default, > 0 explicit.
  [[nodiscard]] Result<void> set_packing(int packing);

  /// Type ops of the caller's on the copy, as one step (what the C view and refactorings apply).
  [[nodiscard]] Result<void> edit(const std::string& name, std::vector<Item> items);
  /// Actions run by `body` as one step of undo called `name`: all or nothing.
  [[nodiscard]] Result<RowSelection> compound(const std::string& name, const std::function<Result<RowSelection>()>& body);
  /// Dragged in the table: the selected block moved to before the row `to`, one row at a
  /// time past what's between (a packed structure or union laid out again; one that isn't packed
  /// shifting what's between).
  [[nodiscard]] Result<RowSelection> move_to(const RowSelection& selection, int to);
  /// Alt and dragged: two members swapped.
  [[nodiscard]] Result<RowSelection> swap(int a, int b);
  /// Dragged in the layout map, in a structure that isn't packed: the member placed at
  /// `offset` over undefined bytes; with `push`, inserted there, what's after moving along.
  [[nodiscard]] Result<RowSelection> place_at(int row, int offset, bool push);

  // Undo of the copy.
  [[nodiscard]] bool can_undo() const;
  [[nodiscard]] bool can_redo() const;
  [[nodiscard]] std::string undo_name() const;
  [[nodiscard]] std::string redo_name() const;
  [[nodiscard]] Result<void> undo();
  [[nodiscard]] Result<void> redo();

  /// Apply's item: type_edit of the type where it is now in the target, or the new one,
  /// with every edit made and not undone.
  [[nodiscard]] Item apply_item();
  /// The edits as they'd go into it.
  [[nodiscard]] std::vector<Item> edits() const;

 private:
  TypeSession() = default;
  struct Step {
    std::string name;
    std::vector<Item> items;
    int view_steps = 1;  ///< the copy's steps it took (a compound action's several)
  };
  [[nodiscard]] Result<void> run(const std::string& name, std::vector<Item> items);
  [[nodiscard]] std::string fingerprint();
  [[nodiscard]] Result<void> allowed(std::int64_t type);
  /// replaceComponentRange: the rows [from, to) given copies of the type, as many as fit.
  [[nodiscard]] Result<RowSelection> replace_range_text(int from, int to, const std::string& type, int length);
  [[nodiscard]] Result<RowSelection> move_block(int from, int to, bool up);
  [[nodiscard]] Result<RowSelection> bitfield_text(int row, const std::string& base, int bits);
  [[nodiscard]] Result<RowSelection> replace_text(int row, std::string_view type, std::optional<int> length, bool typed);
  /// The type ops that make a structure or union like `source` at `path`: its packing, alignment,
  /// description and members.
  [[nodiscard]] std::vector<Item> copy_items(std::int64_t source, const std::string& path);

  edit::Editor* target_ = nullptr;
  std::unique_ptr<edit::TypeView> view_;
  bool is_new_ = false;
  std::string new_kind_, new_path_;
  std::vector<Step> done_, undone_;
  std::string loaded_;
  std::optional<std::int64_t> focus_;
  /// changed_nested as of the copy's change count `nested_at_`.
  std::vector<std::pair<std::int64_t, std::int64_t>> nested_;
  std::int64_t changes_ = 0, nested_at_ = -1;
  std::function<const program::DataTypeManager*(const std::string&)> sources_;
};

/// The type text the type ops take for a type of the manager (its path, "undefined" for DEFAULT).
[[nodiscard]] std::string type_text_of(const program::DataTypeManager& types, std::int64_t id);

}  // namespace geryon::changeset
