#pragma once

// An enum editor's model: Ghidra's EnumEditorPanel and EnumTableModel over an
// EnumDataType copy of the enum, with an undo of its own. Apply is the enum replaced whole,
// as EnumEditorProvider.applyChanges replaces it (replaceWith), and its name, description and
// category set: ChangeSet items.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/changeset/type_c.hh"

namespace geryon::edit {
class Editor;
}

namespace geryon::changeset {

struct EnumEntry {
  std::string name;
  std::int64_t value = 0;
  std::optional<std::string> comment;
  bool operator==(const EnumEntry&) const = default;
};

class EnumSession {
 public:
  /// EnumSignedState.
  enum class Signedness : std::uint8_t { None, Signed, Unsigned, Invalid };

  [[nodiscard]] static Result<std::unique_ptr<EnumSession>> open(edit::Editor& target, std::int64_t id);
  /// A new enum: of size 1, named as given, made only when it applies.
  [[nodiscard]] static Result<std::unique_ptr<EnumSession>> open_new(edit::Editor& target, const std::string& category, const std::string& name);

  [[nodiscard]] std::optional<std::int64_t> original() const { return original_; }
  [[nodiscard]] bool is_new() const { return !original_; }
  [[nodiscard]] const std::vector<EnumEntry>& values() const { return state_.values; }
  [[nodiscard]] int length() const { return state_.length; }
  [[nodiscard]] const std::string& name() const { return state_.name; }
  [[nodiscard]] const std::string& category() const { return state_.category; }
  [[nodiscard]] std::string path() const;
  [[nodiscard]] const std::optional<std::string>& description() const { return state_.description; }
  [[nodiscard]] Signedness signedness() const;
  /// getMinPossibleValue and getMaxPossibleValue; `without` a value's name taken out first (the
  /// value being edited, as RangeValidator does).
  [[nodiscard]] std::pair<std::int64_t, std::int64_t> range(const std::optional<std::string>& without = std::nullopt) const;
  /// getMinimumPossibleLength.
  [[nodiscard]] int min_length() const;
  /// needsSave: anything differs from the enum as it was opened (always for a new one).
  [[nodiscard]] bool has_changes() const;

  // EnumTableModel's edits, in its words; each a step of undo.
  /// Add Enum Value: "New_Name" made unique, the next free value after the selected one's (row 0's
  /// with none), as findNextValue finds it. The new value's index; "All possible Enum values have
  /// already been used" where none is left.
  [[nodiscard]] Result<int> add(std::optional<int> selected);
  [[nodiscard]] Result<void> remove(const std::vector<int>& indexes);
  [[nodiscard]] Result<void> set_entry_name(int index, const std::string& name);
  /// A value as typed: 0x for hex, anything else decimal (NumericUtilities.parseLong).
  [[nodiscard]] Result<void> set_entry_value(int index, std::string_view text);
  [[nodiscard]] Result<void> set_entry_comment(int index, const std::optional<std::string>& comment);
  [[nodiscard]] Result<void> set_length(int length);
  [[nodiscard]] Result<void> set_name(const std::string& name);
  [[nodiscard]] Result<void> set_description(const std::optional<std::string>& description);

  [[nodiscard]] bool can_undo() const { return !undo_.empty(); }
  [[nodiscard]] bool can_redo() const { return !redo_.empty(); }
  void undo();
  void redo();

  /// An equate made from this enum (EquateManager's "dtID:<universal id>:<value>") whose value the
  /// edited enum no longer names: what resolveEquateConflicts asks about before Apply.
  struct EquateConflict {
    std::string equate;               ///< its name, to remove it by
    std::string field;                ///< the name the enum gave its value
    std::int64_t value = 0;
    std::optional<std::int64_t> now;  ///< that name's value now, if it still has the name
  };
  [[nodiscard]] Result<std::vector<EquateConflict>> equate_conflicts() const;

  /// Apply's items, in applyChanges' order: the equates in conflict removed (when asked), then a
  /// new enum made whole (type_define), or the enum renamed, described and replaced whole
  /// (type_replace_definition), then moved where the C view put it. "Empty enum is not allowed".
  [[nodiscard]] Result<std::vector<Item>> apply_items(bool remove_conflicting_equates = false) const;
  /// The value as the table shows it: hex masked to the size (signed hex where it's signed), or
  /// decimal.
  [[nodiscard]] std::string shown(std::int64_t value, bool hex) const;

  /// The enum as C (`enum NAME { A = 0x1, // comment ... };`, its size `__attribute__((size(N)))`)
  /// and read back as one step.
  [[nodiscard]] EditableC as_c(bool hex) const;
  [[nodiscard]] std::expected<void, CProblem> from_c(std::string_view text);

 private:
  struct State {
    std::string name, category;
    std::optional<std::string> description;
    int length = 1;
    std::vector<EnumEntry> values;  ///< by value, then name (getNames)
    bool operator==(const State&) const = default;
  };
  EnumSession() = default;
  void keep();
  [[nodiscard]] static int min_length_of(const std::vector<EnumEntry>& values);
  [[nodiscard]] Result<void> check(std::int64_t value, const State& in) const;
  void sort();

  edit::Editor* target_ = nullptr;
  std::optional<std::int64_t> original_;
  State loaded_, state_;
  std::vector<State> undo_, redo_;
};

}  // namespace geryon::changeset
