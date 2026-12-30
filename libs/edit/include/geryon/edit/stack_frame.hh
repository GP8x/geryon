#pragma once

// The stack editor's frame: Ghidra 12.2's StackFrameDataType and
// StackEditorModel rules over a function's stack variables, by their offsets in the frame. The
// Function dialog makes one of its variables and turns each change back into them; it measures
// and names the types, so this needs no program.

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/types.hh"

namespace geryon::edit {

/// A stack variable as the stack editor holds it (a StackComponentWrapper).
struct StackVariable {
  int offset = 0;  ///< the stack offset of its last varnode
  int length = 1;
  std::optional<TypeSpec> type;  ///< none: undefined (DEFAULT), kept for its name or comment
  std::string type_name;         ///< as shown
  int type_length = 1;           ///< its type's own length (< 0: none fixed)
  std::optional<std::string> name;     ///< none: its default name
  std::optional<std::string> comment;
  std::int64_t key = 0;  ///< whose it is, as the caller numbers them (0: made here)
  bool parameter = false;  ///< a Parameter's (FunctionStackFrame's sizes go by them)
};

/// A row of the stack editor's table: a variable, or an undefined byte.
struct StackRow {
  int offset = 0;
  int length = 1;
  int variable = -1;  ///< into variables(); -1 for an undefined byte
};

class StackFrame {
 public:
  StackFrame() = default;
  /// initializeFromStackFrame: the local and parameter sizes over the parameter offset, and the
  /// variables, those outside the frame left out (skipped()).
  StackFrame(bool grows_negative, int return_offset, int parameter_offset, int local_size, int parameter_size, std::vector<StackVariable> variables);
  /// A function's frame as StackEditorModel loads it: the parameter offset
  /// (VariableUtilities.getBaseStackParamOffset, `base`; StackFrame.UNKNOWN_PARAM_OFFSET without
  /// one) and FunctionStackFrame's local and parameter sizes, worked out from its stack variables.
  [[nodiscard]] static StackFrame of_function(bool grows_negative, int return_offset, std::optional<int> base, std::vector<StackVariable> variables);
  static constexpr int kUnknownParameterOffset = 128 * 1024;

  [[nodiscard]] bool grows_negative() const { return grows_negative_; }
  [[nodiscard]] int return_offset() const { return return_offset_; }
  [[nodiscard]] int parameter_offset() const { return parameter_offset_; }
  [[nodiscard]] int negative_length() const { return negative_; }
  [[nodiscard]] int positive_length() const { return positive_; }
  [[nodiscard]] int min_offset() const { return parameter_offset_ - negative_; }
  [[nodiscard]] int max_offset() const { return parameter_offset_ + positive_ - 1; }
  [[nodiscard]] int local_size() const { return grows_negative_ ? negative_ : positive_; }
  [[nodiscard]] int parameter_size() const { return grows_negative_ ? positive_ : negative_; }
  [[nodiscard]] int frame_size() const { return negative_ + positive_; }
  /// By offset.
  [[nodiscard]] const std::vector<StackVariable>& variables() const { return variables_; }
  /// The keys of the variables outside the frame, which it doesn't show.
  [[nodiscard]] const std::vector<std::int64_t>& skipped() const { return skipped_; }
  [[nodiscard]] bool is_parameter_offset(int offset) const;
  [[nodiscard]] std::vector<StackRow> rows() const;
  /// The variable holding that offset, or -1.
  [[nodiscard]] int containing(int offset) const;
  /// The variable starting at that offset, or -1.
  [[nodiscard]] int at(int offset) const;
  /// getMaxLength: the most bytes a variable placed at the offset can have; -1 outside the frame.
  [[nodiscard]] int max_length(int offset) const;
  /// getDefaultName: local_<hex> or local_res<hex>, or stack_param_<n> by order from the
  /// parameter offset.
  [[nodiscard]] std::string default_name(int variable) const;
  /// The name a variable shows: its own or its default.
  [[nodiscard]] std::string shown_name(int variable) const;
  /// isDefaultName: local_, local_res and param_ names, with or without stack_.
  [[nodiscard]] static bool is_default_name(std::string_view name);
  /// getHexString(value, true): 0x1c, -0x1c.
  [[nodiscard]] static std::string hex(int value);

  // The edits, with Ghidra's messages; each names a row by its offset. All or nothing.
  /// setDataType: the row's variable given `typed`'s type and length (its name and comment kept),
  /// or one made on an undefined byte; the bytes it takes after it must be undefined.
  [[nodiscard]] Result<void> set_type(int offset, const StackVariable& typed);
  /// setComponentName and setName: `taken` says whether a symbol of the function has the name.
  [[nodiscard]] Result<void> set_name(int offset, const std::optional<std::string>& name, const std::function<bool(std::string_view)>& taken);
  [[nodiscard]] Result<void> set_comment(int offset, const std::optional<std::string>& comment);
  /// validateComponentOffset then setOffset: the variable at `from` moved to start at `to`.
  [[nodiscard]] Result<void> move(int from, int to);
  /// Clear: the variables starting in [from, to] made undefined bytes.
  void clear(int from, int to);
  /// isDeleteAllowed then delete: the rows over [from, to] taken away, only at the frame's ends,
  /// not across 0 or the parameter offset; the frame shrinks.
  [[nodiscard]] Result<void> remove(int from, int to);
  /// The variables a new local or parameter size would take away (deleteRange: whole, even one
  /// only partly in the bytes trimmed), for asking first.
  [[nodiscard]] std::vector<int> removed_by_local_size(int size) const;
  [[nodiscard]] std::vector<int> removed_by_parameter_size(int size) const;
  /// setLocalSize and setParameterSize (adjustStackFrameSize): grown with undefined bytes, or
  /// trimmed at the end that side has.
  [[nodiscard]] Result<void> set_local_size(int size);
  [[nodiscard]] Result<void> set_parameter_size(int size);

 private:
  /// The variables a trim of [from, to] takes (deleteRange).
  [[nodiscard]] std::vector<int> trimmed(int from, int to) const;
  void trim(int from, int to);
  void adjust(int size, int old_size, bool negative);
  void sort();

  bool grows_negative_ = true;
  int return_offset_ = 0;
  int parameter_offset_ = 0;
  int negative_ = 0, positive_ = 0;
  std::vector<StackVariable> variables_;
  std::vector<std::int64_t> skipped_;
};

}  // namespace geryon::edit
