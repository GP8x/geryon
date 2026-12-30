#pragma once

#include <cstdint>
#include <string_view>
#include <vector>

namespace geryon::changeset {

/// What a field holds, for checking an item and reading it back.
enum class FieldKind : std::uint8_t {
  Address,       ///< "space:hex", or bare hex in the default space
  Text,
  NullableText,  ///< text, or null for none (a comment cleared)
  Int,
  Bool,
  Bytes,         ///< hex text in JSON, raw in the binary encoding
  Scalar,        ///< an integer or text (a property's value)
  Choice,        ///< text, one of `choices`
  Object,        ///< the members listed, each optional or not
  ObjectList,    ///< a list of such objects
  IntList,       ///< a list of integers
  ItemList,      ///< a list of items, each an op of its own (`op` and its fields), checked as one
};

struct FieldSpec {
  std::string_view name;
  FieldKind kind = FieldKind::Text;
  bool required = true;
  std::vector<std::string_view> choices;
  std::vector<FieldSpec> members;
};

/// One op of the editor's: its name, what it does, and its fields.
struct OpSpec {
  std::string_view name;
  std::string_view summary;
  std::vector<FieldSpec> fields;
  bool history = false;  ///< undo or redo, which only `geryon-cli edit` takes
};

/// Every op, in the order the reference lists them.
[[nodiscard]] const std::vector<OpSpec>& ops();
[[nodiscard]] const OpSpec* find_op(std::string_view name);

/// What an item may carry besides its op's own fields.
inline constexpr std::string_view kItemKeys[] = {"op", "n", "source", "expect", "rationale", "confidence"};
/// What an item's `expect` may ask of the program before it's applied.
inline constexpr std::string_view kExpectKeys[] = {"symbol", "function", "code_unit", "data_type", "comment", "bytes", "signature"};

}  // namespace geryon::changeset
