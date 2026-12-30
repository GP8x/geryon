#pragma once

// A type editor's C view: the structure or union being edited written as C, with
// Ghidra's type names, and read back into the type ops that make the copy so.

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"

namespace geryon::changeset {

class TypeSession;

struct EditableC {
  std::string text;
  /// A line's member: its offset and length, for the gutter; -1 for a line of none.
  struct Line {
    int offset = -1, length = -1;
  };
  std::vector<Line> lines;
};

/// The copy as the C view shows it: `#pragma pack(N)` for explicit packing; `struct` or `union`;
/// a member a line, its type by its name (by its path where another type has the name too, or it
/// wouldn't be read back as itself), an array's dimensions after its name, a bit-field's `: n`, where it
/// isn't where it would follow on `offset(N)` (a bit-field's `storage(N)` and `bit_offset(N)` with
/// it), a length its type doesn't give `length(N)`, a comment after `//`; after the closing brace
/// `packed` for a structure that isn't packed, `aligned(N)` (or `aligned` for the machine's), and
/// trailing undefined bytes as `size(N)`; then its category as `// in /a/b` where it isn't the root.
[[nodiscard]] EditableC editable_c(TypeSession& session, bool hex);

/// Where a reading failed: a line (from 1) and what's wrong.
struct CProblem {
  int line = 0;
  std::string message;
};

/// The C view read back: the type ops that make the copy what the text says (renamed, moved, its
/// packing and alignment, its members laid out again), or where it can't be read. It stays in its
/// category where the text names none; `__attribute__((category("/a/b")))` before the name names one too.
[[nodiscard]] std::expected<std::vector<Item>, CProblem> items_from_c(TypeSession& session, std::string_view text);

// For the types written as C, a structure and an enum the same:

/// The comment after a type's end that says where it is; none for the root.
[[nodiscard]] std::string written_category(const std::string& category);
/// The last } that's no comment's, npos with none.
[[nodiscard]] std::size_t closing_brace(std::string_view text);
/// What follows a type's } but its comments, giving the category one names; or where anything but
/// its attributes stands.
[[nodiscard]] std::expected<std::string, CProblem> after_the_brace(std::string_view text, std::size_t close, std::optional<std::string>& category);

}  // namespace geryon::changeset
