#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "geryon/program/data_types.hh"

namespace geryon::program {

/// A piece of a type written as C: what it is, for colors and links.
struct TypeSpan {
  enum class Kind : std::uint8_t { Plain, Keyword, Type, Name, Number, Comment };
  std::string text;
  Kind kind = Kind::Plain;
  std::int64_t type = 0;  ///< a Type span's type, to go to
};
using TypeLine = std::vector<TypeSpan>;

struct TypeTextOptions {
  bool offsets = true;  ///< each member's offset (and bit offset) as a comment before it
  bool sizes = true;    ///< each member's size, and the type's size and alignment after it
  bool hex = true;      ///< offsets, sizes and enum values in hex
  int indent = 4;
};

/// A type written as C for the Data Types panel's preview: a structure or union with
/// its members (offsets and sizes in comments, the undefined bytes between them said), an enum
/// with its values, a typedef, a function definition, or a pointer, array or built-in as a
/// declaration of its name. Every type named is a Type span.
[[nodiscard]] std::vector<TypeLine> type_as_c(const DataTypeManager& types, std::int64_t id, const TypeTextOptions& options = {});

/// The declaration of `name` as having type `id`, as C writes it ("int (*name)[4]",
/// "void (*name)(char *)"), the innermost named type a Type span.
[[nodiscard]] TypeLine declaration(const DataTypeManager& types, std::int64_t id, const std::string& name);

/// The lines as plain text.
[[nodiscard]] std::string plain_text(const std::vector<TypeLine>& lines);

}  // namespace geryon::program
