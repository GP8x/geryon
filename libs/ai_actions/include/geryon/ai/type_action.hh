#pragma once

// Ask AI on a type: a structure's, union's or enum's names, types and
// comments proposed from the code the evidence view found using it, for the type's editor to
// stage.

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/actions.hh"
#include "geryon/ai/context.hh"
#include "geryon/base/error.hh"
#include "geryon/edit/evidence.hh"
#include "geryon/program/address.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::program {
class DataTypeManager;
}

namespace geryon::ai {

/// The type action: its prompt ("type") and its answer's shape. Not one of actions(): it's run on
/// a type, from its editor.
[[nodiscard]] const ActionSpec& type_action();

/// What Ask AI on a type is given.
struct TypeSubject {
  const program::DataTypeManager* types = nullptr;  ///< the editor's copy, as staged
  std::int64_t id = 0;                              ///< the type in it
  std::string path;                                 ///< its path in its program or archive
  std::vector<edit::TypeAccess> accesses;           ///< the evidence view's, in its order
  std::vector<std::string> access_types;            ///< each access's type as the decompiler had it, by index; may be shorter
  std::map<program::Address, std::vector<std::string>> code;  ///< each function's C, by entry
  std::map<program::Address, std::string> names;              ///< each function's name, by entry
  std::vector<std::int64_t> unseen_values;  ///< an enum's: the values the code uses that it hasn't
  /// An enum's values as its editor has them, in place of the record's; and the type's name.
  struct EnumValue {
    std::string name;
    std::int64_t value = 0;
    std::string comment;
  };
  std::optional<std::vector<EnumValue>> values;
  std::string name;  ///< as its editor has it; none for the record's
  const listing::ListingModel* model = nullptr;  ///< the program the evidence is from, if there's one
};

/// The template's context: `program` where there's one; `type` (kind, is_enum, is_union,
/// name, path, length, c, members, gaps, values), which the answer is read against; `functions`
/// in the evidence's order, at most `options.type_functions` (each with name, entry, signature,
/// `code`: its lines around each access, `options.type_lines_around` each side, numbered from 1,
/// and `accesses`: line and what); `unseen_values`; and `truncated`.
[[nodiscard]] nlohmann::json type_context(const TypeSubject& subject, const ContextOptions& options);

/// Cuts a type's context down until `measure` is within `budget`: the functions from the last.
/// What went is named in `truncated`. Fails if the type alone is too many.
[[nodiscard]] Result<nlohmann::json> fit_type_context(nlohmann::json context, int budget, const std::function<Result<int>(const nlohmann::json&)>& measure);

/// The answer read into proposals against the type as its context had it (`type_context`'s
/// `type`): a member's name, type and comment (a structure's by offset, a union's by ordinal); a
/// field in a structure's undefined bytes; the type's name; an enum's values, renamed or new. Each
/// is a ChangeSet item on the type's path. What would rename something with a name arrives
/// unticked with a warning; what doesn't fit (a name that isn't C, an offset inside a
/// member or past the end) is left out and said in `dropped`.
[[nodiscard]] ReadAnswer read_type_answer(const nlohmann::json& answer, const nlohmann::json& type);

/// Whether a type's name is one Ghidra or Auto Create gives a type it makes (struct, struct_1,
/// astruct_3 …): renaming it takes nothing a person wrote.
[[nodiscard]] bool default_type_name(std::string_view name);

}  // namespace geryon::ai
