#pragma once

// The evidence view's engine: what a program's code does with a type. The
// functions to look at are Ghidra's Find Uses set (DecompilerDataTypeReferenceFinder); in each
// decompile, the loads and stores through a pointer to the type are traced as Auto Create traces
// them (FillOutStructureHelper's walk), the members the decompiler printed are read from its
// tokens, and a callee the pointer is passed to whole can be followed. What's found is then read
// against a layout (the editor's staged one): which field each access is of, what conflicts with
// the layout, and the fields the undefined bytes could have, settled as NoisyStructureBuilder
// settles them. An enum's evidence is the constants it's compared with, assigned and switched on.

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/edit/types.hh"
#include "geryon/program/address.hh"

namespace geryon::decomp {
struct CToken;
struct DecodedFunction;
}  // namespace geryon::decomp
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class DataTypeManager;
class FunctionManager;
}  // namespace geryon::program

namespace geryon::edit {

class Editor;

/// One use of a type in a function's decompile.
struct TypeAccess {
  enum class Kind : std::uint8_t {
    Read,       ///< loaded from
    Write,      ///< stored to
    Reference,  ///< its address taken: passed to a call at an offset, or a member's address used
    Compare,    ///< an enum's constant compared with
    Assign,     ///< an enum's constant assigned or passed
    Case,       ///< an enum's constant a switch's case
  };
  Kind kind = Kind::Read;
  program::Address function;  ///< the function's entry
  std::int64_t offset = 0;    ///< from the type's start (a union's: 0; an enum's: 0)
  int size = 0;               ///< the bytes read or written; 0 for a reference
  /// What the decompiler typed it as (the type NoisyStructureBuilder takes for a field).
  std::optional<TypeSpec> type;
  std::uint32_t op = 0;       ///< the op's uniq in that function's decompile
  program::Address address;   ///< the op's instruction
  int line = -1;              ///< its line of C, from 0
  std::string text;           ///< that line's C
  int member = -1;            ///< a union's member the decompiler chose, by ordinal
  std::int64_t value = 0;     ///< an enum's constant
  /// 0: in a function the search found; n: in a callee the pointer was passed to, n calls down.
  int depth = 0;
  std::string via;            ///< the variable it was reached through
  bool from_tokens = false;   ///< found by a member token rather than the pointer's trace
};

/// The type and every type built on it (buildTypeLineage: its parents, theirs, and so on):
/// pointers to it, typedefs and arrays of it, composites holding it and function definitions
/// naming it.
struct TypeLineage {
  std::int64_t type = 0;
  std::set<std::int64_t> types;
  /// Those of them holding the type itself (it, typedefs and arrays of it, composites with it as
  /// a member, and so on up): a pointer to one of these is a pointer into a copy of the type.
  std::set<std::int64_t> containers;
  [[nodiscard]] bool contains(std::int64_t id) const { return types.contains(id); }
};
[[nodiscard]] TypeLineage type_lineage(const program::DataTypeManager& types, std::int64_t type);

/// Why a function is in the search.
enum class EvidenceReason : std::uint8_t {
  Signature,       ///< its return or a parameter is of the lineage
  Variable,        ///< a local variable is
  Data,            ///< it refers to data of the lineage
  Caller,          ///< it calls one of those
  ExternalCaller,  ///< it calls an external function using the lineage
  Callee,          ///< the pointer is passed to it
};
struct EvidenceFunction {
  program::Address entry;
  EvidenceReason reason = EvidenceReason::Signature;
};
/// DecompilerDataTypeReferenceFinder.filterFunctions: the functions using a type of the lineage
/// in their return or variables (getBaseDataType: arrays and pointers taken off), those holding a
/// reference to data of it (defined data and the data inside it, not an array's elements), the
/// callers of all of these, and the callers of the external functions using it. In that order of
/// reasons (signatures before locals), each by address; thunks and externals left out.
[[nodiscard]] std::vector<EvidenceFunction> evidence_functions(const listing::ListingModel& model, const TypeLineage& lineage);

/// A callee the pointer is passed to whole, to follow.
struct EvidenceFollow {
  program::Address callee;
  program::Address storage;   ///< the parameter's (computeParamAddress)
  std::int64_t container = 0;  ///< the type of the lineage it points to
  int depth = 1;               ///< calls down from the search's function
};

struct EvidenceOptions {
  int call_depth = 1;            ///< how many calls down the pointer is followed
  std::int64_t cut_off = 0x1000;  ///< past the type's length, how far an offset is followed
  bool keep_c = false;            ///< the decompile's C kept, its lines, where it has accesses (Ask AI)
};

/// What a function's decompile says of the type.
struct FunctionEvidence {
  std::vector<TypeAccess> accesses;
  std::vector<EvidenceFollow> follows;  ///< only while `depth` is under the options' call depth
  std::vector<std::string> c;           ///< with EvidenceOptions::keep_c: the decompile's lines, as line_text has them
};

/// The accesses to the lineage's type in a decompile (it needs its syntax tree): from every
/// variable that's a pointer to a type of the lineage, and every member token of the type.
[[nodiscard]] FunctionEvidence find_evidence(Editor& ed, const program::FunctionManager& functions, program::Address entry,
                                             const decomp::DecodedFunction& high, const TypeLineage& lineage, const EvidenceOptions& options);
/// The same in a callee the pointer was passed to, from its parameter.
[[nodiscard]] FunctionEvidence follow_evidence(Editor& ed, const program::FunctionManager& functions, const decomp::DecodedFunction& high,
                                               const EvidenceFollow& follow, const TypeLineage& lineage, const EvidenceOptions& options);

/// The line of C an op is on, and its text: the first token naming it, else one naming an op
/// that feeds it, else one at its instruction. -1 if none.
[[nodiscard]] int line_of_op(const decomp::DecodedFunction& high, std::uint32_t op);
[[nodiscard]] std::string line_text(const decomp::DecodedFunction& high, int line);

/// Which conflicts the evidence view flags.
struct ConflictOptions {
  bool straddling = true;
  bool past_end = true;
  bool kind = true;
};

/// An access read against a layout.
struct AccessVerdict {
  int component = -1;  ///< the top-level member it's in (an index of the layout's components), -1 in a gap
  bool straddles = false;  ///< crosses a member's end, or starts in one and ends in the next
  bool past_end = false;   ///< past the type's length
  bool kind_differs = false;  ///< integer, float or pointer where the member is another of those
  bool no_member = false;  ///< a union's: no member is its size
  [[nodiscard]] bool conflicts() const { return straddles || past_end || kind_differs || no_member; }
};

/// A field the undefined bytes could have.
struct EvidenceSuggestion {
  std::int64_t offset = 0;
  TypeSpec type;
  int length = 0;
  struct Shape {
    TypeSpec type;
    int length = 0;
    int count = 0;
  };
  std::vector<Shape> shapes;  ///< every shape seen there, the most common first
  int reads = 0, writes = 0;
  std::set<program::Address> functions;
};

/// An enum's value not among its members, seen in the code.
struct EnumSuggestion {
  std::int64_t value = 0;
  int uses = 0;
  std::set<program::Address> functions;
};

struct EvidenceReading {
  std::vector<AccessVerdict> verdicts;  ///< by access
  std::vector<EvidenceSuggestion> suggestions;
  std::vector<EnumSuggestion> enum_values;
};

/// The accesses read against `composite` (a structure or union of `layout`, the staged copy),
/// or `enumeration` (an enum's values). `ed` reads the accesses' types (the program's).
[[nodiscard]] EvidenceReading read_evidence(Editor& ed, const program::DataTypeManager& layout, std::int64_t type, const std::vector<TypeAccess>& accesses,
                                            const ConflictOptions& conflicts);

/// The access a decompiler token is part of, for Make Field: a member token's load or
/// store (the structure it's of, the member's offset), or a load or store through a pointer plus
/// an offset at the token (`*(int *)(p + 0x10)`, the token anywhere in it): the pointer's varnode
/// and the offset from it. `access` has the kind, size and type the decompiler gives it.
struct TokenAccess {
  TypeAccess access;
  std::optional<std::int64_t> holder;  ///< a member token's structure or union
  int base = -1;                       ///< otherwise the pointer's varnode
};
[[nodiscard]] std::optional<TokenAccess> access_at_token(Editor& ed, const decomp::DecodedFunction& high, const decomp::CToken& token);

/// A type as text a type editor takes without doubt: a stored type by its path ("/cat/Shape *"),
/// a built-in by its name.
[[nodiscard]] std::string type_path_text(Editor& ed, const TypeSpec& type);

/// The values seen in the code that aren't among an enum's (its staged values, `length` bytes).
[[nodiscard]] std::vector<EnumSuggestion> enum_values_seen(const std::vector<std::int64_t>& values, int length, const std::vector<TypeAccess>& accesses);

/// Where the type sits in the program's defined data: data of it or a typedef of it, an array of
/// it's first `per_array` elements, and each place in data of a composite holding it. Up to
/// `limit`, by address.
[[nodiscard]] std::vector<program::Address> type_instances(const listing::ListingModel& model, const TypeLineage& lineage, int limit, int per_array = 1);

/// The offset into `type` of an offset into `container`, a type of its lineage holding it (the
/// first copy holding it, for an array the element it's in); none if it isn't in one.
[[nodiscard]] std::optional<std::int64_t> offset_in_type(const program::DataTypeManager& types, std::int64_t container, std::int64_t type, std::int64_t offset);

}  // namespace geryon::edit
