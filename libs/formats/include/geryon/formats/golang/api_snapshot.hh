#pragma once

// Ghidra 12.2's Go API snapshots (GoApiSnapshot, JsonPatch, JsonPatchApplier): the function
// signatures and type definitions of each Go release's toolchain, by GOOS and GOARCH, shipped as
// typeinfo/golang/go<major>.<minor>.0.json with patchverdiffs/go<version>.json.diff for each patch
// release, read in place from the install.

#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/formats/golang/symbol_name.hh"
#include "geryon/formats/golang/version.hh"

namespace geryon::formats::golang {

/// GoNameTypePair: either may be null.
struct NameTypePair {
  std::optional<std::string> name, data_type;

  /// getPairString: "name type", either alone, or "".
  [[nodiscard]] std::string pair_string() const;
};
/// GoNameTypePair.listToString: the pairs' strings joined by ", ".
[[nodiscard]] std::string pair_list_string(const std::vector<NameTypePair>& list);

/// FuncFlags, as go-api-parser numbers them.
namespace func_flags {
inline constexpr int kVarArg = 1, kGeneric = 2, kMethod = 4, kNoReturn = 8, kInterfaceFunc = 16;
}

/// GoFuncDef.
struct FuncDef {
  std::vector<NameTypePair> params, results;
  std::vector<std::string> type_params;
  int flags = 0;

  /// getDefinitionString: "func name(params) results", a receiver's parameter left out.
  [[nodiscard]] std::string definition_string(const SymbolName& symbol) const;
};

/// GoTypeDef's kinds: GoStructDef, GoInterfaceDef, GoBasicDef, GoAliasDef, GoFuncTypeDef.
struct TypeDef {
  enum class Kind { Struct, Interface, Basic, Alias, FuncType };
  Kind kind = Kind::Struct;
  std::vector<NameTypePair> fields;              ///< Struct
  std::vector<std::string> type_params;          ///< Struct, FuncType
  std::optional<std::string> target;             ///< Alias
  std::optional<std::string> data_type;          ///< Basic
  std::vector<NameTypePair> params, results;     ///< FuncType
  int flags = 0;                                 ///< FuncType
};

/// GoArch: one arch key's functions and types.
struct ApiArch {
  std::unordered_map<std::string, FuncDef> funcs;
  std::unordered_map<std::string, TypeDef> types;  ///< kinds Java's deserializer doesn't know are left out
};

/// GoApiSnapshot: the arches kept, in the order they're searched.
class ApiSnapshot {
 public:
  ApiSnapshot() = default;
  ApiSnapshot(GoVer ver, std::vector<std::pair<std::string, ApiArch>> arches) : ver_(ver), arches_(std::move(arches)) {}

  /// getVer: the binary's version the snapshot was asked for (INVALID for the empty one).
  [[nodiscard]] const GoVer& ver() const { return ver_; }
  /// isInvalid: no arches.
  [[nodiscard]] bool is_invalid() const { return arches_.empty(); }
  /// getFuncdef: the first arch's that has it.
  [[nodiscard]] const FuncDef* funcdef(const std::string& name) const;
  /// getTypeDef: the first arch's that has it.
  [[nodiscard]] const TypeDef* type_def(const std::string& name) const;
  [[nodiscard]] const std::vector<std::pair<std::string, ApiArch>>& arches() const { return arches_; }

 private:
  GoVer ver_ = GoVer::invalid();
  std::vector<std::pair<std::string, ApiArch>> arches_;
};

/// The arch keys GoApiSnapshot.get searches, in order: "goos-goarch", goos, "unix" for a unix-like
/// goos (else ""), goarch, "all".
[[nodiscard]] std::vector<std::string> arch_search_order(std::string_view goarch, std::string_view goos);

/// GoApiSnapshot.read: the arches named, from the snapshot's JSON. An error is Java's IOException
/// (JsonSyntaxException included).
[[nodiscard]] Result<ApiSnapshot> read_api_snapshot(std::string_view json, const std::vector<std::string>& arch_names, GoVer ver);

/// JsonPatch.read and JsonPatchApplier.apply: `json` patched by the diff's sections. An error is
/// Java's IOException.
[[nodiscard]] Result<std::string> apply_json_patch(std::string_view json, std::string_view diff);

/// What GoApiSnapshot.get logs (Msg.info and Msg.warn), and whether as a warning.
using SnapshotLog = std::function<void(bool warning, const std::string& message)>;

/// GoApiSnapshot.get: the snapshot for `ver` from the typeinfo/golang directory `dir`. The release's
/// base file go<major>.<minor>.0.json, patched by the closest patch diff at or under `ver`'s patch;
/// the empty snapshot where there's no base file. An error is Java's IOException.
[[nodiscard]] Result<ApiSnapshot> load_api_snapshot(const std::filesystem::path& dir, const GoVer& ver, std::string_view goarch, std::string_view goos,
                                                    const SnapshotLog& log = {});

}  // namespace geryon::formats::golang
