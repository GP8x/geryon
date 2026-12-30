#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

#include "geryon/db/database.hh"
#include "geryon/edit/editor.hh"

namespace geryon::edit {

namespace detail {

constexpr std::string_view kFunctionData = "Function Data";
constexpr std::string_view kVariableStorage = "Variable Storage";
constexpr std::size_t kReturnType = 0, kPurge = 1, kReturnOffset = 2, kLocalSize = 3, kFunctionFlags = 4, kConvention = 5, kReturnStorage = 6;
constexpr int kVarArg = 0x1, kInline = 0x2, kNoReturn = 0x4, kCustomStorage = 0x8, kSignatureSource = 0x70;
constexpr int kSignatureShift = 4;
constexpr int kUnknownConvention = 0, kDefaultConvention = 1;
constexpr int kUnknownStackChange = 0x7fffffff;  // Function.UNKNOWN_STACK_DEPTH_CHANGE
constexpr std::int64_t kStorageHash = 0;
constexpr std::size_t kStorageText = 1;
constexpr std::string_view kThisName = "this";
constexpr std::string_view kReturnPointerName = "__return_storage_ptr__";

}  // namespace detail

/// A function's variable symbols.
struct Editor::FunctionVariables {
  std::vector<db::Record> params;  ///< by ordinal
  std::vector<db::Record> locals;
};

}  // namespace geryon::edit
