#pragma once

// A data type of another manager as the editor's ops take it (TypeSpec): what ApplyFunctionSignatureCmd
// and Function Comparison's applies hand to updateFunction.

#include <cstdint>
#include <functional>

#include "geryon/base/error.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/types.hh"

namespace geryon::edit::detail {

using ForeignResolver = std::function<Result<std::int64_t>(const DataTypePtr&)>;

/// Whether a type is one the program doesn't have and can't take as a spec: a named type of
/// another manager, or a pointer or array of one.
[[nodiscard]] bool foreign(const DataTypePtr& t);

/// The type as a spec: one the program doesn't have resolved into it whole (DataTypeManagerDB
/// .resolve with the default handler, as ParameterDB.setDataType resolves it); a built-in, a
/// pointer or an array of what the program has, as itself; none (DataType.DEFAULT) undefined.
[[nodiscard]] Result<TypeSpec> definition_spec(const DataTypePtr& t, const ForeignResolver& resolve);

}  // namespace geryon::edit::detail
