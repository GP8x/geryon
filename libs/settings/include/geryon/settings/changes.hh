#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/store.hh"

namespace geryon::settings {

/// What tells `scope`'s layers from another project's, program's or function's; empty for the
/// system's and yours.
[[nodiscard]] std::string context_id(Scope scope, const Context& context);

/// What `key` would be without what `scope`'s own file (its writable layer) sets, the scopes above
/// it left out: what taking it out gives. `context` names the project, program and function `scope`
/// is in.
[[nodiscard]] Result<Value> beneath(const Store& store, std::string_view key, Scope scope, const Context& context = {});

/// A setting `scope`'s own file sets to another value than would apply without it.
struct Change {
  const Spec* spec = nullptr;
  Value value;
  Value beneath;
};
/// The scope's changes, by key; a dialog's last choice is none.
[[nodiscard]] std::vector<Change> changes(const Store& store, Scope scope, const Context& context = {});

/// Sets `key` as a person means it: a value that would apply anyway is taken out instead, so that
/// putting something back leaves no change.
[[nodiscard]] Result<void> set_or_reset(Store& store, std::string_view key, const Value& value, Scope scope, const Context& context = {});

}  // namespace geryon::settings
