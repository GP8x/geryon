#pragma once

#include <string_view>

#include "geryon/settings/store.hh"

namespace geryon::ui {

/// Sets `key` as a person does, in the project, program or function `context` names: a value that
/// would apply there anyway is taken out instead, so that putting one back is no change. Of two
/// switches only one of which may be on, one turned on turns the other off, as with set_setting.
[[nodiscard]] Result<void> change_setting(settings::Store& store, std::string_view key, const settings::Value& value, settings::Scope scope,
                                          const settings::Context& context = {});

}  // namespace geryon::ui
