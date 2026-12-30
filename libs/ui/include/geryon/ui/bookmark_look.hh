#pragma once

// How a bookmark looks wherever it's shown: the listing's margin and overview, the Bookmarks panel.

#include <QIcon>
#include <string>
#include <string_view>

namespace geryon::ui {

/// A bookmark's color by its type (Error, Warning, Analysis, Note …), a theme token.
[[nodiscard]] std::string_view bookmark_token(const std::string& type);
/// Its icon, in that color.
[[nodiscard]] QIcon bookmark_icon(const std::string& type);

}  // namespace geryon::ui
