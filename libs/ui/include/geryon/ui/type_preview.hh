#pragma once

// A data type as C for previews: what the Data Types panel's preview
// pane shows, in the code colors, its type names links ("type:<id>").

#include <QString>
#include <cstdint>

#include "geryon/program/type_text.hh"

namespace geryon::program {
class DataTypeManager;
}

namespace geryon::ui {

[[nodiscard]] QString type_preview_html(const program::DataTypeManager& types, std::int64_t id, const program::TypeTextOptions& options = {});
/// One line of type_as_c as the preview shows it, without its line break.
[[nodiscard]] QString type_line_html(const program::TypeLine& line);
/// One line of type_as_c as plain text.
[[nodiscard]] QString type_line_text(const program::TypeLine& line);

}  // namespace geryon::ui
