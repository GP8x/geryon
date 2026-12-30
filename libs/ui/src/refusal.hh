#pragma once

#include <QString>

#include "geryon/base/error.hh"

namespace geryon::compat {
struct Profile;
}

namespace geryon::ui {

/// Why the program wouldn't take an edit, as its box or a message says it: a sentence that names
/// what was typed, without the change set's words for where it failed ("item 1 (create_label):
/// create_label: …").
[[nodiscard]] QString refusal_text(const Error& error);
/// Empty when it went.
[[nodiscard]] QString refusal_text(const Result<void>& result);

/// What a field for a type says of text that isn't one. `error` is what reading it gave.
[[nodiscard]] QString type_refusal(const QString& text, const Error& error);
/// What a field for a place in the program says of text that names none.
[[nodiscard]] QString no_such_place(const QString& text);

/// Why a symbol's name won't do, as Editor::check_name would refuse it; empty if it will. In rich
/// text, the character that won't do in bold.
[[nodiscard]] QString name_problem(const compat::Profile& profile, const QString& name);
/// Why a variable's name in the C won't do: it has to be an identifier there.
[[nodiscard]] QString identifier_problem(const QString& name);

}  // namespace geryon::ui
