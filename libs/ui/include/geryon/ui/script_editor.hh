#pragma once

#include <QString>
#include <QStringList>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <utility>

#include "geryon/base/error.hh"
#include "geryon/settings/store.hh"

namespace geryon::ui {

/// Scripts in the user's own editor.

/// The stubs an editor reads, as Geryon carries them: installed beside the application, or the
/// build tree's. Empty if there are none.
[[nodiscard]] std::filesystem::path bundled_stubs_dir();
/// The user's copy of them, `stubs` in Geryon's data directory, copied again when its
/// version isn't this Geryon's. Gives where they are.
[[nodiscard]] Result<std::filesystem::path> ensure_stubs();
/// Writes a pyrightconfig.json pointing at the stubs into the user's own script folder, if it
/// has none: what VS Code's Pylance, pyright and basedpyright read. True if it wrote one.
[[nodiscard]] Result<bool> ensure_editor_config(const std::filesystem::path& stubs);
/// The user's own script folder: `scripts` in Geryon's configuration directory.
[[nodiscard]] std::filesystem::path user_scripts_dir();

/// The command a file is edited at a line with, as a program and its arguments.
[[nodiscard]] QStringList editor_command(const settings::Store& store, const std::filesystem::path& file, int line);
/// Opens a script in the editor, at a line: for one of the user's own folder, the stubs and the
/// editor's configuration are seen to first.
[[nodiscard]] Result<void> open_in_editor(const settings::Store& store, const std::filesystem::path& file, int line = 1);
/// Whether scripting.editor.command means the built-in editor: "builtin", or "auto"
/// without VS Code on the PATH.
[[nodiscard]] bool uses_builtin_editor(const settings::Store& store);
/// What opens a file in the built-in editor, the window's to give (false where it can't).
void set_builtin_editor(std::function<bool(const std::filesystem::path& file, int line)> open);

/// A new script in the user's own folder: a short template, plain or with a @gy.script
/// function, named for `name` (a Python identifier). Gives its path; one already there isn't
/// written over.
[[nodiscard]] Result<std::filesystem::path> new_script(const std::string& name, bool declared);

/// Debug Script: what a run under debugpy is given (scripting.debug.*), as JSON, with a
/// .vscode/launch.json written beside `script` first where scripting.debug.launch_json says, its
/// folder is writable and has none.
[[nodiscard]] QString debug_request(const settings::Store& store, const std::filesystem::path& script);
/// The launch.json: an attach configuration named `name` for host:port. True if it wrote one;
/// one already there is left as it is.
[[nodiscard]] Result<bool> ensure_launch_config(const std::filesystem::path& dir, const std::string& host, std::int64_t port, const QString& name);

/// A traceback's `File "…", line N` as a link: "edit:N:path".
[[nodiscard]] QString edit_link(const QString& path, int line);
/// The file and line of such a link; nothing for another.
[[nodiscard]] std::optional<std::pair<std::filesystem::path, int>> edit_target(const QString& link);

}  // namespace geryon::ui
