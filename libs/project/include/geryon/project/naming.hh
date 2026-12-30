#pragma once

#include <filesystem>
#include <string>
#include <string_view>

#include "geryon/base/error.hh"

namespace geryon::project {

/// Ghidra's rule for project, folder and file names and for every element of a project's
/// path (NamingUtilities.checkName): not blank, not starting with '.', and made of
/// letters, digits (Java's Unicode classes) and ". - = @ space _ ( ) [ ] ~ +".
/// `what` names the element in the message, e.g. "Project name".
[[nodiscard]] Result<void> check_name(std::string_view name, std::string_view what = "Path element");

/// The rule for folder and file names inside a project (LocalFileSystem.testValidName):
/// 1 to 254 characters, each from U+0020..U+00FF except / \ ' ` " * : < > ? |, and not
/// starting with ".ghidra." (reserved for Ghidra's temporary items).
[[nodiscard]] Result<void> check_item_name(std::string_view name);
/// testValidName(path, true): check_item_name() on each element of a folder's path, "/" itself
/// fine. Ghidra checks the parent's path so whenever it makes or moves something into a folder.
[[nodiscard]] Result<void> check_folder_path(std::string_view path);

/// check_name() on every element of an absolute project location, as Ghidra checks a
/// project's directory before creating, opening or restoring it.
[[nodiscard]] Result<void> check_project_location(const std::filesystem::path& dir);

/// The mangling of Ghidra's legacy file system (NamingUtilities.mangle): '_' becomes "__",
/// an upper-case letter becomes '_' and its lower case. demangle() reverses it.
[[nodiscard]] std::string mangle(std::string_view name);
[[nodiscard]] std::string demangle(std::string_view mangled);

/// Java's Character.isLetterOrDigit, for a Unicode code point.
[[nodiscard]] bool is_letter_or_digit(char32_t cp);

/// Decodes UTF-8 to code points; false on malformed input.
[[nodiscard]] bool decode_utf8(std::string_view s, std::u32string& out);
[[nodiscard]] std::string encode_utf8(std::u32string_view s);

}  // namespace geryon::project
