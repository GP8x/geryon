#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>

#include "geryon/base/error.hh"

namespace geryon::project {

/// A Ghidra property file (`*.prp`, PropertyFile.java): FILE_INFO / BASIC_INFO / STATE
/// elements with NAME, TYPE (int, long, boolean, string) and VALUE attributes. Lookups
/// follow Java's: a missing entry, a different type or an unparsable number gives the default.
class PropertyFile {
 public:
  struct Entry {
    std::string type;
    std::string value;
  };

  [[nodiscard]] static Result<PropertyFile> read(const std::filesystem::path& path);
  [[nodiscard]] static Result<PropertyFile> parse(std::string_view xml, std::string_view what = "property file");

  [[nodiscard]] std::optional<std::string> get_string(std::string_view name) const;
  [[nodiscard]] std::string get_string(std::string_view name, std::string_view fallback) const;
  [[nodiscard]] std::int32_t get_int(std::string_view name, std::int32_t fallback) const;
  [[nodiscard]] std::int64_t get_long(std::string_view name, std::int64_t fallback) const;
  [[nodiscard]] bool get_bool(std::string_view name, bool fallback) const;
  [[nodiscard]] const std::map<std::string, Entry, std::less<>>& entries() const { return entries_; }

  void put_string(std::string_view name, std::string_view value) { entries_[std::string(name)] = {"string", std::string(value)}; }
  void put_int(std::string_view name, std::int32_t value) { entries_[std::string(name)] = {"int", std::to_string(value)}; }
  void put_bool(std::string_view name, bool value) { entries_[std::string(name)] = {"boolean", value ? "true" : "false"}; }
  /// PropertyFile.writeState's XML, with XmlUtilities.escapeElementEntities; Java writes
  /// HashMap order, this writes sorted (Ghidra reads either).
  [[nodiscard]] std::string render() const;
  /// Writes render() to `path`, through a temporary file renamed into place.
  [[nodiscard]] Result<void> write(const std::filesystem::path& path) const;

 private:
  std::map<std::string, Entry, std::less<>> entries_;
};

/// A java.util.Properties text file (lock files, Ghidra's preferences): `key=value`,
/// `key:value` or `key value` lines, '#'/'!' comments, backslash escapes (\uXXXX, \t …) and
/// continuation lines. Later keys replace earlier ones, as Properties.load does.
[[nodiscard]] std::map<std::string, std::string> parse_java_properties(std::string_view text);
[[nodiscard]] Result<std::map<std::string, std::string>> read_java_properties(const std::filesystem::path& path,
                                                                              std::size_t max_size = 1 << 20);

}  // namespace geryon::project
