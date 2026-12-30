#pragma once

// The Data Type Preview's engine: Ghidra's DataTypePreviewPlugin, the
// bytes at an address read as each of a list of types, in a manager laid out as the program lays
// types out.

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"

namespace geryon::db {
class Store;
}
namespace geryon::program {
class DataTypeManager;
class DataSettings;
class GuidNames;
}  // namespace geryon::program

namespace geryon::edit {

class Editor;

/// A row of the preview: a type, the manager it's from, and its own data settings.
struct PreviewRow {
  /// "builtin", "program" (the program in front's), or "archive:<name>" (an open archive's).
  std::string from = "builtin";
  /// The type as DataTypeParser takes it there: a built-in's name or a type's path, then `*`,
  /// `*32` and `[n]`.
  std::string type;
  /// Its data settings by key, over its type's defaults (as Data Settings sets an instance's).
  std::map<std::string, std::variant<std::int64_t, std::string>> settings;

  [[nodiscard]] std::string to_json() const;
  [[nodiscard]] static Result<PreviewRow> from_json(std::string_view text);
  bool operator==(const PreviewRow&) const = default;
};

/// DataTypePreviewPlugin.init's: byte, word, dword, qword, float, double, char, string, unicode.
[[nodiscard]] std::vector<PreviewRow> default_preview_rows();

/// What a row reads at an address: its value, and a composite's members' or an array's
/// elements'.
struct PreviewValue {
  std::string name;
  int offset = 0;  ///< from the address previewed
  int length = 0;
  std::string value;   ///< as the listing shows it; a composite's members' values in braces
  bool error = false;  ///< `value` says why there's none
  std::vector<std::uint8_t> bytes;  ///< those it reads, up to the preview's length
  std::optional<program::Address> target;  ///< a pointer's, for Go To
  std::vector<PreviewValue> members;
  bool more = false;  ///< an array with more elements than are listed
};

/// A preview manager laid out as a program lays types out (DataTypePreviewPlugin's
/// StandAloneDataTypeManager with the program's data organization), and what it reads.
class ValuePreview {
 public:
  [[nodiscard]] static Result<std::unique_ptr<ValuePreview>> make(Editor& program);
  ~ValuePreview();
  ValuePreview(const ValuePreview&) = delete;
  ValuePreview& operator=(const ValuePreview&) = delete;

  /// The row's type here: a built-in, or a type of `source` (the program's or an archive's
  /// manager) cloned in. Refused as Ghidra's isValid refuses them: function definitions, and the
  /// dynamic types that lay themselves out from the bytes (DynamicDataType) and factory types.
  [[nodiscard]] Result<std::int64_t> resolve(const PreviewRow& row, const program::DataTypeManager* source);

  /// What a resolved type reads at `at` with the row's settings. A string reads up to
  /// `max_length` bytes (Ghidra's MAX_PREVIEW_LENGTH, 150), an array lists up to `max_elements`.
  [[nodiscard]] PreviewValue read(std::int64_t type, const PreviewRow& row, program::Address at, int max_length, int max_elements,
                                  const program::GuidNames* guids = nullptr);

  [[nodiscard]] const program::DataTypeManager& types() const;
  /// The row's name: its type's, with the settings it changes ("dword (big-endian)").
  [[nodiscard]] std::string row_name(std::int64_t type, const PreviewRow& row) const;
  /// The default settings of the types here (their components' too), for the settings dialog.
  [[nodiscard]] Result<const program::DataSettings*> defaults();
  [[nodiscard]] Editor& editor() { return *scratch_; }

 private:
  ValuePreview() = default;
  struct Reading;
  PreviewValue read_at(Reading& r, std::int64_t type, std::string name, int offset, int length, std::optional<program::Address> settings_at,
                       std::int64_t component_key, int depth);

  Editor* program_ = nullptr;
  std::unique_ptr<Editor> scratch_;
  std::unique_ptr<program::DataSettings> defaults_;  ///< read again after each resolve
};

}  // namespace geryon::edit
