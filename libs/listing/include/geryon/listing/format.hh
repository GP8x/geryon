#pragma once

#include <array>
#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::compat {
struct Profile;
}

namespace geryon::program {
class Program;
}

namespace geryon::listing {

/// A field of a format row: which factory makes it and where it sits.
struct FieldSpec {
  std::string name;  ///< the factory's field name: "Address", "Bytes" …
  int x = 0;
  int width = 0;
  bool enabled = true;
  std::string text = {};  ///< a Spacer's literal text, if any
};

struct RowSpec {
  std::vector<FieldSpec> fields;
};

/// One of the listing's formats (Ghidra's FieldFormatModel): rows of fields.
struct FormatModel {
  std::string name;
  std::vector<RowSpec> rows;
};

/// The formats the listing lays addresses out with. The defaults are the CodeBrowser's; users
/// rearrange them in the field-layout editor.
struct Formats {
  enum Model : int { Divider, Plate, Function, Variable, CodeUnit, OpenData, Array, Count };
  std::array<FormatModel, Count> models;

  [[nodiscard]] const FormatModel& operator[](Model m) const { return models[m]; }
  /// The CodeBrowser's default formats, from the compatibility profile.
  [[nodiscard]] static Formats defaults(const compat::Profile& profile);

  // Editing, as Ghidra's FieldFormatModel: a row's fields sit side by side, so each one's x
  // follows from the widths before it. Indexes out of range change nothing.
  void insert_field(Model m, int row, int column, FieldSpec field);
  void remove_field(Model m, int row, int column);
  void move_field(Model m, int from_row, int from_column, int to_row, int to_column);
  void set_width(Model m, int row, int column, int width);
  void set_enabled(Model m, int row, int column, bool enabled);
  void set_text(Model m, int row, int column, std::string text);
  /// Adds the fields the format lacks to the front of its first row.
  void add_all_fields(Model m);
  void remove_all_fields(Model m);
  /// Up to kMaximumRows.
  void insert_row(Model m, int row);
  /// A format always keeps a row.
  void remove_row(Model m, int row);

  /// A layout file: every model's rows of fields, without positions.
  [[nodiscard]] std::string to_toml(std::string_view name) const;
  /// Reads a layout file over `base`, whose models it replaces; returns its name too.
  [[nodiscard]] static Result<std::pair<std::string, Formats>> parse_toml(std::string_view text, const Formats& base,
                                                                          std::string_view source);
};

/// The least widths of a function graph's columns, in Ghidra's units.
struct GraphWidths {
  int address = 0;   ///< the program's widest address
  int mnemonic = 0;  ///< the function's widest mnemonic
};

/// A function graph's blocks' formats, from the listing's: Ghidra's vertex format
/// (FGController.createDefaultFormat keeps Address, Mnemonic, Operands and Label at 50, 37, 195
/// and 150, their spacers, and the function's signature and variables) with the comments kept
/// as well; bytes, references and the rest go, and so do rows left with nothing but spacers.
/// `fields` names what's kept (graph.function.fields, which replaces Ghidra's Edit Code Block
/// Fields): none given, those. Address and Mnemonic fields are at least as wide as `least`
/// says, what follows them moved along, so a program's addresses and a function's mnemonics
/// aren't cut.
[[nodiscard]] Formats graph_formats(const Formats& listing, const std::vector<std::string>& fields = {}, GraphWidths least = {});
/// The fields a function graph's blocks keep by default, in the listing's order.
[[nodiscard]] const std::vector<std::string>& default_graph_fields();

/// The fields a format can hold, by name (what the field header's Add Field offers).
[[nodiscard]] std::vector<std::string> available_fields(Formats::Model model);

/// The narrowest a field can be made, in Ghidra's pixels, and a new field's width.
inline constexpr int kMinimumFieldWidth = 10;
inline constexpr int kDefaultFieldWidth = 100;
/// The most rows a format can have.
inline constexpr std::size_t kMaximumRows = 12;

/// A layout shipped with Geryon.
struct BuiltinLayout {
  std::string id;  ///< as listing.layout.preset names it
  std::string name;
  Formats formats;
};
/// The built-in layouts over a program's default formats: Ghidra's default first.
[[nodiscard]] std::vector<BuiltinLayout> builtin_layouts(const Formats& defaults);

/// The longest address the Address field writes for the program's memory, in characters: its
/// blocks in the spaces that don't show their names (the program's own; OTHER's and overlays'
/// are longer, and clipped). 0 without such blocks.
[[nodiscard]] int widest_address(const program::Program& program);

/// The formats with their address column fitted: Address fields no wider than `width`
/// (Ghidra's units), and the rows that line up with the column (plates, functions, variables,
/// labels and comments) moved in by as much as the code units' column gave up. Never wider.
[[nodiscard]] Formats fit_address_column(const Formats& formats, int width);

/// The listing's field options, by Ghidra's names ("Format Code.Lines Before Labels"), as
/// text: booleans "true"/"false", numbers in decimal, enums by name, and custom options as
/// their saved-state XML. The defaults are the CodeBrowser's.
class Options {
 public:
  [[nodiscard]] static Options defaults(const compat::Profile& profile);

  void set(std::string_view name, std::string value);
  [[nodiscard]] const std::string* find(std::string_view name) const;
  [[nodiscard]] bool boolean(std::string_view name, bool fallback) const;
  [[nodiscard]] int integer(std::string_view name, int fallback) const;
  [[nodiscard]] std::string text(std::string_view name, std::string_view fallback) const;
  /// An entry of a custom option's saved state (`<STATE NAME="localPrefix" … VALUE="local::"/>`
  /// or `<ENUM NAME=… VALUE=…/>`): its VALUE.
  [[nodiscard]] std::optional<std::string> state(std::string_view name, std::string_view entry) const;
  /// A custom option's entry set: its saved state's VALUE, escaped; false where it has no such entry.
  bool set_state(std::string_view name, std::string_view entry, std::string_view value);
  /// "Name=value", or "Name/Entry=value" for a custom option's entry (the listing oracle's
  /// variants); false where it doesn't apply.
  bool assign(std::string_view text);

 private:
  std::map<std::string, std::string, std::less<>> values_;
};

}  // namespace geryon::listing
