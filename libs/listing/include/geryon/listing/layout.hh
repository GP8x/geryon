#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/program/provenance.hh"

namespace geryon::listing {

/// What a run of text is, for coloring: the listing's color roles (Ghidra's ListingColors
/// and its option styles), which themes map to colors.
enum class Style : std::uint8_t {
  Default,
  Address,
  Bytes,
  BytesAlignment,
  Mnemonic,
  MnemonicOverride,
  BadPrototype,
  Separator,
  Register,
  Scalar,
  Label,
  LabelPrimary,
  LabelNonPrimary,
  LabelExternal,
  LabelUnreferenced,
  LabelLocal,
  Variable,
  ParamDynamic,
  ParamCustom,
  ParamAuto,
  BadReference,
  FieldName,
  FunctionName,
  FunctionSignature,
  FunctionReturnType,
  FunctionCallFixup,
  FunctionTag,
  Comment,
  CommentEol,
  CommentPre,
  CommentPost,
  CommentPlate,
  CommentRepeatable,
  CommentRefRepeatable,
  CommentAuto,
  XrefHeader,
  Xref,
  XrefOffcut,
  XrefRead,
  XrefWrite,
  XrefOther,
  BlockStart,
  RegisterValue,  ///< the "Register" and "Register Transition" fields
  SourceMap,
  Parallel,
  Offset,            ///< the offset fields
  FunctionPurge,
  SignatureSource,
  VariableAssigned,
  ArrayValues,
  MaskLabel,
  MaskBits,
  MaskValue,
  Error,
  // The AI's proposals as a diff: an old line, a new one, and its accept and reject buttons.
  DiffRemoved,
  DiffAdded,
  DiffAccept,
  DiffReject,
  // The AI's suggested name for a default one, after it (a view's, as the diff's are).
  Ghost,
  GhostKey,  ///< after the ghost at the cursor: the key that takes it, as a cap
  String,            ///< a string's value, and a byte's character
  FunctionModifier,  ///< inline, thunk, noreturn and the calling convention
};

/// A run of text in one style.
struct Run {
  std::string text;
  Style style = Style::Default;
  program::Address link;  ///< where following it leads (a label's, an xref's source); invalid: nowhere
  /// What following it opens when it isn't an address here (a comment's annotations):
  /// "url:<url>", or "program:<path>[@<symbol>]" for another program of the project.
  std::string target;
  program::Provenance mark = program::Provenance::Default;  ///< a name's, for its indicator
  bool symbol = false;  ///< an indicator's symbol: drawn with room of its own, not part of the text
  bool underline = false;  ///< has references the Underline options mark (Mnemonic and Operands fields)
  int review = -1;      ///< an inline diff's button: the view's proposal it accepts or rejects

  Run() = default;
  Run(std::string t, Style s, program::Address to = {}) : text(std::move(t)), style(s), link(to) {}
};

/// One of a field's elements (Ghidra's FieldElement): the unit a packed field flows onto
/// lines, or one line of a multi-line field.
struct Element {
  /// How a plate comment's box draws a line: its border of '*'s and its rows, framed
  /// ("* text *") to the field's width.
  enum class Role : std::uint8_t { Text, PlateBorder, PlateRow, PlateRowCentered };
  std::vector<Run> runs;
  Role role = Role::Text;

  Element() = default;
  Element(std::string text, Style style) { runs.push_back({std::move(text), style}); }
  [[nodiscard]] std::string text() const;
};

/// A field of a layout, as one of Ghidra's field factories made it.
struct Field {
  int format = 0;  ///< the Formats::Model that placed it
  int format_row = 0, format_column = 0;  ///< where in that format
  /// How the elements become lines (the ListingTextField kinds).
  enum class Flow : std::uint8_t {
    Single,   ///< all elements on one line, clipped at the field's width
    Packed,   ///< elements flow onto lines by width (FlowLayoutTextField)
    Lines,    ///< each element is a line (VerticalLayoutTextField)
    Wrapped,  ///< each element is a line, word-wrapped at the width
  };
  /// Fields that draw a control rather than text (text is always empty).
  enum class Widget : std::uint8_t {
    None,
    OpenClose,           ///< opens or closes a composite's components
    FunctionOpenClose,   ///< opens or closes a function's body
    VariablesOpenClose,  ///< opens or closes a function's variables
    Indent,              ///< a component's indent, without a control
  };
  std::string_view name;  ///< the factory's field name: "Address", "Operands" …
  int row = 0;            ///< within the layout
  int x = 0, width = 0;   ///< the format's placement, in Ghidra's pixels
  Flow flow = Flow::Single;
  int max_lines = 0;  ///< 0: no limit
  std::vector<Element> elements;
  Widget widget = Widget::None;
  bool open = false;  ///< widgets: shown open
  int indent = 0;     ///< widgets: nesting depth of a component
  /// Open/close widgets: the data they open, as its own address and component path; a
  /// function's variables, by the function's entry.
  program::Address data;
  std::vector<int> data_path;
  /// A component's row: the top-level data it's in and its path there (what its settings and
  /// the Data actions act on); an invalid address for anything else.
  program::Address component_top;
  std::vector<int> component_path;
  std::int64_t variable = 0;  ///< a function variable's row: its symbol; 0 for the return or an auto-parameter
  bool is_return = false;     ///< the return's row
  /// What the oracle records when it isn't the lines (a plate's comment text, which is
  /// blank for a default plate).
  std::optional<std::string> recorded_text;

  /// The text with every line break, before any wrapping by width: what the oracle records.
  [[nodiscard]] std::string text() const;
};

/// Everything the listing shows at one address: the rows of the formats that apply there
/// (plate, function, variables, code unit, open data), fields with nothing to show left out.
struct Layout {
  program::Address address;
  int index_size = 1;  ///< bytes the layout stands for (the code unit's length)
  std::vector<Field> fields;
  [[nodiscard]] int rows() const { return fields.empty() ? 0 : fields.back().row + 1; }
};

}  // namespace geryon::listing
