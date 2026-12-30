#pragma once

#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/program/code_units.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"

namespace geryon::program {

class DataTypeManager;
struct Equate;
class Program;
struct DataTypeRecord;
class ReferenceTable;
class SymbolTable;
struct Reference;
struct Symbol;

/// TemplateSimplifier's options (the Templates field options); the defaults are its own.
/// Equate.getDisplayName: an enum's equate ("dtID:<universal id>:<value>") shows the enum's name
/// for the value, or "0x… <BAD EQUATE>" where the enum or the value is gone; any other its name.
[[nodiscard]] std::string equate_display_name(const Equate& equate, const DataTypeManager& types);

struct TemplateOptions {
  bool enabled = true;  ///< Simplify Templated Names
  int depth = 0;        ///< Max Template Depth: nested templates shown before simplifying
  int max_length = 20;  ///< Max Template Length: longer ones (past depth 0) cut in the middle
  int min_length = 10;  ///< Min Template Length: a template at depth 0 this long or shorter stays
};
/// TemplateSimplifier.simplify: with the defaults, templates of more than 10 characters shown as <>.
[[nodiscard]] std::string simplify_template(const std::string& name, const TemplateOptions& options = {});

/// StringDataInstance.makeStringLabel: the displayable characters (up to `max_length` of them,
/// DataTypeDisplayOptions' 32 by default), '_' for each run of others, prefixed with the scripts
/// of non-Latin ones.
[[nodiscard]] std::string make_string_label(const std::string& prefix, const std::u32string& text, int max_length = 32);

/// The listing's operand text as Ghidra's CodeUnitFormat (with default options) shows it:
/// addresses and scalars replaced by the labels they refer to, stack and register
/// variables, and equates; with Ghidra's dynamic label names (LAB_, DAT_, s_…, PTR_…).
/// A piece of an operand's text and what it is, for coloring.
struct OperandRun {
  enum class Kind { Text, Separator, Register, Scalar, Address, Label, Variable, Equate };
  std::string text;
  Kind kind = Kind::Text;
  Address target;  ///< where a label or address leads (invalid for the rest)
};

/// CodeUnitFormatOptions: what operand markup shows. The defaults are its no-argument
/// constructor's (the oracle's); the CodeBrowser's come from its field options.
struct OperandFormat {
  enum class Namespaces { Never, Always, Local, NonLocal };
  Namespaces namespaces = Namespaces::Never;
  std::optional<std::string> local_prefix;  ///< shown instead of a local label's namespace
  bool library_in_namespace = true;
  bool register_variables = true;
  bool stack_variables = true;
  bool inferred_variables = false;
  bool always_show_primary = false;  ///< add an unused primary reference as "=>label"
  bool follow_pointers = false;      ///< show what a read pointer points to as "->label"
  bool block_names = false;          ///< ShowBlockName.NON_LOCAL: "block:label" into another block
  bool offcut_info = true;           ///< a dynamic string label's offset into its string
  bool scalar_adjustment = false;    ///< what a scalar differs from its reference by (" >>2", "+0x4")
  bool abbreviated_labels = false;   ///< DataTypeDisplayOptions: "STR_…" for a dynamic string's label
  int label_string_length = 32;      ///< DataTypeDisplayOptions: a string label's characters at most
  TemplateOptions templates;
};

class OperandMarkup {
 public:
  using Format = OperandFormat;

  [[nodiscard]] static Result<OperandMarkup> create(const Program& program, const SymbolTable& symbols,
                                                    const ReferenceTable& refs, const FunctionManager& functions,
                                                    const DataTypeManager& types, const InstructionReader& instructions,
                                                    Format format = {});
  /// The same over code units and settings that stay up to date elsewhere, and outlive it.
  [[nodiscard]] static Result<OperandMarkup> create(const Program& program, const SymbolTable& symbols,
                                                    const ReferenceTable& refs, const FunctionManager& functions,
                                                    const DataTypeManager& types, Format format, const CodeUnits& units,
                                                    const DataSettings& settings);

  /// CodeUnitFormat.getOperandRepresentationString. Inferred variable markup needs the
  /// instruction's raw p-code (which registers it reads and writes); without it, none.
  [[nodiscard]] std::string operand(const Instruction& in, std::size_t op,
                                    const std::vector<lang::PcodeOpData>* pcode = nullptr) const;
  /// The same, as runs of what each piece is. `as_field` gives what the listing's Operands
  /// field shows (OperandFieldHelper), which repeats an extended reference after an
  /// auto-parameter.
  [[nodiscard]] std::vector<OperandRun> operand_runs(const Instruction& in, std::size_t op,
                                                     const std::vector<lang::PcodeOpData>* pcode = nullptr,
                                                     bool as_field = false) const;

  /// getDataValueRepresentation's reference markup: what a data item's primary reference
  /// shows instead of its value; none for composites and arrays, or without a reference.
  [[nodiscard]] std::optional<std::string> data_reference(const DefinedData& data) const;

  /// SymbolUtilities.getDynamicName: the name Ghidra makes up for a referenced address.
  [[nodiscard]] std::string dynamic_name(Address a) const;

  /// The primary symbol at `a` is now `symbol`, or there's none.
  void set_primary(Address a, const Symbol* symbol);
  /// The field options changed what operands show.
  void set_format(Format format) { format_ = std::move(format); }
  [[nodiscard]] const Format& format() const { return format_; }
  /// Reads the equates again.
  /// Reads the functions' bodies and entries again, after functions have changed.
  [[nodiscard]] Result<void> reload_equates(const Program& program);

  /// Data.getDefaultLabelPrefix (DataTypeDisplayOptions.DEFAULT) of defined data: "s_hello",
  /// "BYTE_ARRAY", "PTR_main".
  [[nodiscard]] std::optional<std::string> label_prefix(const DefinedData& data) const;

 private:
  struct CodeUnit {
    Address address;
    int length = 1;
    bool instruction = false;
    const DefinedData* data = nullptr;  ///< null for an instruction or undefined bytes
  };
  /// A symbol as the markup sees it: stored, or dynamic (made up for a referenced address).
  struct Sym {
    const Symbol* stored = nullptr;
    Address address;
    std::string name;
    bool dynamic = false;
    bool default_source = false;
    std::int64_t parent = 0;  ///< the namespace symbol it's in; 0 for the global namespace
  };
  struct Item;

  [[nodiscard]] std::optional<CodeUnit> code_unit_containing(Address a) const;
  [[nodiscard]] std::optional<Sym> primary_symbol(Address a) const;
  [[nodiscard]] std::string sym_name(const Sym& s) const;
  [[nodiscard]] std::optional<Sym> symbol_for(const Reference& ref) const;
  [[nodiscard]] const Function* function_containing(Address a) const;
  [[nodiscard]] std::optional<Variable> referenced_variable(Address from, Address to, bool is_read, int size = 1) const;
  [[nodiscard]] std::optional<Variable> referenced_variable(const Reference& ref) const;
  [[nodiscard]] std::string memory_reference_label(Address from, const Reference& ref) const;
  /// getReferenceRepresentation: how extended markup shows a reference; none when it can't.
  [[nodiscard]] std::optional<std::string> reference_representation(Address from, const Reference& ref,
                                                                    const std::optional<Variable>& var) const;
  [[nodiscard]] std::string symbol_label(const Sym& s, Address markup) const;
  /// addNamespace: the name with its namespace, as the format shows namespaces.
  [[nodiscard]] std::string add_namespace(const std::string& name, std::int64_t parent, Address markup) const;
  [[nodiscard]] std::string variable_offset(const Reference* ref, const Variable& v, const Scalar* replaced = nullptr) const;
  /// VariableOffset.getObjects for an offset into the variable; `indirect` dereferences a
  /// pointer variable ("->field", "*name[i]").
  /// markupScalarWithImpliedRegisterVariable.
  [[nodiscard]] std::optional<std::string> implied_register_variable(const Instruction& in, const Function* func,
                                                                    const Scalar& s, const Register* reg) const;
  /// VariableOffset.getObjects; with Include Scalar Reference Adjustment, what the `replaced`
  /// scalar differs from the variable's offset by is added in.
  [[nodiscard]] std::string variable_objects(const Variable& v, std::int64_t offset, bool indirect, bool data_access,
                                             const Scalar* replaced = nullptr) const;
  [[nodiscard]] std::optional<std::string> data_label_prefix(const CodeUnit& cu, std::optional<int> offcut) const;
  [[nodiscard]] std::string pointer_label(const DefinedData& data) const;
  [[nodiscard]] std::string string_label(const StringData& s, bool abbreviated = false, int max_length = 32) const;
  [[nodiscard]] std::string data_path(const CodeUnit& cu, int offset, int& rest) const;
  [[nodiscard]] int element_length(const DataTypeRecord& array) const;
  [[nodiscard]] std::string address_string(Address a) const;
  [[nodiscard]] const Reference* primary_reference(Address from, int op) const;

  Format format_;
  int read_type_ = -1, data_type_ = -1;
  const Program* program_ = nullptr;
  const SymbolTable* symbols_ = nullptr;
  const ReferenceTable* refs_ = nullptr;
  const FunctionManager* functions_ = nullptr;
  const DataTypeManager* types_ = nullptr;
  const CodeUnits* units_ = nullptr;      ///< instructions and defined data
  const DataSettings* settings_ = nullptr;
  std::shared_ptr<const CodeUnits> own_units_;  // for what has no others to share
  std::shared_ptr<const DataSettings> own_settings_;
  std::map<Address, const Symbol*> primary_;
  std::map<std::pair<Address, int>, std::vector<std::pair<std::string, std::int64_t>>> equates_;
  std::map<int, int> ref_flags_;  ///< RefType value -> 1 read, 2 write, 4 indirect
  int fallthrough_type_ = -1;
};

}  // namespace geryon::program
