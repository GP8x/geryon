#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/listing/model.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/markup.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::listing {

using program::CodeUnit;

/// A component of a composite, array or dynamic data item (DataComponent): where it is,
/// its type and field name, and how deep it nests.
struct DataComponent {
  program::Address address;
  std::int64_t type = 0;  ///< 0: undefined (an unpacked structure's filler byte)
  int length = 1;
  std::vector<int> path;  ///< component indexes from the top-level data
  std::string field_name;
  std::optional<std::string> comment;  ///< the component's definition's comment
  std::string type_name;               ///< dynamic components: their own type's name
  bool dynamic = false;
  /// The data it's a component of: its address, length and type.
  program::Address parent_address;
  int parent_length = 0;
  std::int64_t parent_type = 0;
  /// Where its settings are: getDataSettingsAddress (an array element's at the outermost array)
  /// and its default settings' record key (a member's own; an array element's its parent's).
  program::Address settings_address;
  std::int64_t component_key = 0;

  /// As the data rendering takes it.
  [[nodiscard]] program::DefinedData defined() const {
    program::DefinedData d{address, type, length};
    d.settings_at = settings_address;
    d.component_key = component_key;
    return d;
  }

  [[nodiscard]] program::Address last() const { return {address.space, address.offset + static_cast<std::uint64_t>(std::max(length, 1)) - 1}; }
};

/// What one view of a listing has open and closed. Views of a program share its Context,
/// and each has its own of these.
struct ViewState {
  // Open data (DataOpenCloseManager): by address, a chain of open levels: the first says the
  // data at the top of the address is open, and each after it which component is, -1 for none.
  std::map<program::Address, std::vector<int>> open_levels;
  [[nodiscard]] bool data_open(program::Address a, const std::vector<int>& path) const;
  /// getOpenDataIndex: which component of the data is open, or -1.
  [[nodiscard]] int open_index(program::Address a, const std::vector<int>& path) const;
  void open_data(program::Address a, const std::vector<int>& path);
  void close_data(program::Address a, const std::vector<int>& path);
  /// Functions open in the listing, and their variables (ProgramOpenCloseManager): open by
  /// default, or closed by default once Close All Functions (or listing.variables.shown off) set
  /// it; each set holds the functions, by entry, that differ from their default.
  bool functions_open = true, variables_open = true;
  std::set<program::Address> toggled_functions;
  std::set<program::Address> toggled_variables;
  [[nodiscard]] bool function_open(program::Address entry) const { return functions_open != toggled_functions.contains(entry); }
  [[nodiscard]] bool function_variables_open(program::Address entry) const { return variables_open != toggled_variables.contains(entry); }
  /// Instructions showing their p-code though the PCode field is off (Alt+P).
  std::set<program::Address> pcode_lines;
  /// The scope this view shows alone, in memory: its ranges and where each starts in
  /// the view's index of bytes.
  struct Scope {
    program::AddressSet set;
    std::vector<program::AddressSet::Range> ranges;
    std::vector<std::uint64_t> starts;
    std::uint64_t size = 0;
  };
  std::shared_ptr<const Scope> scope;
};

/// What a format lays out (Ghidra's ProxyObj): a code unit, a function header, one of a
/// function's variables, or an open composite's component.
struct Proxy {
  enum class Kind : std::uint8_t { CodeUnit, Function, Variable, OpenData, Address };
  Kind kind = Kind::CodeUnit;
  program::Address address;
  const CodeUnit* cu = nullptr;
  /// The code unit's instruction, parsed (none for data, or when its prototype doesn't parse).
  const program::Instruction* instruction = nullptr;
  const program::Function* function = nullptr;
  const program::Variable* variable = nullptr;
  bool is_return = false;
  bool first = false;  ///< variables: the first row
  bool variables_open = true;  ///< variables: none shown, but for the row that opens them
  /// Open data: the component, and the top-level data it's in.
  const DataComponent* component = nullptr;
  program::Address top;
  bool open = false;  ///< this data is open (its components shown)
};

/// A reference type's classification (RefType.isRead, isWrite …), by type value.
struct RefKind {
  bool data = false;  ///< a DataRefType (else a FlowType)
  bool read = false, write = false, indirect = false;
  bool call = false, jump = false;
  bool flow() const { return !data; }
};

/// A reference to an address, as getReferencesTo lists it: a stored reference, the entry
/// point reference (from Ghidra's external "Entry Point" address), or a thunk's.
struct XRef {
  const program::Reference* ref = nullptr;  ///< none for entry points and thunks
  program::Address from;                    ///< invalid for the entry point
  bool entry = false;
  bool thunk = false;
};

/// Everything the field factories read, loaded once per program.
/// The comments at one address, of the five CommentTypes, kept in one string (each one there as
/// its type, its length in four bytes, then its text): an address's few comments in a few dozen
/// bytes, where five optional strings took two hundred, and a program has hundreds of thousands.
class CommentSlots {
 public:
  /// The comment of a type, if there's one; valid until the slots change.
  [[nodiscard]] std::optional<std::string_view> operator[](std::size_t type) const;
  void set(std::size_t type, std::optional<std::string_view> text);
  [[nodiscard]] bool empty() const { return packed_.empty(); }
  static constexpr std::size_t size() { return 5; }

 private:
  std::string packed_;
};

struct Context {
  const program::Program* program = nullptr;
  ListingModel::Config config;
  /// The Templates options, as config.options has them (options_changed keeps them so).
  program::TemplateOptions templates;
  /// TemplateSimplifier.simplify, as the field options ask.
  [[nodiscard]] std::string simplify(const std::string& name) const { return program::simplify_template(name, templates); }
  /// After config.options changed: what's read from them once.
  void options_changed();
  std::vector<Formats> old_formats;  ///< what fields laid out before set_formats still point into
  Formats default_formats;
  std::optional<program::DataTypeManager> types;
  std::optional<program::SymbolTable> symbols;
  /// The provenance records, which the symbol table reads names' provenance from.
  std::unique_ptr<program::ProvenanceRecords> records = std::make_unique<program::ProvenanceRecords>();
  std::optional<program::ReferenceTable> refs;
  std::optional<program::FunctionManager> functions;
  std::optional<program::InstructionReader> instructions;
  std::optional<program::OperandMarkup> markup;
  std::optional<program::DataSettings> settings;
  std::optional<program::ProgramContext> registers;
  std::map<program::Address, std::int64_t> stack_depth_changes;  ///< the "StackDepthChange" property
  std::function<std::map<program::Address, int>(const program::Function&)> stack_depths;
  std::optional<program::Address> stack_depth_entry;  ///< whose stack_depth_values these are
  std::map<program::Address, int> stack_depth_values;
  std::map<program::Address, std::int64_t> spaces;               ///< the "Space" property
  std::optional<program::CodeUnits> code;   ///< instructions and defined data
  std::vector<program::ColorRange> colors;  ///< by first address

  std::vector<const program::MemoryBlock*> blocks;  ///< by start
  std::vector<std::uint64_t> block_index;           ///< each block's first index (AddressIndexMap)
  /// Comments by address and CommentType (EOL, PRE, POST, PLATE, REPEATABLE).
  std::map<program::Address, CommentSlots> comments;
  /// Stored symbols at memory and external addresses, by symbol id.
  std::map<program::Address, std::vector<const program::Symbol*>> symbols_at;
  /// References to memory addresses (entry points' included), in getReferencesTo's order.
  [[nodiscard]] const std::map<program::Address, std::vector<XRef>>& refs_to() const;
  std::map<program::Address, int> entry_points;  ///< how many entry-point references each has
  std::uint64_t entry_points_version = 0;        ///< of the references it was counted from
  std::uint64_t entry_points_reset = 0;          ///< their reset count when counted from scratch
  std::size_t entry_points_counted = 0;          ///< how many of them are counted
  std::map<int, RefKind> ref_kinds;
  std::multimap<program::Address, program::Bookmark> bookmarks;
  std::map<program::Address, int> unsaved;  ///< changed since the last Save, and by how many steps
  std::uint64_t unsaved_generation = 0;     ///< counts changes to `unsaved`
  std::optional<std::vector<ListingModel::Place>> places;  ///< read on first use
  /// Source map entries by base address (then key), and the source files by id.
  std::vector<program::SourceMapEntry> source_map;
  std::map<std::int64_t, program::SourceFile> source_files;
  /// SourceMapFieldFactory.getSourceMapEntries: the entries over a code unit's addresses, walking
  /// back from its last (one of no length counts only at its own address), in address order.
  [[nodiscard]] std::vector<const program::SourceMapEntry*> source_map_entries(program::Address first, program::Address last) const;
  int thunk_type = -1;

  enum CommentType { Eol = 0, Pre = 1, Post = 2, Plate = 3, Repeatable = 4 };

  /// The references to an address, from what's read of them.
  void index_references_to(program::Address to) const;
  /// What index_references_to puts in for `to`: it only reads the references.
  [[nodiscard]] std::vector<XRef> references_to_list(program::Address to) const;
  mutable std::map<program::Address, std::vector<XRef>> refs_to_;
  mutable std::set<program::Address> refs_to_stale;  ///< changed since refs_to was last asked for
  /// refs_to_stale has something in it: without it, refs_to() takes no lock (a table counting
  /// references to a million addresses on several threads asks a million times).
  mutable std::atomic<bool> refs_to_dirty{false};
  mutable std::mutex refs_to_mutex;
  [[nodiscard]] const program::MemoryBlock* block_at(program::Address a) const;
  /// The block after the one holding `a` (or the first one after it), in address order.
  [[nodiscard]] const program::MemoryBlock* block_after(program::Address a) const;
  /// The defined code unit (instruction or data) that holds `a`, if any.
  [[nodiscard]] const CodeUnit* defined_containing(program::Address a) const;
  /// getCodeUnitAt: a defined unit starting at `a`, or the undefined byte at `a`.
  [[nodiscard]] std::optional<CodeUnit> unit_at(program::Address a) const;
  /// getCodeUnitContaining.
  [[nodiscard]] std::optional<CodeUnit> unit_containing(program::Address a) const;
  /// getCodeUnitBefore: the code unit before the one at `a`, in the previous block too.
  [[nodiscard]] std::optional<CodeUnit> unit_before(program::Address a) const;
  /// Memory bytes from `a`, as far as they're initialized (cu.getBytes).
  [[nodiscard]] std::vector<std::uint8_t> bytes(program::Address a, int n) const;
  [[nodiscard]] const program::Function* function_at_address(program::Address a) const;
  /// DataDB.getNumComponents' -1: an array or composite shorter than its type (one grown past the
  /// data placed with it) has no components, so nothing descends into it.
  [[nodiscard]] bool short_of_type(const DataComponent& parent) const;
  /// The components of a data item of `type` at `a` (DataDB.getComponent), by index.
  [[nodiscard]] std::vector<DataComponent> components(program::Address a, std::int64_t type, int length,
                                                      const std::vector<int>& path) const;
  /// The same of a data item or component, passing on where its settings are.
  [[nodiscard]] std::vector<DataComponent> components(const DataComponent& parent) const;
  /// The component `index` of a data item, without making the others of an array.
  [[nodiscard]] std::optional<DataComponent> component(const DataComponent& parent, int index) const;
  /// getNumComponents.
  [[nodiscard]] int component_count(const DataComponent& parent) const;
  /// getComponentsContaining: more than one only for bit-fields and zero-length components.
  [[nodiscard]] std::vector<DataComponent> components_containing(const DataComponent& parent, std::uint64_t offset) const;
  /// The data a component is part of.
  [[nodiscard]] DataComponent parent_of(const DataComponent& d) const;
  /// A top-level data item, as what components are found under.
  [[nodiscard]] DataComponent item(const program::DefinedData& d) const;
  /// Whether the type under typedefs is a union (or a structure).
  [[nodiscard]] bool is_union(std::int64_t type) const;
  [[nodiscard]] bool is_structure(std::int64_t type) const;
  /// FormatManager.getOpenDataFormat: the format a component shows in; none for an array
  /// element that a line of its array holds.
  [[nodiscard]] std::optional<Formats::Model> data_format(const DataComponent& d) const;
  /// Whether values of a type are Scalars (getValueClass), with a length of its own.
  [[nodiscard]] bool scalar_value(std::int64_t type) const;
  /// Array Options.Array Display Options.
  [[nodiscard]] bool group_arrays() const;
  [[nodiscard]] int array_values_per_line() const;
  /// addOpenData and addUnionPostOpenData: the components of `top` shown at `a`.
  [[nodiscard]] std::vector<DataComponent> open_data_at(const ViewState& view, const CodeUnit& top, program::Address a) const;
  /// isInClosedFunction: inside a closed function's body, past the start of its range.
  [[nodiscard]] bool hidden(const ViewState& view, program::Address a) const;
  /// The end of the body range holding `a` in the function containing it.
  [[nodiscard]] std::optional<program::Address> body_range_end(program::Address a) const;
  /// getFunctionContaining.
  [[nodiscard]] const program::Function* function_containing(program::Address a) const;
  [[nodiscard]] RefKind kind(int ref_type) const;
  /// A comment as getCommentAsArray gives it: one string per line, empty lines kept.
  [[nodiscard]] std::vector<std::string> comment_lines(program::Address a, CommentType type) const;
  /// A comment's AI state, as its record says while the comment is as the AI left it:
  /// what its lines are marked with for their indicators; Default for none.
  [[nodiscard]] program::Provenance comment_provenance(program::Address a, CommentType type) const;
  /// A string translation's: the AI's while its text is as the AI left it.
  [[nodiscard]] program::Provenance translation_provenance(program::Address a) const;
  /// CommentUtils.getOffcutComments: the lines of comments inside the code unit.
  [[nodiscard]] std::vector<std::string> offcut_comments(const CodeUnit& cu, CommentType type) const;
  /// getPrimarySymbol: the stored primary symbol, or none (a dynamic one is made up where
  /// references point; see has_dynamic_symbol).
  [[nodiscard]] const program::Symbol* primary_symbol(program::Address a) const;
  [[nodiscard]] bool has_dynamic_symbol(program::Address a) const;
  /// getReferencesTo (entry points included), in its order; then, when asked for, the
  /// thunks of a function at the address.
  [[nodiscard]] std::vector<XRef> xrefs_to(program::Address a, bool thunks) const;
  /// getReferenceCountTo.
  [[nodiscard]] int xref_count(program::Address a) const;
  /// Function.getPrototypeString(false, with_convention).
  [[nodiscard]] std::string prototype_string(const program::Function& f, bool with_convention) const;
  /// The functions that thunk `f` (getFunctionThunkAddresses).
  [[nodiscard]] std::vector<program::Address> thunks_of(const program::Function& f) const;
  /// getNamespace(address): the function holding it (its symbol id), else 0 (global).
  [[nodiscard]] std::int64_t namespace_at(program::Address a) const;
};

/// Splits like StringUtils.splitPreserveAllTokens(s, '\n').
[[nodiscard]] std::vector<std::string> split_lines(const std::string& s);

}  // namespace geryon::listing
