#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/db/writer.hh"
#include "geryon/listing/format.hh"
#include "geryon/listing/layout.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/instructions.hh"

namespace geryon::program {
struct CodeUnit;
struct ColorRange;
class DataSettings;
class DataTypeManager;
class FunctionManager;
class InstructionReader;
class ProgramContext;
class ReferenceTable;
class GuidNames;
class Program;
class SymbolTable;
struct DefinedData;
struct SourceMapEntry;
struct Function;
struct Symbol;
}  // namespace geryon::program

namespace geryon::listing {

struct Context;
struct ViewState;

/// A program's listing as the CodeBrowser lays it out (ProgramBigListingModel): one layout
/// per code unit address, from the formats and field options.
class ListingModel {
 public:
  struct Config {
    Formats formats;
    Options options;
    const program::GuidNames* guids = nullptr;  ///< names for well-known GUIDs; none: unnamed
    /// Told how long each stage of open() took (for benchmarks); may be empty.
    std::function<void(std::string_view stage, double ms)> trace;
  };
  /// Reads what the listing shows (code units, symbols, references, functions, comments …).
  [[nodiscard]] static Result<std::unique_ptr<ListingModel>> open(const program::Program& program, Config config);
  /// The CodeBrowser's defaults for a program's Ghidra version.
  [[nodiscard]] static Config default_config(const program::Program& program);
  /// Another view of this listing: it shares everything read from the program, and
  /// the formats and options, so it costs next to nothing; what's open and closed is its own,
  /// starting from this one's.
  [[nodiscard]] std::unique_ptr<ListingModel> another_view() const;
  /// Works out the Stack Depth field's values for a function: the stack analysis isn't this
  /// library's to run, so whoever can gives it here. Without it the field stays empty.
  using StackDepths = std::function<std::map<program::Address, int>(const program::Function&)>;
  void set_stack_depths(StackDepths depths);
  /// The program's database changed by these records: updates what's read from them, for every
  /// view of the program. Nothing else may be reading the model meanwhile.
  void apply(const db::Changes& changes);
  /// A symbol stored at an address, for editing it.
  struct StoredSymbol {
    std::int64_t id = 0;
    std::string name;   ///< as stored
    std::string shown;  ///< as views show it
    bool primary = false;
    bool function = false;
    program::Provenance provenance = program::Provenance::Default;
  };
  [[nodiscard]] std::vector<StoredSymbol> symbols_at(program::Address a) const;
  /// The addresses in [first, last] that have symbols, in order.
  [[nodiscard]] std::vector<program::Address> symbol_addresses(program::Address first, program::Address last) const;
  /// The first address at or after `from` with a comments record (Listing's comment address
  /// iterator), offcut ones included.
  [[nodiscard]] std::optional<program::Address> next_comment(program::Address from) const;
  /// The comment of a kind (the Comments table's column) at an address.
  [[nodiscard]] std::optional<std::string> comment_at(program::Address a, int kind) const;
  /// A comment as Set Comments stores it at `a` (SetCommentsCmd: CommentUtils.fixupAnnotations
  /// and sanitize): annotations naming one symbol or a variable rewritten to their addresses.
  [[nodiscard]] std::string fixup_comment(std::string_view text, program::Address a) const;
  /// A line of a comment as the listing draws it: its runs, an annotation's with where it
  /// goes (`link`, `target`). For the decompiler's comments.
  [[nodiscard]] std::vector<Run> comment_runs(const std::string& line) const;
  /// Addresses with changes that aren't saved, for the change markers ("my changes").
  void mark_unsaved(program::Address a, int delta);
  void clear_unsaved();
  /// Whether a guess shows as its name with an indicator, and which names aren't guesses.
  void set_show_guesses(bool on);
  void set_plain_names(std::map<std::int64_t, std::string> names);
  [[nodiscard]] const std::map<program::Address, int>& unsaved() const;
  /// Changes each time `unsaved()` does, for what's drawn from it to be kept until then.
  [[nodiscard]] std::uint64_t unsaved_generation() const;

  ~ListingModel();
  ListingModel(const ListingModel&) = delete;
  ListingModel& operator=(const ListingModel&) = delete;

  /// Shows only these addresses in this view, each gap between them a divider; none
  /// shows all of memory again.
  void set_scope(const std::optional<program::AddressSet>& scope);
  /// The addresses this view shows alone, if it's scoped.
  [[nodiscard]] const program::AddressSet* scope() const;

  /// The lowest address in memory.
  [[nodiscard]] std::optional<program::Address> first() const;
  /// The start of the last code unit in memory.
  [[nodiscard]] std::optional<program::Address> last() const;
  /// getAddressAfter: the start of the next code unit.
  [[nodiscard]] std::optional<program::Address> after(program::Address a) const;
  /// getAddressBefore: the start of the code unit before the one holding `a`.
  [[nodiscard]] std::optional<program::Address> before(program::Address a) const;
  /// The start of the code unit holding `a`; none outside memory.
  [[nodiscard]] std::optional<program::Address> containing(program::Address a) const;
  /// SourceMapFieldHover's "path:line" for row `row` of the Source Map field of the code unit at
  /// `unit`. As SourceMapFieldFactory.getProgramLocation picks it, the row counts every entry over
  /// the code unit, those starting before it that the field may leave out too.
  [[nodiscard]] std::optional<std::string> source_map_hover(program::Address unit, std::size_t row) const;
  /// The source map as the listing has it: by base address, then key.
  [[nodiscard]] const std::vector<program::SourceMapEntry>& source_map() const;
  /// Where `a` is inside defined data, named as a path from its top-level item's label down its
  /// components, with what's left as an offset: "g_cfg.handlers[3].fn + 2"; none outside data.
  [[nodiscard]] std::optional<std::string> data_path_at(program::Address a) const;
  /// What the Address field's hover says of an address (Ghidra's Address Display hover and
  /// more): each fact a row, `value` what's copied. Kinds: imagebase (the offset from the image
  /// base, its default space only), block (the block and the offset in it), function (the
  /// function holding it and the offset from its entry), data (data_path_at), file (the imported
  /// file and its byte's offset there), source (each Source Map line over its code unit).
  struct AddressFact {
    std::string kind, label, value;
  };
  [[nodiscard]] std::vector<AddressFact> describe_address(program::Address a) const;
  /// What the bytes from `a` would be as code (Ghidra's Disassembled View): up to `count`
  /// instructions decoded in turn, laying nothing down, each its bytes and text; it stops at
  /// defined data or bytes that aren't an instruction, the last line saying which. `mode` sets a
  /// context field first ("TMode" = 1 for Thumb).
  struct DecodedLine {
    program::Address address;
    int length = 0;
    std::string bytes, text;
    bool stop = false;  ///< the reason it stops, not an instruction
  };
  [[nodiscard]] std::vector<DecodedLine> decode_preview(program::Address a, int count, const std::optional<std::pair<std::string, std::uint64_t>>& mode = std::nullopt);
  /// The instruction-set modes the language's context offers, by field and values with their
  /// names: ARM's TMode (ARM, Thumb), MIPS's ISA_MODE (MIPS, MIPS16/microMIPS), PowerPC's vle
  /// (Book E, VLE).
  struct IsaMode {
    std::string field;
    std::uint64_t value = 0;
    std::string name;
  };
  [[nodiscard]] std::vector<IsaMode> isa_modes() const;
  /// Following an external (NavigationUtils.getExternalLinkageAddresses): its linkage in
  /// this program, the pointers to it (DATA or EXTERNAL_REF references from pointer data) and the
  /// thunks of its function, each said as "pointer" or "thunk".
  struct Linkage {
    program::Address address;
    std::string kind;
  };
  [[nodiscard]] std::vector<Linkage> external_linkage(program::Address external) const;
  /// Where an external is in its library: the library's name and its linked program's path (none
  /// where it isn't linked), and the location's address there (as text) and name.
  struct ExternalTarget {
    std::string library;
    std::optional<std::string> program;
    std::optional<std::string> address;
    std::string name;
  };
  [[nodiscard]] std::optional<ExternalTarget> external_target(program::Address external) const;
  /// Follow Indirection's step: where the pointer data starting at `a` points (its primary
  /// reference's target, an EXTERNAL address too); none where `a` isn't one.
  [[nodiscard]] std::optional<program::Address> through_pointer(program::Address a) const;

  /// The last address of the code unit holding `a`: an undefined byte is its own.
  [[nodiscard]] program::Address unit_end(program::Address a) const;

  /// Memory as one sequence of byte indexes (Ghidra's AddressIndexMap), for scrolling: every
  /// block's addresses, in address order.
  [[nodiscard]] std::uint64_t index_size() const;
  [[nodiscard]] std::optional<std::uint64_t> index_of(program::Address a) const;
  [[nodiscard]] std::optional<program::Address> address_at(std::uint64_t index) const;
  /// Where text names: an address ("[space:]hex") or a symbol's name or full name; none
  /// when it names nothing in memory.
  [[nodiscard]] std::optional<program::Address> find(std::string_view text) const;
  /// Go To's address expressions (AddressEvaluator in hex mode): numbers in hex (0x
  /// allowed), symbols, block names and "space:offset" addresses, with + - * / % & | ^ << >> ~ and
  /// parentheses; an address plus or minus a number is an address, two addresses' difference a
  /// number, a number alone an address in the default space. And GoToQuery's file(n): every address
  /// showing that byte of the imported file. Empty, with why in `error`, where it doesn't make one.
  [[nodiscard]] std::vector<program::Address> evaluate(std::string_view text, std::string* error = nullptr) const;
  /// A branch for the flow arrows: a jump's reference from an instruction to code.
  struct Flow {
    program::Address from, to;
    bool conditional = false;
    bool computed = false;
  };
  /// The jumps from code units in [first, last] and into them from anywhere, each once.
  [[nodiscard]] std::vector<Flow> flows(program::Address first, program::Address last) const;
  /// A place Go to anything can go: a function, a label or a defined string.
  struct Place {
    enum class Kind : std::uint8_t { Function, Label, External, String };
    Kind kind = Kind::Label;
    std::string name;  ///< the symbol's full name, or the string's text
    program::Address address;
  };
  /// Every place, read once and kept (functions, then labels, then strings).
  [[nodiscard]] const std::vector<Place>& places() const;
  /// A name as the listing writes it: its templates' arguments left out or cut, as the listing's
  /// options for templated names say ("std::vector<>::push_back").
  [[nodiscard]] std::string simplified(const std::string& name) const;
  /// Next/previous navigation (Ghidra's Go To Next/Previous …): what to look for.
  enum class Seek : std::uint8_t {
    Function, Instruction, Data, Undefined, Label, Bookmark,
    // The other way (commands of their own, not Ghidra's Invert toggle): past the run of
    // instructions, defined data or undefined bytes at or after `from`, to the code unit after it
    // (before it, going back); the next code unit with no label; the next instruction in no
    // function.
    NotInstruction, NotData, NotUndefined, Unlabeled, OutsideFunction,
  };
  /// The next (or previous) place of a kind from `from`: a function's entry, the start of
  /// a run of instructions, data or undefined bytes, a label, a bookmark; or one of the inverse
  /// kinds.
  [[nodiscard]] std::optional<program::Address> seek(Seek what, program::Address from, bool forward) const;
  /// A bookmark for the marker margin: its type ("Note", "Analysis", "Error" …), category
  /// and comment.
  struct Mark {
    program::Address address;
    std::string type, category, comment;
  };
  /// The bookmarks on code units in [first, last].
  [[nodiscard]] std::vector<Mark> marks(program::Address first, program::Address last) const;
  /// What an overview bar shows for a stretch of memory (Ghidra's address-type overview).
  enum class AddressType : std::uint8_t { Function, Instruction, Data, Undefined, Uninitialized, External };
  /// The address index split into `buckets` equal stretches, each typed by what's in its
  /// middle.
  [[nodiscard]] std::vector<AddressType> overview(int buckets) const;
  /// Open data (closed by default, as DataOpenCloseManager): whether the composite at `data`
  /// (its own address, then its component path; none at the top level) shows its components;
  /// and opening or closing it. What shares an address shares one chain of open levels, so of
  /// a union's components one at a time stays open.
  [[nodiscard]] bool is_open(program::Address data, const std::vector<int>& path) const;
  void set_open(program::Address data, const std::vector<int>& path, bool open);
  /// openAllData over memory.
  void open_all_data();
  /// Function bodies (open by default): whether the function at `entry` shows its body;
  /// a closed one shows its header and "<Collapsed: name()>".
  [[nodiscard]] bool is_function_open(program::Address entry) const;
  void set_function_open(program::Address entry, bool open);
  /// Open All Functions and Close All Functions: every function so, and the default from then
  /// on (setAllFunctionsOpen).
  void set_all_functions_open(bool open);
  /// A function's variables (open by default).
  [[nodiscard]] bool are_variables_open(program::Address entry) const;
  void set_variables_open(program::Address entry, bool open);
  /// Every function's variables shown or hidden, and the default from then on
  /// (setAllFunctionVariablesOpen; listing.variables.shown).
  void set_all_variables_open(bool open);
  [[nodiscard]] bool all_variables_open() const;
  /// Expand All Data and Collapse All Data at a location (toggleDataRecursively): the defined data
  /// holding `a`, or its component at `path`, with each of its components at every depth. False
  /// if that data doesn't open.
  bool set_data_open_recursively(program::Address a, const std::vector<int>& path, bool open);
  /// The same over a selection: each defined data starting in it.
  void set_data_open_in(const program::AddressSet& within, bool open);
  /// Whether memory has a gap before `a`: it starts a stretch, and isn't the first.
  [[nodiscard]] bool is_gap(program::Address a) const;
  /// The layout at an address; none where no code unit starts. At a gap, a view asks for the
  /// divider's row above it.
  [[nodiscard]] std::optional<Layout> layout(program::Address a, bool gap = false);
  /// The layout of the code unit at `a` under other formats (a function graph's blocks'),
  /// built each time, not cached.
  [[nodiscard]] std::optional<Layout> layout_with(program::Address a, const Formats& formats);

  // Selections.
  /// Which flows a flow selection follows (FollowFlow's flow types); the rest always are.
  struct FlowFilter {
    bool computed_call = true, conditional_call = true, unconditional_call = true;
    bool computed_jump = true, conditional_jump = true, unconditional_jump = true;
    bool pointers = true;
    bool into_functions = true;  ///< a fall-through may run into another function
    bool data = true;            ///< data the flow reaches is part of it
    bool same_space = false;     ///< stays in the space it starts in
    /// What starts a function, where the model is behind (in an edit's step); the model's own
    /// functions if none.
    std::function<bool(program::Address)> is_function;
    /// The first stored symbol's address at or after an address, in its space and in memory
    /// (getNextSymbolAddress's lookup), where the model is behind; the model's own if none.
    std::function<std::optional<program::Address>(program::Address)> next_symbol;
  };
  /// FollowFlow.getFlowAddressSet and getFlowToAddressSet: the code `start` flows to, or
  /// that flows to it.
  [[nodiscard]] program::AddressSet flows_from(const program::AddressSet& start, const FlowFilter& filter);
  [[nodiscard]] program::AddressSet flows_to(const program::AddressSet& start, const FlowFilter& filter);
  /// Instruction.getFallThrough, of the instruction at `a`.
  [[nodiscard]] std::optional<program::Address> fall_through(program::Address a) const;
  /// Cursor Text Highlight's Scope Register Operand (ListingMiddleMouseHighlightProvider's
  /// followScope): from the instruction at `a`, those that see the register's value there, back
  /// to the writes that set it (`writes`) and on until it's written again.
  struct RegisterScope {
    program::AddressSet reads, writes;
  };
  [[nodiscard]] std::optional<RegisterScope> register_scope(program::Address a, std::string_view reg);
  /// Instruction.getFallFrom: the instruction that falls to the one at `a`.
  [[nodiscard]] std::optional<program::Address> fall_from(program::Address a) const;
  /// Every memory block's addresses.
  [[nodiscard]] program::AddressSet memory() const;
  /// The bodies of the functions overlapping `start`.
  [[nodiscard]] program::AddressSet function_bodies(const program::AddressSet& start) const;
  /// Select Forward Refs and Back Refs: what the code units starting in `start` refer to,
  /// and where the references to the addresses in `start` come from.
  [[nodiscard]] program::AddressSet forward_references(const program::AddressSet& start) const;
  [[nodiscard]] program::AddressSet back_references(const program::AddressSet& start) const;
  enum class UnitKind : std::uint8_t { Instructions, Data, Undefined };
  /// The instructions or defined data starting in `start`, whole, or the rest of `start`.
  [[nodiscard]] program::AddressSet units_of(const program::AddressSet& start, UnitKind kind) const;

  // What the layouts show; views lay changed places out again.
  /// Alt+P: an instruction's p-code shown though the PCode field is off.
  [[nodiscard]] bool is_pcode_shown(program::Address a) const;
  void set_pcode_shown(program::Address a, bool shown);
  /// A field option ("Pcode Field.Display Raw Pcode" …), as Options::set takes it.
  void set_option(std::string_view name, std::string value);
  /// A custom option's entry (Options::set_state); false where it has none.
  bool set_option_state(std::string_view name, std::string_view entry, std::string_view value);
  [[nodiscard]] const Formats& formats() const;
  /// The formats it opened with, whatever layout is in use since.
  [[nodiscard]] const Formats& default_formats() const;
  void set_formats(Formats formats);
  /// Turns a field on or off in every format that has it ("PCode" …).
  void set_field_enabled(std::string_view field, bool enabled);
  [[nodiscard]] bool field_enabled(std::string_view field) const;
  /// An instruction's raw p-code as the PCode field formats it: pure Sleigh, or
  /// with the listing's overrides; every op.
  [[nodiscard]] std::vector<Element> pcode(program::Address a, bool overrides, bool raw);
  /// What an instruction's references and fall-through override do to its p-code (PcodeEmit's
  /// checkOverrides and resolveFinalFallthrough). `fall` is how far on it falls by default.
  /// `reader` is the caller's, as this is called from the decompiler's threads.
  void override_pcode(program::InstructionReader& reader, const program::InstructionReader::Stored& instruction, std::vector<lang::PcodeOpData>& ops, int fall) const;
  /// The color the listing's been given here (ColorizingService), as Java's Color.getRGB.
  [[nodiscard]] std::optional<std::int32_t> background_color(program::Address a) const;
  /// Every range given a background color, in address order.
  [[nodiscard]] const std::vector<program::ColorRange>& color_ranges() const;
  /// Instruction.getFlowType at an address, if there's an instruction.
  [[nodiscard]] std::optional<std::string> flow_type_at(program::Address a) const;
  /// RefType's name, by value.
  [[nodiscard]] std::string ref_type_name(int type) const;
  /// What's defined at an address, if anything: an instruction or data.
  struct DefinedUnit {
    program::Address first, last;
    bool instruction = false;
  };
  [[nodiscard]] std::optional<DefinedUnit> defined_unit(program::Address a) const;
  /// A data item, or one of its components by its path from the top-level data starting at `top`
  /// (none for the item itself): Data and DataComponent as the settings take them.
  struct DataUnit {
    program::Address address;  ///< where it starts
    std::int64_t type = 0;     ///< 0: undefined
    int length = 0;
    /// getDataSettingsAddress: its own address, or that of the outermost array holding it.
    program::Address settings_address;
    /// The structure or union it's a component of (under typedefs) and its ordinal there; none at
    /// the top level or in an array.
    std::optional<std::int64_t> parent_composite;
    int ordinal = -1;
    /// Its component default settings' record key (an array element's its parent's); 0 for none.
    std::int64_t component_key = 0;
  };
  [[nodiscard]] std::optional<DataUnit> data_unit(program::Address top, const std::vector<int>& path) const;
  /// A scalar a data item holds (Data.getValue as a Scalar): an integer, undefinedN or enum of
  /// up to eight bytes, read in the program's byte order, signed as its type is (undefinedN and
  /// enums always). An enum of other than 1, 2, 4 or 8 bytes reads as 0, as EnumDataType does.
  struct DataScalar {
    program::Address address;  ///< the data item or the component
    int length = 0;
    std::int64_t value = 0;  ///< the scalar's signed or unsigned value, as Java's long
    int bits = 0;
    bool is_signed = false;
  };
  /// The scalars of a top-level data item, in address order: its own, or every leaf component's
  /// (ScalarSearchModel's walk), structures, unions, arrays and dynamic types alike; bitmap and
  /// icon resources aren't walked.
  [[nodiscard]] std::vector<DataScalar> data_scalars(const program::DefinedData& data) const;
  /// Data.getPrimitiveAt: the address of the innermost component of the defined data holding
  /// `a` (the first with a length; a union's none), or of the data itself; none outside data.
  [[nodiscard]] std::optional<program::Address> primitive_at(program::Address a) const;
  /// The same as the top-level data's start and the component's path from it (empty for the data
  /// itself), as a cursor there would have them.
  [[nodiscard]] std::optional<std::pair<program::Address, std::vector<int>>> primitive_path_at(program::Address a) const;
  /// A data item or component (data_unit's) as DefinedData: its address, type, length and where
  /// its settings are.
  [[nodiscard]] static program::DefinedData defined_data_of(const DataUnit& unit);
  /// What the data code unit a comment at `a` is kept on gives as an EOL comment when it has none
  /// of its own (DataComponent.getComment): its component definition's. Data asked at its start
  /// asks its component at offset 0, down to the deepest, and the deepest that has one answers;
  /// asked inside, only the primitive there.
  [[nodiscard]] std::optional<std::string> component_comment_at(program::Address a) const;
  /// CodeManager.getInstructionContaining(a, true): where the instruction whose bytes hold `a`
  /// starts, a length override or not.
  [[nodiscard]] std::optional<program::Address> instruction_over(program::Address a) const;
  /// The instructions and data that start in [first, last], in order.
  /// Every instruction and defined data item, by address (Listing's code units, defined ones).
  [[nodiscard]] const std::map<program::Address, program::CodeUnit>& code_units() const;
  [[nodiscard]] std::vector<DefinedUnit> defined_units(program::Address first, program::Address last) const;
  /// The defined data that starts last before `a` (the data record before it), leaving out what
  /// `going` says is being cleared, with the length DataDB.computeLength gives it once that's gone:
  /// its type's, cut short only by the next defined unit that stays.
  [[nodiscard]] std::optional<std::pair<program::Address, int>> data_before(program::Address a, const std::function<bool(const DefinedUnit&)>& going) const;
  /// The name of the data's type at `a`, if data starts there.
  [[nodiscard]] std::optional<std::string> data_type_at(program::Address a) const;
  /// As data_type_at, its path (DataType.getPathName).
  [[nodiscard]] std::optional<std::string> data_type_path_at(program::Address a) const;
  /// As data_type_at, its type's id.
  [[nodiscard]] std::optional<std::int64_t> data_type_id_at(program::Address a) const;
  [[nodiscard]] bool in_delay_slot(program::Address a);
  [[nodiscard]] bool has_delay_slots(program::Address a);
  /// What reads instructions, for what makes them.
  [[nodiscard]] program::InstructionReader& instruction_reader();
  /// The same to read from: the decompiler's readers share its tables.
  [[nodiscard]] const program::InstructionReader& instruction_reader() const;
  /// An instruction's scalars, by operand (Instruction.getOpObjects).
  struct ScalarOperand {
    int op = 0;
    std::int64_t value = 0;
    int bits = 0;
    bool is_signed = false;
  };
  [[nodiscard]] std::vector<ScalarOperand> scalar_operands(program::Address a) const;
  /// The instruction's ops themselves, and any ops as pcode() lays them out.
  [[nodiscard]] Result<std::vector<lang::PcodeOpData>> pcode_ops(program::Address a, bool overrides);
  [[nodiscard]] std::vector<Element> format_ops(std::span<const lang::PcodeOpData> ops, bool raw);
  /// The translator, and the instruction's length.
  [[nodiscard]] const lang::SleighDisassembler& sleigh() const;
  [[nodiscard]] int instruction_length(program::Address a) const;
  [[nodiscard]] const std::vector<std::string>& user_op_names() const;

  // The tables the listing read, for the panels. They live as long as the model.
  [[nodiscard]] const program::Program& program() const;
  [[nodiscard]] const program::SymbolTable& symbols() const;
  /// The program's provenance records, as they are now.
  [[nodiscard]] const program::ProvenanceRecords& provenance_records() const;
  [[nodiscard]] const program::FunctionManager& functions() const;
  [[nodiscard]] const program::DataTypeManager& types() const;
  [[nodiscard]] const program::DataSettings& data_settings() const;
  /// The names for well-known GUIDs the listing renders with (its Config's); none: unnamed.
  [[nodiscard]] const program::GuidNames* guids() const;
  [[nodiscard]] const program::ProgramContext& register_context() const;
  [[nodiscard]] const program::ReferenceTable& references() const;
  /// getFunctionAt, memory's and external's.
  [[nodiscard]] const program::Function* function_at(program::Address a) const;
  /// getPrimarySymbol's stored symbol (none where only a dynamic one is made up), and the name
  /// of a dynamic symbol at an address.
  [[nodiscard]] const program::Symbol* primary_symbol(program::Address a) const;
  [[nodiscard]] bool has_dynamic_symbol(program::Address a) const;
  [[nodiscard]] std::string dynamic_name(program::Address a) const;
  /// Data.getDefaultLabelPrefix of the data starting at `a` (DataTypeDisplayOptions.DEFAULT):
  /// "s_hello" for a string, "BYTE_ARRAY" for bytes; none where no data starts there.
  [[nodiscard]] std::optional<std::string> label_prefix(program::Address a) const;
  /// The defined data holding `a`, if any (getDefinedDataContaining).
  [[nodiscard]] const program::DefinedData* defined_data_containing(program::Address a) const;
  /// Whether any of the first 100 references to `a` writes it (getMutabilityOfAddress).
  [[nodiscard]] bool written_to(program::Address a) const;
  /// Where the primary call reference from `a` goes, if it has one.
  [[nodiscard]] std::optional<program::Address> primary_call(program::Address a) const;
  /// Memory from `a`, as far as it's initialized (Memory.getBytes), up to `size` bytes.
  [[nodiscard]] std::vector<std::uint8_t> bytes(program::Address a, int size) const;
  /// Every defined data item, in address order.
  [[nodiscard]] const std::map<program::Address, program::DefinedData>& defined_data() const;
  /// getFunctionContaining.
  [[nodiscard]] const program::Function* function_containing(program::Address a) const;
  /// FunctionManager.getReferencedFunction: the function at `a`, or that the data there points to.
  [[nodiscard]] const program::Function* referenced_function(program::Address a) const;
  /// Stored symbols by address, each in id order.
  [[nodiscard]] const std::map<program::Address, std::vector<const program::Symbol*>>& symbols_by_address() const;
  /// Data.getValue, of the pointer at `a`.
  [[nodiscard]] std::optional<program::Address> pointer_value(program::Address a) const;
  /// getFunctionThunkAddresses, not empty.
  [[nodiscard]] bool has_thunks(const program::Function& f) const;
  /// CallDepthChangeInfo.getStackDepthChange: the "StackDepthChange" property at `a`.
  [[nodiscard]] std::optional<std::int64_t> stack_depth_change(program::Address a) const;
  /// Listing.getInstructionAfter.
  [[nodiscard]] std::optional<program::Address> next_instruction(program::Address a) const;
  /// isExternalEntryPoint.
  [[nodiscard]] bool is_entry_point(program::Address a) const;
  /// Function.getPrototypeString(false, false), e.g. "int main(int argc, char * * argv)".
  [[nodiscard]] std::string signature(const program::Function& f) const;
  /// The functions' bodies' sizes in bytes (getBody().getNumAddresses()).
  [[nodiscard]] static std::uint64_t body_size(const program::Function& f);
  /// The external entry points (the Exports), in address order.
  [[nodiscard]] std::vector<program::Address> entry_points() const;
  /// getReferenceCountTo (entry points included).
  [[nodiscard]] int reference_count(program::Address a) const;
  /// A reference to or from a code unit, for the References panel.
  struct Xref {
    program::Address from, to;  ///< `from` is invalid for an entry point
    std::string type;           ///< the RefType's name: "UNCONDITIONAL_CALL", "READ" …
    int op = -1;                ///< the operand index; -1 the mnemonic
    bool primary = false;
    bool offcut = false;  ///< to an address inside the code unit, not its start
  };
  /// The references to the code unit holding `a` (its start first, then offcut ones, as the
  /// XRef field lists them) and from it, by operand.
  [[nodiscard]] std::vector<Xref> references_to(program::Address a) const;
  [[nodiscard]] std::vector<Xref> references_from(program::Address a) const;
  /// Whether an instruction starts at `a`.
  [[nodiscard]] bool is_instruction(program::Address a) const;
  /// Whether `a` is in defined data.
  [[nodiscard]] bool is_data(program::Address a) const;
  /// The code unit at `a` on one line as the listing shows it: its mnemonic and operands,
  /// whether the layout in use shows them or not.
  [[nodiscard]] std::string code_unit_text(program::Address a);
  /// A field's text at `a` in the default formats (the first of that name), e.g. "Operands"
  /// or "Label", so panels read the same whatever layout is in use; empty when it has none.
  [[nodiscard]] std::string field_text(program::Address a, std::string_view field);

 private:
  ListingModel();
  [[nodiscard]] std::optional<Layout> build(const ViewState& view, program::Address a, const Formats& formats, bool gap);
  /// getAddressAfter without skipping closed functions.
  [[nodiscard]] std::optional<program::Address> step_after(program::Address a) const;
  /// getAddressBefore, addresses with nothing to show included.
  [[nodiscard]] std::optional<program::Address> step_before(program::Address a) const;
  std::shared_ptr<Context> ctx_;
  std::unique_ptr<ViewState> view_;
};

}  // namespace geryon::listing
