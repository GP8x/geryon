#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/lang/language.hh"

namespace ghidra {
class SleighBase;
}

namespace geryon::lang {

struct Instruction {
  std::uint64_t address = 0;
  std::uint32_t length = 0;
  std::string mnemonic;
  std::string body;  ///< operands, as Sleigh prints them

  /// "mnemonic body", or just the mnemonic when there are no operands.
  [[nodiscard]] std::string text() const;
};

/// An address space a Sleigh language defines (libsla's AddrSpace).
struct SpaceInfo {
  enum class Kind { Constant, Processor, SpaceBase, Internal, Other };
  std::string name;  ///< "ram", "register", "unique", "const" …
  Kind kind = Kind::Processor;
  int index = 0;
  unsigned addr_size = 0;  ///< bytes in an address
  unsigned word_size = 1;  ///< bytes per addressable unit
  int delay = 0;           ///< Sleigh's delay; Ghidra treats a processor space with delay > 0 as RAM
  bool big_endian = false;
};

/// Context variable values applied on top of the .pspec defaults, e.g. {"TMode", 1}.
using ContextOverrides = std::map<std::string, std::uint32_t>;

/// A register as SleighLanguage.loadRegisters adds it, in symbol-table order: varnode
/// symbols in processor spaces, and context fields. Context bits count from the most
/// significant bit of their context variable, so a field's least significant bit is the
/// variable's width less its end bit, less one.
struct RegisterDef {
  std::string name;
  std::string space;
  std::uint64_t offset = 0;
  int size = 0;  ///< bytes
  int lsb = 0;
  int bit_length = 0;
  bool big_endian = false;
  bool context = false;
  bool follows_flow = true;
  /// A context field reached through attached variables: it lives at the address of the
  /// first context register added before it (RegisterBuilder.getProcessContextAddress).
  bool at_context_address = false;
};

/// One <set name= val=/> of a spec's <context_data>, over its range (the whole space when
/// first/last are absent).
struct ContextSetting {
  std::string name;
  std::string value;  ///< as written: decimal, or hex with 0x
  std::string space;
  std::optional<std::uint64_t> first, last;
  bool context = true;  ///< <context_set> (a context field) or <tracked_set> (a register)
};

/// A resolved Sleigh varnode (FixedHandle) by space name; `space` is empty for an invalid
/// handle. Dynamic handles name the space holding their offset.
struct SleighHandle {
  std::string space;
  std::uint64_t offset = 0;  ///< offset_offset
  int size = 0;
  std::string offset_space;  ///< non-empty: the pointer's space (a dynamic handle)
  int offset_size = 0;
};

/// One element of an operand's representation (SleighInstructionPrototype's
/// getOpRepresentationList before it turns handles into registers, scalars and addresses).
struct OperandElement {
  bool is_handle = false;
  char ch = 0;
  SleighHandle handle;
  bool fixable = true;  ///< FixedHandle.fixable, while printing
};

/// An instruction as Ghidra's Sleigh presents it: the mnemonic and the operands of its
/// mnemonic constructor, in print order, with the separators around them.
struct DecodedInstruction {
  int length = 0;
  std::uint64_t shape = 0;  ///< which constructors it came to, as a prototype's hash goes by
  std::string mnemonic;
  std::vector<std::vector<OperandElement>> operands;
  std::vector<SleighHandle> operand_handles;  ///< each operand's own handle (getFixedHandle)
  /// The INT_ADD inputs in each operand's own p-code (getPcode(opIndex): sub-table operands
  /// only), which tie a displacement to its base register.
  std::vector<std::vector<std::pair<SleighHandle, SleighHandle>>> operand_adds;
  /// The unique varnodes each operand's own p-code writes: offset and size.
  std::vector<std::vector<std::pair<std::uint64_t, int>>> operand_outputs;
  /// The INT_ADD and INT_SUB ops of each operand's own p-code, with where they put it.
  struct OperandSum {
    bool subtract = false;
    SleighHandle in[2], out;
  };
  std::vector<std::vector<OperandSum>> operand_sums;
  std::vector<std::optional<std::string>> separators;  ///< operands.size() + 1; none when empty
  /// SleighInstructionPrototype's flow type ("FALL_THROUGH", "UNCONDITIONAL_CALL" …), from
  /// the flows in the constructors' templates (before any flow override).
  std::string flow_type = "FALL_THROUGH";
  int delay_slot_bytes = 0;      ///< the delay slot directive's byte count
  bool cross_builds = false;     ///< flow depends on another instruction (crossbuild)
  /// The flows of the templates in order (SleighInstructionPrototype's FlowRecords), of the
  /// main section and of each named section: their flags and, for a crossbuild, the
  /// instruction it builds and that instruction's section to take the flows of.
  struct FlowRecord {
    int flags = 0;
    std::uint64_t cross_address = 0;
    int cross_section = -1;
    std::optional<std::uint64_t> target;  ///< where an explicit jump or call goes (getFlows)
    std::string target_space;             ///< the space it goes to (getHandleAddr); empty: the instruction's
  };
  std::vector<FlowRecord> flow_records;
  std::vector<std::vector<FlowRecord>> section_flow_records;
  /// The context changes it asks for, by word (ParserContext's commits): where they take effect
  /// and which bits they set.
  struct ContextCommit {
    std::uint64_t address = 0;
    int word = 0;
    std::uint32_t mask = 0, value = 0;
    bool flow = true;
  };
  std::vector<ContextCommit> commits;
};
/// The bits that identify an instruction, and those of its operands' values (Java's
/// SleighDebugLogger): each as long as the instruction, in byte order.
struct InstructionMasks {
  std::vector<std::uint8_t> instruction;
  std::vector<std::vector<std::uint8_t>> operands;  ///< in print order
  std::vector<std::uint8_t> pattern;                ///< just what picks the constructors
};

/// SleighInstructionPrototype.convertFlowFlags: a FlowType name for accumulated flow flags.
[[nodiscard]] std::string flow_type_name(int flags);
/// The crossbuild flow flag.
inline constexpr int kFlowCrossBuild = 0x80;

/// A p-code varnode by space name. A LOAD's or STORE's space operand has `space_ref` set and
/// names the space it selects.
struct PcodeVarnode {
  std::string space;
  std::uint64_t offset = 0;
  int size = 0;
  bool space_ref = false;
};

/// A p-code op's name ("INT_ADD"), by its number.
[[nodiscard]] std::string_view pcode_op_name(int code);

struct PcodeOpData {
  std::string_view opcode;  ///< "COPY", "INT_ADD" … (Ghidra's mnemonics)
  int code = 0;        ///< the opcode's number, as the decompiler reads it
  std::optional<PcodeVarnode> output;
  std::vector<PcodeVarnode> inputs;
};

/// Where a p-code snippet runs (InjectContext).
struct SnippetSite {
  std::string space;         ///< of the addresses
  std::uint64_t base = 0;    ///< inst_start
  std::uint64_t next = 0;    ///< inst_next
  std::uint64_t call = 0;    ///< inst_dest and inst_ref
  std::vector<PcodeVarnode> inputs, outputs;
};

/// A libsla Sleigh translator for one language. Not thread-safe: use one per thread.
/// An instruction's constructors as SLEIGH chose them (ConstructState): a constructor by its
/// table's symbol id and its id, and each operand's (no table: -1).
struct ConstructorNode {
  int table = -1;
  int constructor = -1;
  std::vector<ConstructorNode> operands;
  /// Where the constructor is written (Constructor.getSourceFile, getLineno): the .slaspec or
  /// .sinc as the compiler named it, and its line; its table's name ("instruction" at the root).
  std::string table_name, file;
  int line = 0;
};

class SleighDisassembler {
 public:
  ~SleighDisassembler();
  SleighDisassembler(const SleighDisassembler&) = delete;
  SleighDisassembler& operator=(const SleighDisassembler&) = delete;

  /// Loads the language's .sla and applies its .pspec context defaults, then `overrides`.
  [[nodiscard]] static Result<std::unique_ptr<SleighDisassembler>> open(
      const LanguageDescription& language, const ContextOverrides& overrides = {});

  /// Disassembles up to `max_instructions` sequentially from `bytes`, which are mapped at
  /// `address` in the default code space. Stops early at an undecodable instruction or
  /// when an instruction would extend past the end of `bytes`.
  [[nodiscard]] Result<std::vector<Instruction>> disassemble(std::span<const std::byte> bytes,
                                                             std::uint64_t address,
                                                             std::size_t max_instructions);

  /// Parses one instruction from `bytes` at `address` (in the default code space) under the
  /// given context register words, as Ghidra re-parses a stored prototype.
  [[nodiscard]] Result<DecodedInstruction> decode(std::span<const std::byte> bytes, std::uint64_t address,
                                                  std::span<const std::uint32_t> context, bool in_delay_slot);
  /// The constructors SLEIGH chooses for `bytes` at `address` under `context` (the assembler's
  /// check of what it encoded). An instruction it can't decode: Errc::Parse.
  [[nodiscard]] Result<ConstructorNode> constructor_tree(std::span<const std::byte> bytes, std::uint64_t address, std::span<const std::uint32_t> context);
  /// The instruction's masks, parsed as decode() parses it.
  [[nodiscard]] Result<InstructionMasks> masks(std::span<const std::byte> bytes, std::uint64_t address,
                                               std::span<const std::uint32_t> context);
  /// The instruction's raw p-code (pure Sleigh, no program overrides), parsed as decode()
  /// parses it; delay-slot instructions are read from the bytes that follow.
  /// `flow_override` is the listing's FlowOverride ordinal (NONE 0, BRANCH, CALL,
  /// CALL_RETURN, RETURN), applied as Java's PcodeEmit applies it. P-code that can't be made (no
  /// semantics, a delay slot that doesn't parse) is one UNIMPLEMENTED op, as getPcode gives it.
  [[nodiscard]] Result<std::vector<PcodeOpData>> pcode(std::span<const std::byte> bytes, std::uint64_t address,
                                                       std::span<const std::uint32_t> context, int flow_override = 0);
  /// Compiles a p-code snippet of a spec (PcodeInjectLibrary.parseInject): `operands` are its
  /// inputs and then outputs, `unique` where its temporaries start, left past them.
  [[nodiscard]] Result<int> compile_snippet(const std::string& body, std::span<const std::string> operands, std::uint64_t& unique) const;
  /// A compiled snippet's p-code at a site (InjectPayloadSleigh.inject).
  [[nodiscard]] Result<std::vector<PcodeOpData>> snippet_pcode(int snippet, const SnippetSite& site) const;
  /// The language's context fields, by their symbols' ids.
  [[nodiscard]] std::vector<std::string> context_fields() const;
  /// InjectPayloadSleigh.computeFallThru: unless the last op leaves.
  [[nodiscard]] bool snippet_falls_through(int snippet) const;
  /// The number of 32-bit context words the language's context register takes.
  [[nodiscard]] int context_words() const;
  /// Language.getInstructionAlignment: instructions start at multiples of this.
  [[nodiscard]] int instruction_alignment() const;
  /// SleighLanguage.getUniqueBase: the first unique offset after Sleigh's own temporaries.
  [[nodiscard]] std::uint64_t unique_base() const;
  /// The user-defined p-code ops' names, by CALLOTHER index.
  [[nodiscard]] std::vector<std::string> user_op_names() const;

  [[nodiscard]] const LanguageDescription& language() const { return language_; }
  /// libsla's decoding of the .sla, for the assembler's reading of the grammar. Read-only.
  [[nodiscard]] const ghidra::SleighBase& sleigh_base() const;
  /// The language's address spaces, by index.
  [[nodiscard]] std::vector<SpaceInfo> spaces() const;
  /// The default (code) space's name, e.g. "ram".
  [[nodiscard]] std::string default_space() const;
  /// SleighLanguage.numSections: whether it has named p-code sections (crossbuilds).
  [[nodiscard]] bool has_sections() const;
  /// The registers SleighLanguage builds from the .sla, before the .pspec renames them.
  [[nodiscard]] std::vector<RegisterDef> registers() const;
  /// This disassembler's own number, which no other in the process has or will have: what's kept
  /// of its compiled snippets is kept by it, since another has none of them.
  [[nodiscard]] std::uint64_t id() const { return id_; }

 private:
  struct Impl;
  SleighDisassembler(LanguageDescription language, std::unique_ptr<Impl> impl);

  LanguageDescription language_;
  std::unique_ptr<Impl> impl_;
  std::uint64_t id_ = 0;
};

/// A .pspec's <segmented_address space= type=/> ("real" or "protected"), when present.
struct SegmentedAddress {
  std::string space;
  std::string type;
};
[[nodiscard]] Result<std::optional<SegmentedAddress>> read_segmented_address(const std::filesystem::path& pspec);

/// What Geryon reads from a processor spec (.pspec) so far.
struct ProcessorSpecInfo {
  std::optional<SegmentedAddress> segmented;
  std::vector<std::pair<std::string, std::string>> renames;  ///< <register_data> name -> rename
  std::vector<std::pair<std::string, std::string>> aliases;  ///< <register_data> name -> alias
  std::vector<std::string> hidden;                           ///< <register_data hidden="true">, renamed
  std::string data_space;                                    ///< <data_space>: where data lives, when not the default space
  std::string program_counter;                               ///< <programcounter register=>
  std::vector<ContextSetting> context;                       ///< <context_data>, in order
  std::map<std::string, std::string> properties;             ///< <properties>: key -> value
  /// SleighLanguage.isVolatile's sets: <volatile> ranges and registers marked so, then
  /// <default_symbols> marked either way, which win over them.
  struct VolatileRange {
    std::string space;
    std::uint64_t first = 0, last = 0;
  };
  struct VolatileSymbol {
    std::string address;  ///< "space:offset", or "next" after the symbol before
    int size = 1;
    std::optional<bool> marked;  ///< its volatile attribute, if any
    bool entry = false;          ///< its entry attribute
    std::string type;            ///< its type attribute (ProcessorSymbolType)
    std::string name;
    std::optional<std::string> description;
  };
  /// A <default_memory_blocks> <memory_block> (MemoryBlockDefinition), as written.
  struct MemoryBlockSpec {
    std::string name;
    std::string start_address;
    std::string length;
    std::optional<std::string> initialized, overlay, mode, bit_mapped_address, byte_mapped_address;
  };
  std::vector<VolatileRange> volatile_ranges;
  std::vector<std::string> volatile_registers;
  std::vector<VolatileSymbol> default_symbols;
  std::vector<MemoryBlockSpec> default_memory_blocks;
  /// Why Ghidra stops reading the pspec where it does ("Failed to parse Sleigh Specification"),
  /// if it does: what comes after is left out here too.
  std::optional<std::string> parse_error;
};
[[nodiscard]] Result<ProcessorSpecInfo> read_processor_spec(const std::filesystem::path& pspec);

/// What Geryon reads from a compiler spec (.cspec) so far.
/// An XML element as written: its attributes in order and its child elements.
struct XmlNode {
  std::string name;
  std::vector<std::pair<std::string, std::string>> attributes;
  std::vector<XmlNode> children;
  std::string text;

  [[nodiscard]] const std::string* attr(std::string_view key) const {
    for (const auto& [k, v] : attributes) {
      if (k == key) return &v;
    }
    return nullptr;
  }
};

/// A spec file's root element.
[[nodiscard]] Result<XmlNode> read_xml(const std::filesystem::path& file);
[[nodiscard]] Result<XmlNode> parse_xml(const std::string& text);

struct CompilerSpecInfo {
  std::map<std::string, int> data_organization;  ///< e.g. "pointer_size" -> 4; absent: the default
  std::vector<ContextSetting> context;            ///< <context_data>, applied after the pspec's
  std::string stack_pointer;                      ///< <stackpointer register=>
  std::string stack_space;                        ///< <stackpointer space=>
  bool stack_grows_negative = true;               ///< <stackpointer growth=> (default negative)
  bool stack_reverse_justify = false;             ///< <stackpointer reversejustify=>
  /// The calling conventions, in order: <default_proto>, <prototype>, <modelalias> and
  /// <resolveprototype> elements as written.
  std::vector<XmlNode> prototypes;
  std::string eval_current;  ///< <eval_current_prototype name=>, for a function's own prototype
  std::vector<std::string> call_fixups;  ///< <callfixup name=>, in order (getCallFixupNames)
};
[[nodiscard]] Result<CompilerSpecInfo> read_compiler_spec(const std::filesystem::path& cspec);

/// The .sla format version this build's libsla reads (from the vendored sources).
[[nodiscard]] int sla_format_version();

/// The format version stored in a .sla file's header, or an error if it isn't a .sla file.
[[nodiscard]] Result<int> read_sla_format_version(const std::filesystem::path& sla_file);

}  // namespace geryon::lang
