#pragma once

// The CodeView symbol records (pdbreader.symbol) and SymbolParser. Each of Java's abstract record
// families is a struct here, keeping the concrete class's PDB_ID; concrete classes with fields of
// their own are their own structs, or share one where their shapes match. emit is Java's: what
// toString shows. A RegisterName is named when shown, by the PDB's target processor then (the DBI
// header sets it, and the COMPILE symbols as they're parsed, the first that isn't Unknown winning).

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "geryon/formats/pdb/msf.hh"
#include "geryon/formats/pdb/processor.hh"
#include "geryon/formats/pdb/types.hh"

namespace geryon::formats::pdb {

class Pdb;

/// LanguageName.fromValue(v).toString(): "???" for any value it doesn't know.
[[nodiscard]] const char* language_label(int value);

/// RegisterName: a register number, named by the PDB's target processor when shown.
struct RegisterName {
  const Pdb* pdb = nullptr;
  int number = 0;
  [[nodiscard]] bool none() const { return number == 0; }  ///< isRegNone
  [[nodiscard]] std::string str() const;
};

/// ProcedureFlags: CV_PROCFLAGS, one byte.
struct ProcedureFlags {
  int flags = 0;
  static ProcedureFlags parse(PdbByteReader& r) { return {r.unsigned_byte()}; }
  [[nodiscard]] bool frame_pointer_present() const { return (flags & 0x01) != 0; }
  [[nodiscard]] bool interrupt_return() const { return (flags & 0x02) != 0; }
  [[nodiscard]] bool far_return() const { return (flags & 0x04) != 0; }
  [[nodiscard]] bool does_not_return() const { return (flags & 0x08) != 0; }
  [[nodiscard]] bool label_not_reached() const { return (flags & 0x10) != 0; }
  [[nodiscard]] bool custom_calling_convention() const { return (flags & 0x20) != 0; }
  [[nodiscard]] bool no_inline() const { return (flags & 0x40) != 0; }
  [[nodiscard]] bool optimized_debug_info() const { return (flags & 0x80) != 0; }
  [[nodiscard]] bool function_indication() const { return (flags & 0xff) != 0; }
  [[nodiscard]] std::string str() const;
};

/// LocalVariableFlags: CV_LVARFLAGS.
struct LocalVariableFlags {
  int flags = 0;
  bool parameter = false, address_taken = false, compiler_generated = false, aggregate_whole = false, aggregated_part = false;
  bool aliased = false, alias = false, return_value = false, optimized_out = false, enregistered_global = false, enregistered_static = false;
  static LocalVariableFlags parse(PdbByteReader& r);
  /// emit: "Param: " or "Local: " inserted at the front, the flags that are set appended.
  void emit(std::string& out) const;
};

/// LocalVariableAttributes: an address and the flags.
struct LocalVariableAttributes {
  std::int64_t offset = 0;
  int segment = 0;
  LocalVariableFlags flags;
  static LocalVariableAttributes parse(PdbByteReader& r);
  void emit(std::string& out) const;
};

/// RangeAttribute: CV_RANGEATTR.
struct RangeAttribute {
  int attributes = 0;
  [[nodiscard]] bool may_be_unavailable() const { return (attributes & 1) != 0; }
  [[nodiscard]] std::string str() const { return may_be_unavailable() ? "Attributes: MayAvailable" : "Attributes: "; }
};

/// AddressRange: CV_LVAR_ADDR_RANGE.
struct AddressRange {
  std::int64_t start_offset = 0;
  int section_start = 0;
  int length = 0;
  [[nodiscard]] std::string str() const;
};

/// AddressGap: CV_LVAR_ADDR_GAP.
struct AddressGap {
  int gap_start_offset = 0;
  int length = 0;
  [[nodiscard]] std::string str() const;
};

/// InstructionAnnotation: one binary annotation of an inline site.
struct InstructionAnnotation {
  enum class Opcode : int {
    Invalid, CodeOffset, ChangeCodeOffsetBase, ChangeCodeOffset, ChangeCodeLength, ChangeFile, ChangeLineOffset, ChangeLineEndDelta,
    ChangeRangeKind, ChangeColumnStart, ChangeColumnEndDelta, ChangeCodeOffsetAndLineOffset, ChangeCodeLengthAndCodeOffset, ChangeColumnEnd
  };
  Opcode opcode = Opcode::Invalid;
  std::int64_t parameter1 = 0, parameter2 = 0;
  /// An Invalid opcode aligns the reader to 4 and has no operands.
  static InstructionAnnotation parse(PdbByteReader& r);
  /// decompressData: one, two or four bytes; INT32_MIN for a lead byte of 0xe0 or more.
  static std::int32_t decompress(PdbByteReader& r);
  /// decodeSignedInt32: the low bit the sign.
  static std::int32_t decode_signed(std::int32_t v) { return (v & 1) != 0 ? -(v >> 1) : v >> 1; }
  [[nodiscard]] std::string str() const;
};

/// AbstractMsSymbol.
struct MsSymbol {
  explicit MsSymbol(int id) : pdb_id(id) {}
  virtual ~MsSymbol() = default;
  MsSymbol(const MsSymbol&) = delete;
  MsSymbol& operator=(const MsSymbol&) = delete;

  const Pdb* pdb = nullptr;
  int pdb_id = 0;  ///< the concrete class's PDB_ID (UnknownMsSymbol's: the record's)

  /// getClass().getSimpleName().
  [[nodiscard]] virtual std::string class_name() const;
  /// getSymbolTypeName: "GPROC32", "UDT", ...
  [[nodiscard]] virtual std::string type_name() const;
  /// emit: Java's default is "NotImplemented(<class>)".
  virtual void emit(std::string& out) const;
  /// toString: emit into an empty text.
  [[nodiscard]] std::string str() const;
  /// pdb.getTypeRecord(n): a PdbRuntimeError as Java's escapes.
  [[nodiscard]] MsTypePtr lookup(const RecordNumber& n) const;
};
using MsSymbolPtr = std::shared_ptr<const MsSymbol>;

/// BadMsSymbol: what a record that couldn't be parsed becomes.
struct BadSymbol : MsSymbol {
  explicit BadSymbol(int id) : MsSymbol(0xff01), bad_id(id) {}
  int bad_id = 0;
  void emit(std::string& out) const override;
};

/// UnknownMsSymbol (a PDB_ID SymbolParser has no class for) and UnknownX1166MsSymbol: the bytes.
struct UnknownSymbol : MsSymbol {
  UnknownSymbol(int id, bool unknown_id) : MsSymbol(id), unknown(unknown_id) {}
  bool unknown;
  std::vector<std::uint8_t> data;
  [[nodiscard]] std::string class_name() const override;
  [[nodiscard]] std::string type_name() const override;
  void emit(std::string& out) const override;
};

/// The records with nothing but their length: END, SKIP, ALIGN, CVRESERVE, ENDARG, RESERVED1-4,
/// INLINESITE_END, PROC_ID_END, and the 2005 DEFRANGEs (their bytes' count).
struct PlainSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  int length = 0;
  void emit(std::string& out) const override;
};

/// DataSymbolInternals: a data symbol's type (or token), address and name.
struct DataSymbolInternals {
  RecordNumber type_record;
  std::int64_t offset = 0;
  int segment = 0;
  std::string name;
  bool emit_token = false;
};

/// AbstractDataMsSymbol: LDATA, GDATA, LMANDATA, GMANDATA in their 16, 32_16, ST and 32 forms.
struct DataSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  DataSymbolInternals internals;
  [[nodiscard]] bool global() const;   ///< GDATA or GMANDATA (AbstractGlobalDataMsSymbol or AbstractGlobalManagedDataMsSymbol)
  [[nodiscard]] bool managed() const;  ///< AbstractManagedDataMsSymbol
  void emit(std::string& out) const override;
};

/// AbstractPublicMsSymbol.
struct PublicSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t offset = 0;
  int segment = 0;
  std::string name;
};

/// AbstractPublic16Or3216MsSymbol: PUBSYM16 and PUBSYM32_16, read as DataSymbolInternals.
struct Public16Symbol : PublicSymbol {
  using PublicSymbol::PublicSymbol;
  RecordNumber type_record;
  void emit(std::string& out) const override;
};

/// AbstractPublic32MsSymbol: PUBSYM32 and PUBSYM32_ST (PublicSymbolInternals32).
struct Public32Symbol : PublicSymbol {
  using PublicSymbol::PublicSymbol;
  std::int64_t flags = 0;
  bool code = false, function = false, managed = false, msil = false;
  void emit(std::string& out) const override;
};

/// AbstractProcedureStartMsSymbol (ProcedureStartSymbolInternals): LPROC and GPROC in their
/// forms, the _ID ones and the DPC ones.
struct ProcedureStartSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t parent_pointer = 0, end_pointer = 0, next_pointer = 0, procedure_length = 0, debug_start_offset = 0, debug_end_offset = 0;
  RecordNumber type_record;
  std::int64_t offset = 0;
  int segment = 0;
  ProcedureFlags flags;
  std::string name;
  [[nodiscard]] bool global() const;  ///< AbstractGlobalProcedureStartMsSymbol or a GPROC32_ID
  /// getSpecialTypeString: "Type", or "ID" for the _ID records.
  [[nodiscard]] const char* special_type_string() const;
  void emit(std::string& out) const override;
};

/// AbstractProcedureStartMipsMsSymbol (ProcedureStartMipsSymbolInternals).
struct ProcedureStartMipsSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t parent_pointer = 0, end_pointer = 0, next_pointer = 0, procedure_length = 0, debug_start_offset = 0, debug_end_offset = 0;
  std::int64_t integer_register_save_mask = 0, floating_point_register_save_mask = 0;
  std::int64_t integer_register_save_offset = 0, floating_point_register_save_offset = 0;
  RecordNumber type_record;
  std::int64_t offset = 0;
  int segment = 0;
  RegisterName return_register, frame_pointer_register;
  std::string name;
  [[nodiscard]] const char* special_type_string() const;
  void emit(std::string& out) const override;
};

/// AbstractProcedureStartIa64MsSymbol.
struct ProcedureStartIa64Symbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t parent_pointer = 0, end_pointer = 0, next_pointer = 0, procedure_length = 0, debug_start_offset = 0, debug_end_offset = 0;
  RecordNumber type_record;
  std::int64_t offset = 0;
  int segment = 0;
  RegisterName return_register;
  ProcedureFlags flags;
  std::string name;
  [[nodiscard]] const char* special_type_string() const;
  void emit(std::string& out) const override;
};

/// AbstractManagedProcedureMsSymbol: GMANPROC and LMANPROC.
struct ManagedProcedureSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t parent_pointer = 0, end_pointer = 0, next_pointer = 0, procedure_length = 0, debug_start_offset = 0, debug_end_offset = 0;
  std::int64_t token = 0;
  std::int64_t offset = 0;
  int segment = 0;
  ProcedureFlags flags;
  RegisterName return_register;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractThunkMsSymbol.
struct ThunkSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  enum class Ordinal : int { NoType, Adjustor, VCall, PCode, Load, TrampolineIncremental, TrampolineBranchIsland };
  std::int64_t parent_pointer = 0, end_pointer = 0, next_pointer = 0;
  std::int64_t offset = 0;
  int segment = 0;
  int length = 0;
  Ordinal ordinal = Ordinal::NoType;
  std::string name;
  int variant = 0;
  std::string variant_string;
  void emit(std::string& out) const override;
};

/// AbstractBlockMsSymbol.
struct BlockSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t parent_pointer = 0, end_pointer = 0, length = 0, offset = 0;
  int segment = 0;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractWithMsSymbol.
struct WithSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t parent_pointer = 0, end_pointer = 0, length = 0, offset = 0;
  int segment = 0;
  std::string expression;
  void emit(std::string& out) const override;
};

/// AbstractLabelMsSymbol.
struct LabelSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t offset = 0;
  int segment = 0;
  ProcedureFlags flags;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractThreadStorageMsSymbol (ThreadStorageSymbolInternals): LTHREAD and GTHREAD.
struct ThreadStorageSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber type_record;
  std::int64_t offset = 0;
  int segment = 0;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractReferenceMsSymbol: PROCREF, DATAREF, LPROCREF (and _ST), ANNOTATIONREF, TOKENREF.
/// The _ST ones (ReferenceSymbolInternalsSt) have no name.
struct ReferenceSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t sum_name = 0;
  std::int64_t offset_actual_symbol = 0;  ///< in $$Symbols
  int module_index = 0;
  std::optional<std::string> name;  ///< ReferenceSymbolInternals2's
  void emit(std::string& out) const override;
};

/// AbstractUserDefinedTypeMsSymbol: UDT and COBOLUDT in their forms.
struct UserDefinedTypeSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber type_record;
  std::string name;
  [[nodiscard]] bool cobol() const;  ///< AbstractCobolUserDefinedTypeMsSymbol
  void emit(std::string& out) const override;
};

/// AbstractConstantMsSymbol.
struct ConstantSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber type_record;
  Numeric value;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractBasePointerRelativeMsSymbol.
struct BasePointerRelativeSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t offset = 0;
  RecordNumber type_record;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractRegisterRelativeAddressMsSymbol.
struct RegisterRelativeSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t offset = 0;
  RecordNumber type_record;
  RegisterName register_name;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractRegisterMsSymbol: REGISTER and REGISTER_ST; REGISTER_16 has a pair (high byte first).
struct RegisterSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber type_record;
  RegisterName register_name, register2;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractManyRegisterVariableMsSymbol (a byte's count of byte registers) and
/// AbstractManyRegisterVariable2MsSymbol (shorts).
struct ManyRegisterVariableSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber type_record;
  int count = 0;
  std::vector<RegisterName> registers;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractObjectNameMsSymbol.
struct ObjectNameSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t signature = 0;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractUsingNamespaceMsSymbol.
struct UsingNamespaceSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractVirtualFunctionTableMsSymbol.
struct VirtualFunctionTableSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber root_type, path_type;
  std::int64_t offset = 0;
  int segment = 0;
  void emit(std::string& out) const override;
};

/// AbstractChangeExecutionModelMsSymbol.
struct ChangeExecutionModelSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t offset = 0;
  int segment = 0;
  int model_value = 0;
  int model = 0xff;  ///< Model's value: 0xff (UNKNOWN) for one it doesn't know
  std::int64_t offset_pcode_function_table = 0, offset_segment_pcode_information = 0;
  int subtype = 0, flag = 0;
  std::int64_t offset_function_table = 0;
  int segment_function_table = 0;
  void emit(std::string& out) const override;
};

/// AbstractCompile2MsSymbol: COMPILE2 and COMPILE2_ST.
struct Compile2Symbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t flags = 0;
  int language = 0;
  bool edit_and_continue = false, no_debug_info = false, ltcg = false, bzalign = false, managed = false, gs = false, hotpatch = false;
  bool cvtcil = false, msil_module = false;
  Processor processor = Processor::Unknown;
  int front_major = 0, front_minor = 0, front_build = 0, back_major = 0, back_minor = 0, back_build = 0;
  std::string version;
  std::vector<std::string> strings;
  void emit(std::string& out) const override;
};

/// Compile3MsSymbol.
struct Compile3Symbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t flags = 0;
  int language = 0;
  bool edit_and_continue = false, no_debug_info = false, ltcg = false, bzalign = false, managed = false, gs = false, hotpatch = false;
  bool cvtcil = false, msil_module = false, sdl = false, pgo = false, exp_module = false;
  Processor processor = Processor::Unknown;
  int front_major = 0, front_minor = 0, front_build = 0, front_qfe = 0, back_major = 0, back_minor = 0, back_build = 0, back_qfe = 0;
  std::string version;
  void emit(std::string& out) const override;
};

/// CompileFlagsMsSymbol (COMPILE).
struct CompileFlagsSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  Processor processor = Processor::Unknown;
  int language = 0;  ///< from a signed byte
  bool pcode_present = false, compiled_32bit = false;
  int floating_precision = 0, float_package = 0, ambient_data = 0, ambient_code = 0;
  std::string version;
  void emit(std::string& out) const override;
};

/// AbstractFunctionListMsSymbol: CALLEES and CALLERS.
struct FunctionListSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int32_t count = 0;
  std::vector<RecordNumber> functions;
  std::vector<std::int32_t> invocation_counts;
  void emit(std::string& out) const override;
};

/// AbstractLocalIntermediateLanguageSymbol: LOCALSLOT and PARAMSLOT.
struct IntermediateLanguageSlotSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t slot_index = 0;
  RecordNumber type_record;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractLocalOrParameterRelativeToVirtualFramePointerMsSymbol: MANFRAMEREL, ATTR_MANFRAMEREL.
struct FramePointerRelativeSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t offset = 0;  ///< a signed int
  RecordNumber type_record;
  LocalVariableAttributes attributes;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractLocalOrParameterStoredInRegisterMsSymbol: MANREGISTER, ATTR_REGISTER.
struct LocalRegisterSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber type_record;
  LocalVariableAttributes attributes;
  RegisterName register_name;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractManagedLocalOrParameterRelativeToAlternateFramePointerMsSymbol: MANREGREL, ATTR_REGREL.
struct ManagedRegisterRelativeSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t offset = 0;
  RecordNumber type_record;
  RegisterName register_name;
  LocalVariableAttributes attributes;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractManagedLocalOrParameterStoredInManyRegisterMsSymbol: MANMANYREG(2), ATTR_MANYREG.
struct ManagedManyRegisterSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber type_record;
  LocalVariableAttributes attributes;
  std::vector<RegisterName> registers;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractManagedSymbolWithSlotIndexFieldMsSymbol: MANSLOT.
struct ManagedSlotSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t slot_index = 0;
  RecordNumber type_record;
  LocalVariableAttributes attributes;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractLocalSymbolInOptimizedCodeMsSymbol: LOCAL and LOCAL_2005.
struct LocalSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber type_record;
  LocalVariableFlags flags;
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractDataHighLevelShaderLanguageMsSymbol: the HLSL data records, with
/// DataHighLevelShaderLanguageSymbolInternals32 or its Extended form.
struct DataHlslSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  bool extended = false;
  RecordNumber type_record;
  int register_type = -1;  ///< HLSLRegisterType's value, -1 (INVALID_REG) for one it doesn't know
  std::int64_t data_offset = 0;
  std::int64_t data_slot = 0, texture_slot_start = 0, sampler_slot_start = 0, uav_slot_start = 0;  ///< the 32 form's
  std::int64_t register_index = 0, bind_space = 0, bind_slot = 0;                                   ///< the extended form's
  std::string name;
  void emit(std::string& out) const override;
};

/// AbstractDefinedSingleAddressRangeMsSymbol's records: DEFRANGE, DEFRANGE_SUBFIELD,
/// DEFRANGE_REGISTER, DEFRANGE_FRAMEPOINTER_REL(_FULL_SCOPE), DEFRANGE_SUBFIELD_REGISTER,
/// DEFRANGE_REGISTER_REL, and AbstractRegisterDimensionalityDARMsSymbol's (DEFRANGE_HLSL,
/// DEFRANGE_DPC_PTR_TAG). Each reads the fields its class has.
struct DefinedRangeSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  AddressRange range;
  std::vector<AddressGap> gaps;
  std::int64_t program = 0;               ///< DEFRANGE's (an int), DEFRANGE_SUBFIELD's
  std::int64_t offset_in_parent = 0;      ///< the subfield ones', DEFRANGE_REGISTER_REL's
  std::int64_t frame_offset = 0;          ///< the FRAMEPOINTER_REL ones'
  std::int32_t base_register_offset = 0;  ///< DEFRANGE_REGISTER_REL's
  RegisterName register_name;
  RangeAttribute attribute;
  bool spilled_udt_member = false;
  // AbstractRegisterDimensionalityDARMsSymbol's.
  int register_indices = 0;
  int memory_space = -1;  ///< MemorySpace's value, -1 for INVALID
  int dimensional_offset_in_parent = 0, size_in_parent = 0;
  std::vector<std::int32_t> dimensional_offsets;
  void emit(std::string& out) const override;
};

/// AnnotationMsSymbol.
struct AnnotationSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t offset = 0;
  int segment = 0;
  std::vector<std::string> annotations;
  void emit(std::string& out) const override;
};

/// ArmSwitchTableMsSymbol.
struct ArmSwitchTableSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t base_offset = 0;
  int base_section = 0;
  int switch_type = -1;  ///< EntryType's value, -1 for UNKNOWN
  std::int64_t branch_offset = 0, table_offset = 0;
  int branch_section = 0, table_section = 0;
  std::int64_t entry_count = 0;
  void emit(std::string& out) const override;
};

/// BuildInformationMsSymbol, and IndexForTypeReferencedByNameFromMetadataMsSymbol (MANTYPEREF):
/// one record number.
struct RecordReferenceSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber record;
  void emit(std::string& out) const override;
};

/// DeferredProcedureCallPointerTagToSymbolRecordMapMsSymbol.
struct DpcTagMapSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::vector<std::pair<std::int64_t, std::int64_t>> entries;  ///< tag value, symbol record offset
  void emit(std::string& out) const override;
};

/// DiscardedByLinkMsSymbol: the records it holds, parsed.
struct DiscardedByLinkSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  int discarded_value = 0;
  std::int64_t file_id = 0, first_line = 0;
  std::vector<MsSymbolPtr> symbols;
  void emit(std::string& out) const override;
};

/// EntryThisMsSymbol.
struct EntryThisSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  int this_symbol = 0;
  int bytes_remaining = 0;
  void emit(std::string& out) const override;
};

/// EnvironmentBlockMsSymbol.
struct EnvironmentBlockSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  int flags = 0;
  std::vector<std::string> strings;
  void emit(std::string& out) const override;
};

/// ExportMsSymbol.
struct ExportSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  int ordinal = 0;
  bool constant = false, data = false, is_private = false, no_name = false, ordinal_explicit = false, forwarder = false;
  std::string name;
  void emit(std::string& out) const override;
};

/// ExtraFrameAndProcedureInformationMsSymbol (FRAMEPROCSYM).
struct FrameProcedureSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t frame_length = 0, padding_length = 0, padding_offset = 0, callee_save_length = 0, exception_handler_offset = 0;
  int exception_handler_section = 0;
  std::int64_t flags = 0;
  RegisterName local_base_pointer, parameter_pointer;
  [[nodiscard]] bool flag(int bit) const { return ((flags >> bit) & 1) != 0; }
  void emit(std::string& out) const override;
};

/// FileStaticMsSymbol.
struct FileStaticSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber type_record;
  std::int32_t module_filename_index = 0;
  LocalVariableFlags flags;
  std::string name;
  void emit(std::string& out) const override;
};

/// FrameSecurityCookieMsSymbol.
struct FrameCookieSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t offset = 0;
  RegisterName register_name;
  int cookie_type = -1;  ///< CookieType's value, -1 for INVALID
  int flags = 0;
  void emit(std::string& out) const override;
};

/// HeapAllocationSiteMsSymbol.
struct HeapAllocationSiteSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t offset = 0;
  int section = 0;
  int instruction_length = 0;
  RecordNumber type_record;
  void emit(std::string& out) const override;
};

/// IndirectCallSiteInfoMsSymbol.
struct CallSiteInfoSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t offset = 0;
  int section = 0;
  int padding = 0;
  RecordNumber type_record;
  void emit(std::string& out) const override;
};

/// InlinedFunctionCallsiteMsSymbol and InlinedFunctionCallsiteExtendedMsSymbol (the PGO count):
/// the annotations other than Invalid ones.
struct InlineSiteSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t parent_pointer = 0, end_pointer = 0;
  RecordNumber inlinee;  ///< an ITEM
  std::int64_t invocations = 0;
  std::vector<InstructionAnnotation> annotations;
  void emit(std::string& out) const override;
};

/// LocalDeferredProcedureCallGroupSharedMsSymbol.
struct DpcGroupSharedSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber type_record;
  LocalVariableFlags flags;
  int data_slot = 0, data_offset = 0;
  std::string name;
  void emit(std::string& out) const override;
};

/// MapToMiniPdbMsSymbol.
struct MapToMiniPdbSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::string from_name, to_name;
  void emit(std::string& out) const override;
};

/// MiniPdbReferenceMsSymbol: only the UDT form parses (Java reads the others' COFF section as a
/// long from four bytes, a PdbException, so they're BadMsSymbols).
struct MiniPdbReferenceSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  RecordNumber type_record;
  int module_index = 0;
  bool local = false, data = false, udt = false, label = false, constant = false;
  std::string name;
  void emit(std::string& out) const override;
};

/// ModuleTypeReferenceMsSymbol.
struct ModuleTypeReferenceSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  bool no_type_ref = false, references_z7_pch = false, contains_z7_pch = false, contains_z7 = false, contains_zi = false, references_other_module = false;
  int type_stream = -1, id_stream = -1, pch_module = -1, sharing_module = -1;
  void emit(std::string& out) const override;
};

/// OemDefinedMsSymbol.
struct OemDefinedSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  PdbByteReader::Guid oem_id;
  RecordNumber type_record;
  std::vector<std::int64_t> user_data;
  void emit(std::string& out) const override;
};

/// PeCoffGroupMsSymbol.
struct CoffGroupSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int32_t length = 0, characteristics = 0;
  std::int64_t offset = 0;
  int segment = 0;
  std::string name;
  void emit(std::string& out) const override;
};

/// PeCoffSectionMsSymbol.
struct CoffSectionSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  int section = 0, align = 0, reserved = 0;
  std::int32_t rva = 0, length = 0, characteristics = 0;
  std::string name;
  void emit(std::string& out) const override;
};

/// ProfileGuidedOptimizationDataMsSymbol.
struct PogoInfoSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t invocations = 0, dynamic_instructions = 0, static_instructions = 0, live_instructions = 0;
  void emit(std::string& out) const override;
};

/// ReturnDescriptionMsSymbol.
struct ReturnDescriptionSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  bool varargs_right_to_left = false, returnee_cleans_stack = false;
  int style = -1;  ///< Style's value, -1 for UNKNOWN
  int bytes_remaining = 0;
  void emit(std::string& out) const override;
};

/// SeparatedCodeFromCompilerSupportMsSymbol (SEPCODE).
struct SeparatedCodeSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t parent_pointer = 0, end_pointer = 0, length = 0;
  bool lexical_scope = false, returns_to_parent = false;
  std::int64_t offset = 0, parent_offset = 0;
  int section = 0, parent_section = 0;
  void emit(std::string& out) const override;
};

/// StartSearchMsSymbol.
struct StartSearchSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t start_symbol = 0;
  int segment = 0;
  void emit(std::string& out) const override;
};

/// StaticLinkForMipsExceptionHandlingMsSymbol (SLINK32).
struct StaticLinkSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::int64_t frame_size = 0, offset = 0;
  RegisterName register_name;
  void emit(std::string& out) const override;
};

/// TrampolineMsSymbol.
struct TrampolineSymbol : MsSymbol {
  using MsSymbol::MsSymbol;
  int trampoline_type = -1;  ///< Type's value, -1 for UNKNOWN
  int thunk_size = 0;
  std::int64_t thunk_offset = 0, target_offset = 0;
  int thunk_section = 0, target_section = 0;
  void emit(std::string& out) const override;
};

/// UnknownX1167MsSymbol.
struct UnknownX1167Symbol : MsSymbol {
  using MsSymbol::MsSymbol;
  int value1 = 0, value2 = 0, value3 = 0;
  std::string string;
  void emit(std::string& out) const override;
};

/// UnknownX1168MsSymbol: a list of types.
struct UnknownX1168Symbol : MsSymbol {
  using MsSymbol::MsSymbol;
  std::vector<RecordNumber> types;
  void emit(std::string& out) const override;
};

/// SymbolParser.parse: the record whose id `r` starts with; a BadMsSymbol where its parse throws a
/// PdbException. A PdbError where there's no id to read.
[[nodiscard]] std::shared_ptr<MsSymbol> parse_symbol(const Pdb& pdb, PdbByteReader& r);
/// SymbolParser.parseLengthAndSymbol: a record's length, then the record (aligned from after the
/// length, as in the stream).
[[nodiscard]] std::shared_ptr<MsSymbol> parse_length_and_symbol(const Pdb& pdb, PdbByteReader& r);
/// SymbolRecords.deserializeSymbolRecords: every record to the reader's end, by offset (in order).
using SymbolsByOffset = std::vector<std::pair<std::int64_t, MsSymbolPtr>>;
[[nodiscard]] SymbolsByOffset deserialize_symbol_records(const Pdb& pdb, PdbByteReader& r);

}  // namespace geryon::formats::pdb
