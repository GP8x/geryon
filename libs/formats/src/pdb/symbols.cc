#include "geryon/formats/pdb/symbols.hh"

#include <algorithm>
#include <iterator>

#include "geryon/formats/pdb/pdb.hh"

namespace geryon::formats::pdb {

namespace {

using RC = RecordCategory;

RecordNumber type_rn(PdbByteReader& r, int bits) { return RecordNumber::parse(r, RC::Type, bits); }

/// StringParseType: the one-byte charset is UTF-8, so the UTF-8 forms read the same.
enum class Str { Nt, St };
std::string string(PdbByteReader& r, Str s) { return s == Str::Nt ? r.null_terminated_string() : r.byte_length_prefixed_string(); }

/// AbstractPdb.parseSegment.
int parse_segment(PdbByteReader& r) { return r.unsigned_short(); }

/// The Java class and getSymbolTypeName of each PDB_ID SymbolParser knows, with BadMsSymbol's.
struct ClassName {
  int id;
  const char* name;
  const char* type_name;
};
constexpr ClassName kClassNames[] = {
    {0x0001, "CompileFlagsMsSymbol", "COMPILE"},
    {0x0002, "Register16MsSymbol", "REGISTER_16"},
    {0x0003, "Constant16MsSymbol", "CONSTANT_16"},
    {0x0004, "UserDefinedType16MsSymbol", "UDT_16"},
    {0x0005, "StartSearchMsSymbol", "START_SEARCH"},
    {0x0006, "EndMsSymbol", "END"},
    {0x0007, "SkipMsSymbol", "SKIP"},
    {0x0008, "CvReservedMsSymbol", "CVRESERVE"},
    {0x0009, "ObjectNameStMsSymbol", "OBJNAME_ST"},
    {0x000a, "EndArgumentsListMsSymbol", "ENDARG"},
    {0x000b, "CobolUserDefinedType16MsSymbol", "COBOLUDT_16"},
    {0x000c, "ManyRegisterVariable16MsSymbol", "MANYREG_16"},
    {0x000d, "ReturnDescriptionMsSymbol", "RETURN"},
    {0x000e, "EntryThisMsSymbol", "ENTRYTHIS"},
    {0x0100, "BasePointerRelative16MsSymbol", "BPREL16"},
    {0x0101, "LocalData16MsSymbol", "LDATA16"},
    {0x0102, "GlobalData16MsSymbol", "GDATA16"},
    {0x0103, "Public16MsSymbol", "PUBSYM16"},
    {0x0104, "LocalProcedureStart16MsSymbol", "LPROC16"},
    {0x0105, "GlobalProcedureStart16MsSymbol", "GPROC16"},
    {0x0106, "Thunk16MsSymbol", "THUNK16"},
    {0x0107, "Block16MsSymbol", "BLOCK16"},
    {0x0108, "With16MsSymbol", "WITH16"},
    {0x0109, "Label16MsSymbol", "LABEL16"},
    {0x010a, "ChangeExecutionModel16MsSymbol", "CEXMODEL16"},
    {0x010b, "VirtualFunctionTable16MsSymbol", "VFTABLE16"},
    {0x010c, "RegisterRelativeAddress16MsSymbol", "REGREL16"},
    {0x0200, "BasePointerRelative3216MsSymbol", "BPREL32_16"},
    {0x0201, "LocalData3216MsSymbol", "LDATA32_16"},
    {0x0202, "GlobalData3216MsSymbol", "GDATA32_16"},
    {0x0203, "Public3216MsSymbol", "PUBSYM32_16"},
    {0x0204, "LocalProcedureStart3216MsSymbol", "LPROC32_16"},
    {0x0205, "GlobalProcedureStart3216MsSymbol", "GPROC32_16"},
    {0x0206, "Thunk32StMsSymbol", "THUNK32_ST"},
    {0x0207, "Block32StMsSymbol", "BLOCK32_ST"},
    {0x0208, "With32StMsSymbol", "WITH32_ST"},
    {0x0209, "Label32StMsSymbol", "LABEL32_ST"},
    {0x020a, "ChangeExecutionModel32MsSymbol", "CEXMODEL32"},
    {0x020b, "VirtualFunctionTable3216MsSymbol", "VFTABLE32_16"},
    {0x020c, "RegisterRelativeAddress3216MsSymbol", "REGREL32_16"},
    {0x020d, "LocalThreadStorage3216MsSymbol", "LTHREAD32_16"},
    {0x020e, "GlobalThreadStorage3216MsSymbol", "GTHREAD32_16"},
    {0x020f, "StaticLinkForMipsExceptionHandlingMsSymbol", "SLINK32"},
    {0x0300, "LocalProcedureStartMips16MsSymbol", "LPROCMIPSSYM_16"},
    {0x0301, "GlobalProcedureStartMips16MsSymbol", "GPROCMIPSSYM_16"},
    {0x0400, "ProcedureReferenceStMsSymbol", "PROCREF_ST"},
    {0x0401, "DataReferenceStMsSymbol", "DATAREF_ST"},
    {0x0402, "AlignMsSymbol", "ALIGN"},
    {0x0403, "LocalProcedureReferenceStMsSymbol", "LPROCREF_ST"},
    {0x0404, "OemDefinedMsSymbol", "OEM"},
    {0x1001, "RegisterStMsSymbol", "REGISTER_ST"},
    {0x1002, "ConstantStMsSymbol", "CONSTANT_ST"},
    {0x1003, "UserDefinedTypeStMsSymbol", "UDT_ST"},
    {0x1004, "CobolUserDefinedTypeStMsSymbol", "COBOLUDT_ST"},
    {0x1005, "ManyRegisterVariableStMsSymbol", "MANYREG_ST"},
    {0x1006, "BasePointerRelative32StMsSymbol", "BPREL32_ST"},
    {0x1007, "LocalData32StMsSymbol", "LDATA32_ST"},
    {0x1008, "GlobalData32StMsSymbol", "GDATA32_ST"},
    {0x1009, "Public32StMsSymbol", "PUBSYM32_ST"},
    {0x100a, "LocalProcedureStart32StMsSymbol", "LPROC32_ST"},
    {0x100b, "GlobalProcedureStart32StMsSymbol", "GPROC32_ST"},
    {0x100c, "VirtualFunctionTable32MsSymbol", "VFTABLE32"},
    {0x100d, "RegisterRelativeAddress32StMsSymbol", "REGREL32_ST"},
    {0x100e, "LocalThreadStorage32StMsSymbol", "LTHREAD32_ST"},
    {0x100f, "GlobalThreadStorage32StMsSymbol", "GTHREAD32_ST"},
    {0x1010, "LocalProcedureStartMipsStMsSymbol", "LPROCMIPSSYM_ST"},
    {0x1011, "GlobalProcedureStartMipsStMsSymbol", "GPROCMIPSSYM_ST"},
    {0x1012, "ExtraFrameAndProcedureInformationMsSymbol", "FRAMEPROCSYM"},
    {0x1013, "Compile2StMsSymbol", "COMPILE2_ST"},
    {0x1014, "ManyRegisterVariable2StMsSymbol", "MANYREG2_ST"},
    {0x1015, "LocalProcedureStartIa64StMsSymbol", "LPROCIA64_ST"},
    {0x1016, "GlobalProcedureStartIa64StMsSymbol", "GPROCIA64_ST"},
    {0x1017, "LocalSlotIndexFieldedLILStMsSymbol", "LOCALSLOT_ST"},
    {0x1018, "ParameterSlotIndexFieldedLILStMsSymbol", "PARAMSLOT_ST"},
    {0x1019, "AnnotationMsSymbol", "ANNOTATION"},
    {0x101a, "GlobalManagedProcedureStMsSymbol", "GMANPROC_ST"},
    {0x101b, "LocalManagedProcedureStMsSymbol", "LMANPROC_ST"},
    {0x101c, "Reserved1MsSymbol", "RESERVED1"},
    {0x101d, "Reserved2MsSymbol", "RESERVED2"},
    {0x101e, "Reserved3MsSymbol", "RESERVED3"},
    {0x101f, "Reserved4MsSymbol", "RESERVED4"},
    {0x1020, "LocalManagedDataStMsSymbol", "LMANDATA32_ST"},
    {0x1021, "GlobalManagedDataStMsSymbol", "GMANDATA32_ST"},
    {0x1022, "ManLocOrParamReltoVFPStMsSymbol", "MANFRAMEREL_ST"},
    {0x1023, "ManagedLocalOrParameterSIRStMsSymbol", "MANREGISTER_ST"},
    {0x1024, "ManagedSymbolWithSlotIndexFieldStMsSymbol", "MANSLOT_ST"},
    {0x1025, "ManagedLocalOrParameterSIMRStMsSymbol", "MANMANYREG_ST"},
    {0x1026, "ManLocOrParamReltoAMPStMsSymbol", "MANREGREL_ST"},
    {0x1027, "ManagedLocalOrParameterSIMR2StMsSymbol", "MANMANYREG2_ST"},
    {0x1028, "IndexForTypeReferencedByNameFromMetadataMsSymbol", "MANTYPEREF"},
    {0x1029, "UsingNamespaceStMsSymbol", "UNAMESPACE_ST"},
    {0x1101, "ObjectNameMsSymbol", "OBJNAME"},
    {0x1102, "Thunk32MsSymbol", "THUNK32"},
    {0x1103, "Block32MsSymbol", "BLOCK32"},
    {0x1104, "With32MsSymbol", "WITH32"},
    {0x1105, "Label32MsSymbol", "LABEL32"},
    {0x1106, "RegisterMsSymbol", "REGISTER"},
    {0x1107, "ConstantMsSymbol", "CONSTANT"},
    {0x1108, "UserDefinedTypeMsSymbol", "UDT"},
    {0x1109, "CobolUserDefinedTypeMsSymbol", "COBOLUDT"},
    {0x110a, "ManyRegisterVariableMsSymbol", "MANYREG"},
    {0x110b, "BasePointerRelative32MsSymbol", "BPREL32"},
    {0x110c, "LocalData32MsSymbol", "LDATA32"},
    {0x110d, "GlobalData32MsSymbol", "GDATA32"},
    {0x110e, "Public32MsSymbol", "PUBSYM32"},
    {0x110f, "LocalProcedureStart32MsSymbol", "LPROC32"},
    {0x1110, "GlobalProcedureStart32MsSymbol", "GPROC32"},
    {0x1111, "RegisterRelativeAddress32MsSymbol", "REGREL32"},
    {0x1112, "LocalThreadStorage32MsSymbol", "LTHREAD32"},
    {0x1113, "GlobalThreadStorage32MsSymbol", "GTHREAD32"},
    {0x1114, "LocalProcedureStartMipsMsSymbol", "LPROCMIPSSYM"},
    {0x1115, "GlobalProcedureStartMipsMsSymbol", "GPROCMIPSSYM"},
    {0x1116, "Compile2MsSymbol", "COMPILE2"},
    {0x1117, "ManyRegisterVariable2MsSymbol", "MANYREG2"},
    {0x1118, "LocalProcedureStartIa64MsSymbol", "LPROCIA64"},
    {0x1119, "GlobalProcedureStartIa64MsSymbol", "GPROCIA64"},
    {0x111a, "LocalSlotIndexFieldedLILMsSymbol", "LOCALSLOT"},
    {0x111b, "ParameterSlotIndexFieldedLILMsSymbol", "PARAMSLOT"},
    {0x111c, "LocalManagedDataMsSymbol", "LMANDATA32"},
    {0x111d, "GlobalManagedDataMsSymbol", "GMANDATA32"},
    {0x111e, "ManLocOrParamReltoVFPMsSymbol", "MANFRAMEREL"},
    {0x111f, "ManagedLocalOrParameterSIRMsSymbol", "MANREGISTER"},
    {0x1120, "ManagedSymbolWithSlotIndexFieldMsSymbol", "MANSLOT"},
    {0x1121, "ManagedLocalOrParameterSIMRMsSymbol", "MANMANYREG"},
    {0x1122, "ManLocOrParamReltoAMPMsSymbol", "MANREGREL"},
    {0x1123, "ManagedLocalOrParameterSIMR2MsSymbol", "MANMANYREG2"},
    {0x1124, "UsingNamespaceMsSymbol", "UNAMESPACE"},
    {0x1125, "ProcedureReferenceMsSymbol", "PROCREF"},
    {0x1126, "DataReferenceMsSymbol", "DATAREF"},
    {0x1127, "LocalProcedureReferenceMsSymbol", "LPROCREF"},
    {0x1128, "AnnotationReferenceMsSymbol", "ANNOTATIONREF"},
    {0x1129, "TokenReferenceToManagedProcedureMsSymbol", "TOKENREF"},
    {0x112a, "GlobalManagedProcedureMsSymbol", "GMANPROC"},
    {0x112b, "LocalManagedProcedureMsSymbol", "LMANPROC"},
    {0x112c, "TrampolineMsSymbol", "TRAMPOLINE"},
    {0x112d, "ManagedConstantMsSymbol", "MANCONSTANT"},
    {0x112e, "AttribLocOrParamReltoVFPMsSymbol", "ATTR_MANFRAMEREL"},
    {0x112f, "AttributedLocalOrParameterSIRMsSymbol", "ATTR_REGISTER"},
    {0x1130, "AttribLocOrParamReltoAMPMsSymbol", "ATTR_REGREL"},
    {0x1131, "AttributedLocalOrParameterSIMRMsSymbol", "ATTR_MANYREG"},
    {0x1132, "SeparatedCodeFromCompilerSupportMsSymbol", "SEPCODE"},
    {0x1133, "LocalSymbolInOptimizedCode2005MsSymbol", "LOCAL_2005"},
    {0x1134, "DefinedSingleAddressRange2005MsSymbol", "DEFRAMGE_2005"},
    {0x1135, "DefinedMultipleAddressRanges2005MsSymbol", "DEFRAMGE2_2005"},
    {0x1136, "PeCoffSectionMsSymbol", "SECTION"},
    {0x1137, "PeCoffGroupMsSymbol", "COFFGROUP"},
    {0x1138, "ExportMsSymbol", "EXPORT"},
    {0x1139, "IndirectCallSiteInfoMsSymbol", "CALLSITEINFO"},
    {0x113a, "FrameSecurityCookieMsSymbol", "FRAMECOOKIE"},
    {0x113b, "DiscardedByLinkMsSymbol", "DISCARDED"},
    {0x113c, "Compile3MsSymbol", "COMPILE3"},
    {0x113d, "EnvironmentBlockMsSymbol", "ENVBLOCK"},
    {0x113e, "LocalSymbolInOptimizedCodeMsSymbol", "LOCAL"},
    {0x113f, "DefinedSingleAddressRangeMsSymbol", "DEFRANGE"},
    {0x1140, "SubfieldDARMsSymbol", "DEFRANGE_SUBFIELD"},
    {0x1141, "EnregisteredSymbolDARMsSymbol", "DEFRANGE_REGISTER"},
    {0x1142, "FramePointerRelativeDARMsSymbol", "DEFRANGE_FRAMEPOINTER_REL"},
    {0x1143, "EnregisteredFieldOfSymbolDARMsSymbol", "DEFRANGE_SUBFIELD_REGISTER"},
    {0x1144, "FramePointerRelativeFullScopeDARMsSymbol", "DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE"},
    {0x1145, "EnregisteredSymbolRelativeDARMsSymbol", "DEFRANGE_REGISTER_REL"},
    {0x1146, "LocalProcedure32IdMsSymbol", "LPROC32_ID"},
    {0x1147, "GlobalProcedure32IdMsSymbol", "GPROC32_ID"},
    {0x1148, "LocalProcedureMipsIdMsSymbol", "LPROCMIPSSYM_ID"},
    {0x1149, "GlobalProcedureMipsIdMsSymbol", "GPROCMIPSSYM_ID"},
    {0x114a, "LocalProcedureIa64IdMsSymbol", "LPROCIA64_ID"},
    {0x114b, "GlobalProcedureIa64IdMsSymbol", "GPROCIA64_ID"},
    {0x114c, "BuildInformationMsSymbol", "BUILDINFO"},
    {0x114d, "InlinedFunctionCallsiteMsSymbol", "INLINESITE2"},
    {0x114e, "InlinedFunctionEndMsSymbol", "INLINESITE_END"},
    {0x114f, "ProcedureIdEndMsSymbol", "PROC_ID_END"},
    {0x1150, "HighLevelShaderLanguageRegDimDARMsSymbol", "DEFRANGE_HLSL"},
    {0x1151, "GlobalDataHLSLMsSymbol", "GDATA_HLSL"},
    {0x1152, "LocalDataHLSLMsSymbol", "LDATA_HLSL"},
    {0x1153, "FileStaticMsSymbol", "FILESTATIC"},
    {0x1154, "LocalDeferredProcedureCallGroupSharedMsSymbol", "LOCAL_DPC_GROUPSHARED"},
    {0x1155, "LocalProcedureStart32DeferredProcedureCallMsSymbol", "LPROC32_DPC"},
    {0x1156, "LocalProcedure32DeferredProcedureCallIdMsSymbol", "LPROC32_DPC_ID"},
    {0x1157, "DeferredProcedureCallPointerTagRegDimDARMsSymbol", "DEFRANGE_DPC_PTR_TAG"},
    {0x1158, "DeferredProcedureCallPointerTagToSymbolRecordMapMsSymbol", "DPC_SYM_TAG_MAP"},
    {0x1159, "ArmSwitchTableMsSymbol", "ARMSWITCHTABLE"},
    {0x115a, "CalleesMsSymbol", "CALLEES"},
    {0x115b, "CallersMsSymbol", "CALLERS"},
    {0x115c, "ProfileGuidedOptimizationDataMsSymbol", "POGOINFO"},
    {0x115d, "InlinedFunctionCallsiteExtendedMsSymbol", "INLINESITE2"},
    {0x115e, "HeapAllocationSiteMsSymbol", "HEAPALLOCSITE"},
    {0x115f, "ModuleTypeReferenceMsSymbol", "MODTYPEREF"},
    {0x1160, "MiniPdbReferenceMsSymbol", "REF_MINIPDB"},
    {0x1161, "MapToMiniPdbMsSymbol", "PDBMAP"},
    {0x1162, "GlobalDataHLSL32MsSymbol", "GDATA_HLSL32"},
    {0x1163, "LocalDataHLSL32MsSymbol", "LDATA_HLSL32"},
    {0x1164, "GlobalDataHLSL32ExtMsSymbol", "GDATA_HLSL32_EX"},
    {0x1165, "LocalDataHLSL32ExtMsSymbol", "LDATA_HLSL32_EX"},
    {0x1166, "UnknownX1166MsSymbol", "UNKNOWN_SYMBOL_X1166"},
    {0x1167, "UnknownX1167MsSymbol", "UNKNOWN_SYMBOL_X1167"},
    {0x1168, "UnknownX1168MsSymbol", "UNKNOWN_SYMBOL_X1168"},
    {0xff01, "BadMsSymbol", "BAD"},
};

const ClassName* find_class(int id) {
  const auto it = std::lower_bound(std::begin(kClassNames), std::end(kClassNames), id, [](const ClassName& c, int v) { return c.id < v; });
  return it != std::end(kClassNames) && it->id == id ? it : nullptr;
}

template <class T>
std::shared_ptr<T> make(const Pdb& pdb, int id) {
  auto t = std::make_shared<T>(id);
  t->pdb = &pdb;
  return t;
}

RegisterName reg(const Pdb& pdb, int number) { return RegisterName{&pdb, number}; }

/// DataSymbolInternals.parse16, parse3216, parse32St and parse32.
enum class Form { F16, F3216, F32St, F32 };

DataSymbolInternals data_internals(PdbByteReader& r, Form form, bool token) {
  DataSymbolInternals d;
  d.emit_token = token;
  switch (form) {
    case Form::F16:
      d.offset = r.var_sized_offset(16);
      d.segment = parse_segment(r);
      d.type_record = type_rn(r, 16);
      d.name = string(r, Str::St);
      break;
    case Form::F3216:
      d.offset = r.var_sized_offset(32);
      d.segment = parse_segment(r);
      d.type_record = type_rn(r, 16);
      d.name = string(r, Str::St);
      break;
    case Form::F32St:
    case Form::F32:
      d.type_record = type_rn(r, 32);
      d.offset = r.var_sized_offset(32);
      d.segment = parse_segment(r);
      d.name = string(r, form == Form::F32 ? Str::Nt : Str::St);
      break;
  }
  r.align4();
  return d;
}

std::shared_ptr<MsSymbol> data(const Pdb& pdb, PdbByteReader& r, int id, Form form, bool token) {
  auto t = make<DataSymbol>(pdb, id);
  t->internals = data_internals(r, form, token);
  return t;
}

std::shared_ptr<MsSymbol> public16(const Pdb& pdb, PdbByteReader& r, int id, Form form) {
  auto t = make<Public16Symbol>(pdb, id);
  const DataSymbolInternals d = data_internals(r, form, false);
  t->type_record = d.type_record;
  t->offset = d.offset;
  t->segment = d.segment;
  t->name = d.name;
  return t;
}

std::shared_ptr<MsSymbol> public32(const Pdb& pdb, PdbByteReader& r, int id, Str s) {
  // PublicSymbolInternals32: the flags first, decoded after the name.
  auto t = make<Public32Symbol>(pdb, id);
  t->flags = r.unsigned_int();
  t->offset = r.var_sized_offset(32);
  t->segment = parse_segment(r);
  t->name = string(r, s);
  t->code = (t->flags & 1) != 0;
  t->function = (t->flags & 2) != 0;
  t->managed = (t->flags & 4) != 0;
  t->msil = (t->flags & 8) != 0;
  return t;
}

/// ProcedureStartSymbolInternals.parse16, parse3216, parse32St and parse32.
std::shared_ptr<MsSymbol> procedure(const Pdb& pdb, PdbByteReader& r, int id, Form form) {
  auto t = make<ProcedureStartSymbol>(pdb, id);
  t->parent_pointer = r.unsigned_int();
  t->end_pointer = r.unsigned_int();
  t->next_pointer = r.unsigned_int();
  if (form == Form::F16) {
    t->procedure_length = r.unsigned_short();
    t->debug_start_offset = r.unsigned_short();
    t->debug_end_offset = r.unsigned_short();
    t->offset = r.unsigned_short();
    t->segment = parse_segment(r);
    t->type_record = type_rn(r, 16);
  } else {
    t->procedure_length = r.unsigned_int();
    t->debug_start_offset = r.unsigned_int();
    t->debug_end_offset = r.unsigned_int();
    if (form == Form::F3216) {
      t->offset = r.unsigned_int();
      t->segment = parse_segment(r);
      t->type_record = type_rn(r, 16);
    } else {
      t->type_record = type_rn(r, 32);
      t->offset = r.unsigned_int();
      t->segment = parse_segment(r);
    }
  }
  t->flags = ProcedureFlags::parse(r);
  t->name = string(r, form == Form::F32 ? Str::Nt : Str::St);
  r.align4();
  return t;
}

/// ProcedureStartMipsSymbolInternals.parse16, parseSt and parse.
std::shared_ptr<MsSymbol> procedure_mips(const Pdb& pdb, PdbByteReader& r, int id, Form form) {
  auto t = make<ProcedureStartMipsSymbol>(pdb, id);
  t->parent_pointer = r.unsigned_int();
  t->end_pointer = r.unsigned_int();
  t->next_pointer = r.unsigned_int();
  t->procedure_length = r.unsigned_int();
  t->debug_start_offset = r.unsigned_int();
  t->debug_end_offset = r.unsigned_int();
  t->integer_register_save_mask = r.unsigned_int();
  t->floating_point_register_save_mask = r.unsigned_int();
  t->integer_register_save_offset = r.unsigned_int();
  t->floating_point_register_save_offset = r.unsigned_int();
  if (form == Form::F16) {
    t->offset = r.unsigned_int();
    t->segment = parse_segment(r);
    t->type_record = type_rn(r, 16);
  } else {
    t->type_record = type_rn(r, 32);
    t->offset = r.unsigned_int();
    t->segment = parse_segment(r);
  }
  t->return_register = reg(pdb, r.unsigned_byte());
  t->frame_pointer_register = reg(pdb, r.unsigned_byte());
  t->name = string(r, form == Form::F32 ? Str::Nt : Str::St);
  return t;
}

std::shared_ptr<MsSymbol> procedure_ia64(const Pdb& pdb, PdbByteReader& r, int id, Str s) {
  auto t = make<ProcedureStartIa64Symbol>(pdb, id);
  t->parent_pointer = r.unsigned_int();
  t->end_pointer = r.unsigned_int();
  t->next_pointer = r.unsigned_int();
  t->procedure_length = r.unsigned_int();
  t->debug_start_offset = r.unsigned_int();
  t->debug_end_offset = r.unsigned_int();
  t->type_record = type_rn(r, 32);
  t->offset = r.unsigned_int();
  t->segment = parse_segment(r);
  t->return_register = reg(pdb, r.unsigned_short());
  t->flags = ProcedureFlags::parse(r);
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> managed_procedure(const Pdb& pdb, PdbByteReader& r, int id, Str s) {
  auto t = make<ManagedProcedureSymbol>(pdb, id);
  t->parent_pointer = r.unsigned_int();
  t->end_pointer = r.unsigned_int();
  t->next_pointer = r.unsigned_int();
  t->procedure_length = r.unsigned_int();
  t->debug_start_offset = r.unsigned_int();
  t->debug_end_offset = r.unsigned_int();
  t->token = r.unsigned_int();
  t->offset = r.unsigned_int();
  t->segment = parse_segment(r);
  t->flags = ProcedureFlags::parse(r);
  t->return_register = reg(pdb, r.unsigned_short());
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> thunk(const Pdb& pdb, PdbByteReader& r, int id, int bits, Str s) {
  using Ordinal = ThunkSymbol::Ordinal;
  auto t = make<ThunkSymbol>(pdb, id);
  t->parent_pointer = r.unsigned_int();
  t->end_pointer = r.unsigned_int();
  t->next_pointer = r.unsigned_int();
  t->offset = r.var_sized_offset(bits);
  t->segment = parse_segment(r);
  t->length = r.unsigned_short();
  const int ordinal = r.unsigned_byte();
  t->ordinal = ordinal <= 6 ? static_cast<Ordinal>(ordinal) : Ordinal::NoType;  // fromValue's default
  t->name = string(r, s);
  if (t->ordinal == Ordinal::Adjustor) {
    t->variant = r.unsigned_short();
    t->variant_string = string(r, s);
  } else if (t->ordinal == Ordinal::VCall) {
    t->variant = r.unsigned_short();
  }
  r.align4();
  return t;
}

std::shared_ptr<MsSymbol> block(const Pdb& pdb, PdbByteReader& r, int id, int bits, Str s) {
  auto t = make<BlockSymbol>(pdb, id);
  t->parent_pointer = r.unsigned_int();
  t->end_pointer = r.unsigned_int();
  t->length = r.var_sized_offset(bits);
  t->offset = r.var_sized_offset(bits);
  t->segment = parse_segment(r);
  t->name = string(r, s);
  r.align4();
  return t;
}

std::shared_ptr<MsSymbol> with(const Pdb& pdb, PdbByteReader& r, int id, int bits, Str s) {
  auto t = make<WithSymbol>(pdb, id);
  t->parent_pointer = r.unsigned_int();
  t->end_pointer = r.unsigned_int();
  t->length = r.var_sized_offset(bits);
  t->offset = r.var_sized_offset(bits);
  t->segment = parse_segment(r);
  t->expression = string(r, s);
  r.align4();
  return t;
}

std::shared_ptr<MsSymbol> label(const Pdb& pdb, PdbByteReader& r, int id, int bits, Str s) {
  auto t = make<LabelSymbol>(pdb, id);
  t->offset = r.var_sized_offset(bits);
  t->segment = parse_segment(r);
  t->flags = ProcedureFlags::parse(r);
  t->name = string(r, s);
  r.align4();
  return t;
}

/// ThreadStorageSymbolInternals.parse3216, parse32St and parse32.
std::shared_ptr<MsSymbol> thread_storage(const Pdb& pdb, PdbByteReader& r, int id, Form form) {
  auto t = make<ThreadStorageSymbol>(pdb, id);
  if (form == Form::F3216) {
    t->offset = r.var_sized_offset(32);
    t->segment = parse_segment(r);
    t->type_record = type_rn(r, 16);
  } else {
    t->type_record = type_rn(r, 32);
    t->offset = r.var_sized_offset(32);
    t->segment = parse_segment(r);
  }
  t->name = string(r, form == Form::F32 ? Str::Nt : Str::St);
  r.align4();
  return t;
}

/// ReferenceSymbolInternals.parseSt (no name) and parse2.
std::shared_ptr<MsSymbol> reference(const Pdb& pdb, PdbByteReader& r, int id, bool named) {
  auto t = make<ReferenceSymbol>(pdb, id);
  t->sum_name = r.unsigned_int();
  t->offset_actual_symbol = r.unsigned_int();
  t->module_index = r.unsigned_short();
  if (named) t->name = r.null_terminated_string();
  r.align4();
  return t;
}

std::shared_ptr<MsSymbol> udt(const Pdb& pdb, PdbByteReader& r, int id, int bits, Str s) {
  auto t = make<UserDefinedTypeSymbol>(pdb, id);
  t->type_record = type_rn(r, bits);
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> constant(const Pdb& pdb, PdbByteReader& r, int id, int bits, Str s) {
  auto t = make<ConstantSymbol>(pdb, id);
  t->type_record = type_rn(r, bits);
  t->value = Numeric::parse(r);
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> bp_relative(const Pdb& pdb, PdbByteReader& r, int id, int bits, int offset_bits, Str s) {
  auto t = make<BasePointerRelativeSymbol>(pdb, id);
  t->offset = r.var_sized_offset(offset_bits);
  t->type_record = type_rn(r, bits);
  t->name = string(r, s);
  if (id == 0x110b) r.align4();  // BasePointerRelative32MsSymbol aligns; the others don't
  return t;
}

std::shared_ptr<MsSymbol> register_relative(const Pdb& pdb, PdbByteReader& r, int id) {
  auto t = make<RegisterRelativeSymbol>(pdb, id);
  int number = 0;
  switch (id) {
    case 0x010c:  // REGREL16
    case 0x020c:  // REGREL32_16
      t->offset = r.var_sized_offset(id == 0x010c ? 16 : 32);
      number = r.unsigned_short();
      t->type_record = type_rn(r, 16);
      t->name = string(r, Str::St);
      break;
    default:  // REGREL32, REGREL32_ST
      t->offset = r.var_sized_offset(32);
      t->type_record = type_rn(r, 32);
      number = r.unsigned_short();
      t->name = string(r, id == 0x1111 ? Str::Nt : Str::St);
      break;
  }
  r.align4();
  t->register_name = reg(pdb, number);
  return t;
}

std::shared_ptr<MsSymbol> register_symbol(const Pdb& pdb, PdbByteReader& r, int id, int bits, Str s) {
  auto t = make<RegisterSymbol>(pdb, id);
  t->type_record = type_rn(r, bits);
  const int v = r.unsigned_short();
  if (id == 0x0002) {  // REGISTER_16: the high byte, then the low
    t->register_name = reg(pdb, v >> 8);
    t->register2 = reg(pdb, v & 0xff);
  } else {
    t->register_name = reg(pdb, v);
  }
  t->name = string(r, s);
  r.align4();
  return t;
}

std::shared_ptr<MsSymbol> many_register(const Pdb& pdb, PdbByteReader& r, int id, int bits, Str s, bool wide) {
  auto t = make<ManyRegisterVariableSymbol>(pdb, id);
  t->type_record = type_rn(r, bits);
  t->count = wide ? r.unsigned_short() : r.unsigned_byte();
  for (int i = 0; i < t->count; ++i) t->registers.push_back(reg(pdb, wide ? r.unsigned_short() : r.unsigned_byte()));
  t->name = string(r, s);
  r.align4();
  return t;
}

std::shared_ptr<MsSymbol> object_name(const Pdb& pdb, PdbByteReader& r, int id, Str s) {
  auto t = make<ObjectNameSymbol>(pdb, id);
  t->signature = r.unsigned_int();
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> using_namespace(const Pdb& pdb, PdbByteReader& r, int id, Str s) {
  auto t = make<UsingNamespaceSymbol>(pdb, id);
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> vftable(const Pdb& pdb, PdbByteReader& r, int id) {
  auto t = make<VirtualFunctionTableSymbol>(pdb, id);
  if (id == 0x100c) {  // VFTABLE32
    t->root_type = type_rn(r, 32);
    t->path_type = type_rn(r, 32);
    t->offset = r.var_sized_offset(32);
    t->segment = parse_segment(r);
  } else {
    t->offset = r.var_sized_offset(id == 0x010b ? 16 : 32);
    t->segment = parse_segment(r);
    t->root_type = type_rn(r, 16);
    t->path_type = type_rn(r, 16);
  }
  return t;
}

std::shared_ptr<MsSymbol> execution_model(const Pdb& pdb, PdbByteReader& r, int id, int bits) {
  auto t = make<ChangeExecutionModelSymbol>(pdb, id);
  t->offset = r.var_sized_offset(bits);
  t->segment = parse_segment(r);
  t->model_value = r.unsigned_short();
  // Model.fromValue: UNKNOWN (0xff) for any value it doesn't know.
  static constexpr int kModels[] = {0x00, 0x01, 0x02, 0x20, 0x21, 0x22, 0x23, 0x30, 0x40, 0x41, 0x42, 0x50, 0xff};
  t->model = std::find(std::begin(kModels), std::end(kModels), t->model_value) != std::end(kModels) ? t->model_value : 0xff;
  // parseSpecifics.
  if (t->model == 0x21) {  // COBOL
    t->subtype = r.unsigned_short();
    t->flag = r.unsigned_short();
  } else if (t->model == 0x40) {  // PCODE
    t->offset_pcode_function_table = bits == 16 ? r.unsigned_short() : static_cast<std::int64_t>(r.unsigned_int());
    t->offset_segment_pcode_information = bits == 16 ? r.unsigned_short() : static_cast<std::int64_t>(r.unsigned_int());
  } else if (bits == 32 && (t->model == 0x41 || t->model == 0x42)) {  // the PCODE32MACINTOSH ones
    t->offset_function_table = r.unsigned_int();
    t->segment_function_table = r.unsigned_short();
  }
  return t;
}

std::shared_ptr<MsSymbol> compile2(const Pdb& pdb, PdbByteReader& r, int id, Str s) {
  auto t = make<Compile2Symbol>(pdb, id);
  t->flags = r.unsigned_int();
  std::int64_t f = t->flags;
  t->language = static_cast<int>(f & 0xff);
  f >>= 8;
  const auto bit = [&] {
    const bool b = (f & 1) != 0;
    f >>= 1;
    return b;
  };
  t->edit_and_continue = bit();
  t->no_debug_info = bit();
  t->ltcg = bit();
  t->bzalign = bit();
  t->managed = bit();
  t->gs = bit();
  t->hotpatch = bit();
  t->cvtcil = bit();
  t->msil_module = bit();
  t->processor = processor_from_value(r.unsigned_short());
  t->front_major = r.unsigned_short();
  t->front_minor = r.unsigned_short();
  t->front_build = r.unsigned_short();
  t->back_major = r.unsigned_short();
  t->back_minor = r.unsigned_short();
  t->back_build = r.unsigned_short();
  t->version = string(r, s);
  while (r.has_more()) {
    std::string one = r.null_terminated_string();
    if (one.empty()) break;
    t->strings.push_back(std::move(one));
  }
  r.align4();
  pdb.set_target_processor(t->processor);
  return t;
}

std::shared_ptr<MsSymbol> compile3(const Pdb& pdb, PdbByteReader& r, int id) {
  auto t = make<Compile3Symbol>(pdb, id);
  t->flags = r.unsigned_int();
  std::int64_t f = t->flags;
  t->language = static_cast<int>(f & 0xff);
  f >>= 8;
  const auto bit = [&] {
    const bool b = (f & 1) != 0;
    f >>= 1;
    return b;
  };
  t->edit_and_continue = bit();
  t->no_debug_info = bit();
  t->ltcg = bit();
  t->bzalign = bit();
  t->managed = bit();
  t->gs = bit();
  t->hotpatch = bit();
  t->cvtcil = bit();
  t->msil_module = bit();
  t->sdl = bit();
  t->pgo = bit();
  t->exp_module = bit();
  t->processor = processor_from_value(r.unsigned_short());
  t->front_major = r.unsigned_short();
  t->front_minor = r.unsigned_short();
  t->front_build = r.unsigned_short();
  t->front_qfe = r.unsigned_short();
  t->back_major = r.unsigned_short();
  t->back_minor = r.unsigned_short();
  t->back_build = r.unsigned_short();
  t->back_qfe = r.unsigned_short();
  t->version = r.null_terminated_string();
  pdb.set_target_processor(t->processor);
  return t;
}

std::shared_ptr<MsSymbol> compile_flags(const Pdb& pdb, PdbByteReader& r, int id) {
  auto t = make<CompileFlagsSymbol>(pdb, id);
  t->processor = processor_from_value(r.unsigned_byte());
  const std::vector<std::uint8_t> f = r.bytes(3);
  // Java's bytes are signed: the language from the first as it is.
  t->language = static_cast<std::int8_t>(f[0]);
  int b = static_cast<std::int8_t>(f[1]);
  t->pcode_present = (b & 1) != 0;
  b >>= 1;
  t->floating_precision = b & 3;
  b >>= 2;
  t->float_package = b & 3;
  b >>= 2;
  t->ambient_data = b & 7;
  b = static_cast<std::int8_t>(f[2]);
  t->ambient_code = b & 7;
  b >>= 3;
  t->compiled_32bit = (b & 1) != 0;
  t->version = r.byte_length_prefixed_string();
  pdb.set_target_processor(t->processor);
  return t;
}

std::shared_ptr<MsSymbol> function_list(const Pdb& pdb, PdbByteReader& r, int id) {
  auto t = make<FunctionListSymbol>(pdb, id);
  t->count = r.int_value();
  for (std::int32_t i = 0; i < t->count; ++i) t->functions.push_back(type_rn(r, 32));
  for (std::int32_t i = 0; i < t->count; ++i) t->invocation_counts.push_back(r.has_more() ? r.int_value() : 0);
  return t;
}

std::shared_ptr<MsSymbol> il_slot(const Pdb& pdb, PdbByteReader& r, int id, Str s) {
  auto t = make<IntermediateLanguageSlotSymbol>(pdb, id);
  t->slot_index = r.unsigned_int();
  t->type_record = type_rn(r, 32);
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> frame_relative(const Pdb& pdb, PdbByteReader& r, int id, Str s) {
  auto t = make<FramePointerRelativeSymbol>(pdb, id);
  t->offset = r.int_value();
  t->type_record = type_rn(r, 32);
  t->attributes = LocalVariableAttributes::parse(r);
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> local_register(const Pdb& pdb, PdbByteReader& r, int id, Str s) {
  auto t = make<LocalRegisterSymbol>(pdb, id);
  t->type_record = type_rn(r, 32);
  t->attributes = LocalVariableAttributes::parse(r);
  t->register_name = reg(pdb, r.unsigned_short());
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> managed_register_relative(const Pdb& pdb, PdbByteReader& r, int id, Str s) {
  auto t = make<ManagedRegisterRelativeSymbol>(pdb, id);
  t->offset = r.unsigned_int();
  t->type_record = type_rn(r, 32);
  t->register_name = reg(pdb, r.unsigned_short());
  t->attributes = LocalVariableAttributes::parse(r);
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> managed_many_register(const Pdb& pdb, PdbByteReader& r, int id, int bits, Str s) {
  // parseSmallVarSizedUInt: a byte or a short.
  auto t = make<ManagedManyRegisterSymbol>(pdb, id);
  t->type_record = type_rn(r, 32);
  t->attributes = LocalVariableAttributes::parse(r);
  const int count = bits == 8 ? r.unsigned_byte() : r.unsigned_short();
  for (int i = 0; i < count; ++i) t->registers.push_back(reg(pdb, bits == 8 ? r.unsigned_byte() : r.unsigned_short()));
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> managed_slot(const Pdb& pdb, PdbByteReader& r, int id, Str s) {
  auto t = make<ManagedSlotSymbol>(pdb, id);
  t->slot_index = r.unsigned_int();
  t->type_record = type_rn(r, 32);
  t->attributes = LocalVariableAttributes::parse(r);
  t->name = string(r, s);
  return t;
}

std::shared_ptr<MsSymbol> local(const Pdb& pdb, PdbByteReader& r, int id) {
  auto t = make<LocalSymbol>(pdb, id);
  t->type_record = type_rn(r, 32);
  t->flags = LocalVariableFlags::parse(r);
  t->name = r.null_terminated_string();
  r.align4();
  return t;
}

int hlsl_register_type(int v) { return v <= 40 ? v : -1; }

/// DataHighLevelShaderLanguageSymbolInternals.parse (0x1151, 0x1152), parse32 (0x1162, 0x1163) and
/// parse32Ext (0x1164, 0x1165).
std::shared_ptr<MsSymbol> data_hlsl(const Pdb& pdb, PdbByteReader& r, int id) {
  auto t = make<DataHlslSymbol>(pdb, id);
  t->type_record = type_rn(r, 32);
  if (id == 0x1151 || id == 0x1152) {
    t->register_type = hlsl_register_type(r.unsigned_short());
    t->data_slot = r.unsigned_short();
    t->data_offset = r.unsigned_short();
    t->texture_slot_start = r.unsigned_short();
    t->sampler_slot_start = r.unsigned_short();
    t->uav_slot_start = r.unsigned_short();
  } else if (id == 0x1162 || id == 0x1163) {
    t->data_slot = r.unsigned_int();
    t->data_offset = r.unsigned_int();
    t->texture_slot_start = r.unsigned_int();
    t->sampler_slot_start = r.unsigned_int();
    t->uav_slot_start = r.unsigned_int();
    t->register_type = hlsl_register_type(r.unsigned_short());
  } else {
    t->extended = true;
    t->register_index = r.unsigned_int();
    t->data_offset = r.unsigned_int();
    t->bind_space = r.unsigned_int();
    t->bind_slot = r.unsigned_int();
    t->register_type = hlsl_register_type(r.unsigned_short());
  }
  t->name = r.null_terminated_string();
  return t;
}

/// parseRangeAndGaps: the range, then gaps to the reader's end.
void range_and_gaps(PdbByteReader& r, DefinedRangeSymbol& t) {
  t.range.start_offset = r.unsigned_int();
  t.range.section_start = r.unsigned_short();
  t.range.length = r.unsigned_short();
  while (r.has_more()) {
    AddressGap g;
    g.gap_start_offset = r.unsigned_short();
    g.length = r.unsigned_short();
    t.gaps.push_back(g);
  }
}

std::shared_ptr<MsSymbol> defined_range(const Pdb& pdb, PdbByteReader& r, int id) {
  auto t = make<DefinedRangeSymbol>(pdb, id);
  switch (id) {
    case 0x113f:  // DEFRANGE: the program an int
      t->program = r.int_value();
      range_and_gaps(r, *t);
      break;
    case 0x1140:  // DEFRANGE_SUBFIELD
      t->program = r.var_sized_offset(32);
      t->offset_in_parent = r.var_sized_offset(32);
      range_and_gaps(r, *t);
      break;
    case 0x1141:  // DEFRANGE_REGISTER
      t->register_name = reg(pdb, r.unsigned_short());
      t->attribute.attributes = r.unsigned_short();
      range_and_gaps(r, *t);
      break;
    case 0x1142:  // DEFRANGE_FRAMEPOINTER_REL
      t->frame_offset = r.var_sized_offset(32);
      range_and_gaps(r, *t);
      break;
    case 0x1143:  // DEFRANGE_SUBFIELD_REGISTER
      t->register_name = reg(pdb, r.unsigned_short());
      t->attribute.attributes = r.unsigned_short();
      t->offset_in_parent = r.unsigned_int() & 0xfff;
      range_and_gaps(r, *t);
      break;
    case 0x1144:  // DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE: no range
      t->frame_offset = r.var_sized_offset(32);
      break;
    case 0x1145: {  // DEFRANGE_REGISTER_REL
      t->register_name = reg(pdb, r.unsigned_short());
      int fields = r.unsigned_short();
      t->spilled_udt_member = (fields & 1) != 0;
      fields >>= 4;
      t->offset_in_parent = fields & 0xfff;
      t->base_register_offset = r.int_value();
      range_and_gaps(r, *t);
      break;
    }
    default: {  // AbstractRegisterDimensionalityDARMsSymbol: DEFRANGE_HLSL, DEFRANGE_DPC_PTR_TAG
      t->register_name = reg(pdb, r.unsigned_short());
      int fields = r.unsigned_short();
      t->register_indices = fields & 3;
      fields >>= 2;
      t->spilled_udt_member = (fields & 1) != 0;
      fields >>= 1;
      const int space = fields & 0xf;
      t->memory_space = space <= 3 ? space : -1;
      t->dimensional_offset_in_parent = r.unsigned_short();
      t->size_in_parent = r.unsigned_short();
      // The range and gaps fill what's left but the offsets: the record's length less its id and
      // the eight bytes above.
      PdbByteReader ranges = r.sub_reader(r.limit() - 10 - t->register_indices * 4);
      range_and_gaps(ranges, *t);
      for (int i = 0; i < t->register_indices; ++i) t->dimensional_offsets.push_back(r.int_value());
      break;
    }
  }
  return t;
}

std::shared_ptr<MsSymbol> plain(const Pdb& pdb, PdbByteReader& r, int id, bool measure) {
  auto t = make<PlainSymbol>(pdb, id);
  if (measure) t->length = r.limit() - r.index();
  return t;
}

std::shared_ptr<MsSymbol> parse_id(const Pdb& pdb, PdbByteReader& r, int id) {
  switch (id) {
    case 0x0001: return compile_flags(pdb, r, id);
    case 0x0002: return register_symbol(pdb, r, id, 16, Str::St);
    case 0x0003: return constant(pdb, r, id, 16, Str::St);
    case 0x0004:
    case 0x000b: return udt(pdb, r, id, 16, Str::St);
    case 0x0005: {
      auto t = make<StartSearchSymbol>(pdb, id);
      t->start_symbol = r.unsigned_int();
      t->segment = parse_segment(r);
      return t;
    }
    case 0x0006:
    case 0x101c:
    case 0x101d:
    case 0x101e:
    case 0x101f:
    case 0x114e:
    case 0x114f: return plain(pdb, r, id, false);
    case 0x0007:
    case 0x0008:
    case 0x000a:
    case 0x0402: return plain(pdb, r, id, true);
    case 0x0009: return object_name(pdb, r, id, Str::St);
    case 0x000c: return many_register(pdb, r, id, 16, Str::St, false);
    case 0x000d: {
      auto t = make<ReturnDescriptionSymbol>(pdb, id);
      const int flags = r.unsigned_short();
      t->varargs_right_to_left = (flags & 1) != 0;
      t->returnee_cleans_stack = (flags & 2) != 0;
      const int style = r.unsigned_byte();
      t->style = style <= 6 ? style : -1;
      t->bytes_remaining = r.limit() - r.index();
      return t;
    }
    case 0x000e: {
      auto t = make<EntryThisSymbol>(pdb, id);
      t->this_symbol = r.unsigned_byte();
      t->bytes_remaining = r.limit() - r.index();
      return t;
    }
    case 0x0100: return bp_relative(pdb, r, id, 16, 16, Str::St);
    case 0x0101:
    case 0x0102: return data(pdb, r, id, Form::F16, false);
    case 0x0103: return public16(pdb, r, id, Form::F16);
    case 0x0104:
    case 0x0105: return procedure(pdb, r, id, Form::F16);
    case 0x0106: return thunk(pdb, r, id, 16, Str::St);
    case 0x0107: return block(pdb, r, id, 16, Str::St);
    case 0x0108: return with(pdb, r, id, 16, Str::St);
    case 0x0109: return label(pdb, r, id, 16, Str::St);
    case 0x010a: return execution_model(pdb, r, id, 16);
    case 0x010b:
    case 0x020b:
    case 0x100c: return vftable(pdb, r, id);
    case 0x010c:
    case 0x020c:
    case 0x100d:
    case 0x1111: return register_relative(pdb, r, id);
    case 0x0200: return bp_relative(pdb, r, id, 16, 32, Str::St);
    case 0x0201:
    case 0x0202: return data(pdb, r, id, Form::F3216, false);
    case 0x0203: return public16(pdb, r, id, Form::F3216);
    case 0x0204:
    case 0x0205: return procedure(pdb, r, id, Form::F3216);
    case 0x0206: return thunk(pdb, r, id, 32, Str::St);
    case 0x0207: return block(pdb, r, id, 32, Str::St);
    case 0x0208: return with(pdb, r, id, 32, Str::St);
    case 0x0209: return label(pdb, r, id, 32, Str::St);
    case 0x020a: return execution_model(pdb, r, id, 32);
    case 0x020d:
    case 0x020e: return thread_storage(pdb, r, id, Form::F3216);
    case 0x020f: {
      auto t = make<StaticLinkSymbol>(pdb, id);
      t->frame_size = r.unsigned_int();
      t->offset = r.int_value();
      t->register_name = reg(pdb, r.unsigned_short());
      return t;
    }
    case 0x0300:
    case 0x0301: return procedure_mips(pdb, r, id, Form::F16);
    case 0x0400:
    case 0x0401:
    case 0x0403: return reference(pdb, r, id, false);
    case 0x0404: {
      auto t = make<OemDefinedSymbol>(pdb, id);
      t->oem_id = r.guid();
      t->type_record = type_rn(r, 32);
      while (r.has_more()) t->user_data.push_back(r.unsigned_int());
      return t;
    }
    case 0x1001: return register_symbol(pdb, r, id, 32, Str::St);
    case 0x1002: return constant(pdb, r, id, 32, Str::St);
    case 0x1003:
    case 0x1004: return udt(pdb, r, id, 32, Str::St);
    case 0x1005: return many_register(pdb, r, id, 32, Str::St, false);
    case 0x1006: return bp_relative(pdb, r, id, 32, 32, Str::St);
    case 0x1007:
    case 0x1008: return data(pdb, r, id, Form::F32St, false);
    case 0x1009: return public32(pdb, r, id, Str::St);
    case 0x100a:
    case 0x100b: return procedure(pdb, r, id, Form::F32St);
    case 0x100e:
    case 0x100f: return thread_storage(pdb, r, id, Form::F32St);
    case 0x1010:
    case 0x1011: return procedure_mips(pdb, r, id, Form::F32St);
    case 0x1012: {
      auto t = make<FrameProcedureSymbol>(pdb, id);
      t->frame_length = r.unsigned_int();
      t->padding_length = r.unsigned_int();
      t->padding_offset = r.var_sized_offset(32);
      t->callee_save_length = r.unsigned_int();
      t->exception_handler_offset = r.var_sized_offset(32);
      t->exception_handler_section = r.unsigned_short();
      t->flags = r.unsigned_int();
      t->local_base_pointer = reg(pdb, static_cast<int>((t->flags >> 14) & 3));
      t->parameter_pointer = reg(pdb, static_cast<int>((t->flags >> 16) & 3));
      return t;
    }
    case 0x1013: return compile2(pdb, r, id, Str::St);
    case 0x1014: return many_register(pdb, r, id, 32, Str::St, true);
    case 0x1015:
    case 0x1016: return procedure_ia64(pdb, r, id, Str::St);
    case 0x1017:
    case 0x1018: return il_slot(pdb, r, id, Str::St);
    case 0x1019: {
      auto t = make<AnnotationSymbol>(pdb, id);
      t->offset = r.unsigned_int();
      t->segment = parse_segment(r);
      const int count = r.unsigned_short();
      for (int i = 0; i < count; ++i) t->annotations.push_back(r.null_terminated_string());
      r.align4();
      return t;
    }
    case 0x101a:
    case 0x101b: return managed_procedure(pdb, r, id, Str::St);
    case 0x1020:
    case 0x1021: return data(pdb, r, id, Form::F32St, true);
    case 0x1022: return frame_relative(pdb, r, id, Str::St);
    case 0x1023: return local_register(pdb, r, id, Str::St);
    case 0x1024: return managed_slot(pdb, r, id, Str::St);
    case 0x1025: return managed_many_register(pdb, r, id, 8, Str::St);
    case 0x1026: return managed_register_relative(pdb, r, id, Str::St);
    case 0x1027: return managed_many_register(pdb, r, id, 16, Str::St);
    case 0x1028:
    case 0x114c: {
      auto t = make<RecordReferenceSymbol>(pdb, id);
      t->record = RecordNumber::parse(r, id == 0x114c ? RC::Item : RC::Type, 32);
      return t;
    }
    case 0x1029: return using_namespace(pdb, r, id, Str::St);
    case 0x1101: return object_name(pdb, r, id, Str::Nt);
    case 0x1102: return thunk(pdb, r, id, 32, Str::Nt);
    case 0x1103: return block(pdb, r, id, 32, Str::Nt);
    case 0x1104: return with(pdb, r, id, 32, Str::Nt);
    case 0x1105: return label(pdb, r, id, 32, Str::Nt);
    case 0x1106: return register_symbol(pdb, r, id, 32, Str::Nt);
    case 0x1107:
    case 0x112d: return constant(pdb, r, id, 32, Str::Nt);
    case 0x1108:
    case 0x1109: return udt(pdb, r, id, 32, Str::Nt);
    case 0x110a: return many_register(pdb, r, id, 32, Str::Nt, false);
    case 0x110b: return bp_relative(pdb, r, id, 32, 32, Str::Nt);
    case 0x110c:
    case 0x110d: return data(pdb, r, id, Form::F32, false);
    case 0x110e: return public32(pdb, r, id, Str::Nt);
    case 0x110f:
    case 0x1110:
    case 0x1146:
    case 0x1147:
    case 0x1155:
    case 0x1156: return procedure(pdb, r, id, Form::F32);
    case 0x1112:
    case 0x1113: return thread_storage(pdb, r, id, Form::F32);
    case 0x1114:
    case 0x1115:
    case 0x1148:
    case 0x1149: return procedure_mips(pdb, r, id, Form::F32);
    case 0x1116: return compile2(pdb, r, id, Str::Nt);
    case 0x1117: return many_register(pdb, r, id, 32, Str::Nt, true);
    case 0x1118:
    case 0x1119:
    case 0x114a:
    case 0x114b: return procedure_ia64(pdb, r, id, Str::Nt);
    case 0x111a:
    case 0x111b: return il_slot(pdb, r, id, Str::Nt);
    case 0x111c:
    case 0x111d: return data(pdb, r, id, Form::F32, true);
    case 0x111e:
    case 0x112e: return frame_relative(pdb, r, id, Str::Nt);
    case 0x111f:
    case 0x112f: return local_register(pdb, r, id, Str::Nt);
    case 0x1120: return managed_slot(pdb, r, id, Str::Nt);
    case 0x1121: return managed_many_register(pdb, r, id, 8, Str::Nt);
    case 0x1122:
    case 0x1130: return managed_register_relative(pdb, r, id, Str::Nt);
    case 0x1123:
    case 0x1131: return managed_many_register(pdb, r, id, 16, Str::Nt);
    case 0x1124: return using_namespace(pdb, r, id, Str::Nt);
    case 0x1125:
    case 0x1126:
    case 0x1127:
    case 0x1128:
    case 0x1129: return reference(pdb, r, id, true);
    case 0x112a:
    case 0x112b: return managed_procedure(pdb, r, id, Str::Nt);
    case 0x112c: {
      auto t = make<TrampolineSymbol>(pdb, id);
      const int type = r.unsigned_short();
      t->trampoline_type = type <= 1 ? type : -1;
      t->thunk_size = r.unsigned_short();
      t->thunk_offset = r.unsigned_int();
      t->target_offset = r.unsigned_int();
      t->thunk_section = parse_segment(r);
      t->target_section = parse_segment(r);
      return t;
    }
    case 0x1132: {
      auto t = make<SeparatedCodeSymbol>(pdb, id);
      t->parent_pointer = r.unsigned_int();
      t->end_pointer = r.unsigned_int();
      t->length = r.unsigned_int();
      const std::uint32_t flags = r.unsigned_int();
      t->lexical_scope = (flags & 1) != 0;
      t->returns_to_parent = (flags & 2) != 0;
      t->offset = r.unsigned_int();
      t->parent_offset = r.unsigned_int();
      t->section = parse_segment(r);
      t->parent_section = parse_segment(r);
      return t;
    }
    case 0x1133:
    case 0x113e: return local(pdb, r, id);
    case 0x1134:
    case 0x1135: {
      auto t = make<PlainSymbol>(pdb, id);
      t->length = static_cast<int>(r.bytes_remaining().size());
      return t;
    }
    case 0x1136: {
      auto t = make<CoffSectionSymbol>(pdb, id);
      t->section = parse_segment(r);
      t->align = r.unsigned_byte();
      t->reserved = r.unsigned_byte();
      t->rva = r.int_value();
      t->length = r.int_value();
      t->characteristics = r.int_value();
      t->name = r.null_terminated_string();
      r.align4();
      return t;
    }
    case 0x1137: {
      auto t = make<CoffGroupSymbol>(pdb, id);
      t->length = r.int_value();
      t->characteristics = r.int_value();
      t->offset = r.unsigned_int();
      t->segment = parse_segment(r);
      t->name = r.null_terminated_string();
      r.align4();
      return t;
    }
    case 0x1138: {
      auto t = make<ExportSymbol>(pdb, id);
      t->ordinal = r.unsigned_short();
      const int flags = r.unsigned_short();
      t->constant = (flags & 0x01) != 0;
      t->data = (flags & 0x02) != 0;
      t->is_private = (flags & 0x04) != 0;
      t->no_name = (flags & 0x08) != 0;
      t->ordinal_explicit = (flags & 0x10) != 0;
      t->forwarder = (flags & 0x20) != 0;
      t->name = r.null_terminated_string();
      r.align4();
      return t;
    }
    case 0x1139: {
      auto t = make<CallSiteInfoSymbol>(pdb, id);
      t->offset = r.unsigned_int();
      t->section = parse_segment(r);
      t->padding = r.unsigned_short();  // a nonzero one is only logged
      t->type_record = type_rn(r, 32);
      r.align4();
      return t;
    }
    case 0x113a: {
      auto t = make<FrameCookieSymbol>(pdb, id);
      t->offset = r.var_sized_offset(32);
      t->register_name = reg(pdb, r.unsigned_short());
      const int type = r.unsigned_byte();
      t->cookie_type = type <= 3 ? type : -1;
      t->flags = r.unsigned_byte();
      return t;
    }
    case 0x113b: {
      auto t = make<DiscardedByLinkSymbol>(pdb, id);
      t->discarded_value = static_cast<int>(r.unsigned_int() & 0xff);
      t->file_id = r.unsigned_int();
      t->first_line = r.unsigned_int();
      // The records it holds; one that can't be framed makes this one a BadMsSymbol.
      PdbByteReader inner(r.bytes_remaining());
      for (auto& [offset, symbol] : deserialize_symbol_records(pdb, inner)) t->symbols.push_back(std::move(symbol));
      return t;
    }
    case 0x113c: return compile3(pdb, r, id);
    case 0x113d: {
      auto t = make<EnvironmentBlockSymbol>(pdb, id);
      t->flags = r.unsigned_byte();
      while (r.has_more()) {
        std::string one = r.null_terminated_string();
        if (one.empty()) break;
        t->strings.push_back(std::move(one));
      }
      r.align4();
      return t;
    }
    case 0x113f:
    case 0x1140:
    case 0x1141:
    case 0x1142:
    case 0x1143:
    case 0x1144:
    case 0x1145:
    case 0x1150:
    case 0x1157: return defined_range(pdb, r, id);
    case 0x114d:
    case 0x115d: {
      auto t = make<InlineSiteSymbol>(pdb, id);
      t->parent_pointer = r.unsigned_int();
      t->end_pointer = r.unsigned_int();
      t->inlinee = RecordNumber::parse(r, RC::Item, 32);
      if (id == 0x115d) t->invocations = r.unsigned_int();
      while (r.has_more()) {
        const InstructionAnnotation a = InstructionAnnotation::parse(r);
        if (a.opcode != InstructionAnnotation::Opcode::Invalid) t->annotations.push_back(a);
      }
      return t;
    }
    case 0x1151:
    case 0x1152:
    case 0x1162:
    case 0x1163:
    case 0x1164:
    case 0x1165: return data_hlsl(pdb, r, id);
    case 0x1153: {
      auto t = make<FileStaticSymbol>(pdb, id);
      t->type_record = type_rn(r, 32);
      t->module_filename_index = r.int_value();
      t->flags = LocalVariableFlags::parse(r);
      t->name = r.null_terminated_string();
      return t;
    }
    case 0x1154: {
      auto t = make<DpcGroupSharedSymbol>(pdb, id);
      t->type_record = type_rn(r, 32);
      t->flags = LocalVariableFlags::parse(r);
      t->data_slot = r.unsigned_short();
      t->data_offset = r.unsigned_short();
      t->name = r.null_terminated_string();
      return t;
    }
    case 0x1158: {
      auto t = make<DpcTagMapSymbol>(pdb, id);
      while (r.has_more()) {
        const std::int64_t tag = r.unsigned_int();
        const std::int64_t offset = r.unsigned_int();
        t->entries.emplace_back(tag, offset);
      }
      return t;
    }
    case 0x1159: {
      auto t = make<ArmSwitchTableSymbol>(pdb, id);
      t->base_offset = r.var_sized_offset(32);
      t->base_section = parse_segment(r);
      const int type = r.unsigned_short();
      t->switch_type = type <= 10 ? type : -1;
      t->branch_offset = r.var_sized_offset(32);
      t->table_offset = r.var_sized_offset(32);
      t->branch_section = parse_segment(r);
      t->table_section = parse_segment(r);
      t->entry_count = r.unsigned_int();
      return t;
    }
    case 0x115a:
    case 0x115b: return function_list(pdb, r, id);
    case 0x115c: {
      auto t = make<PogoInfoSymbol>(pdb, id);
      t->invocations = r.unsigned_int();
      t->dynamic_instructions = r.long_value();
      t->static_instructions = r.unsigned_int();
      t->live_instructions = r.unsigned_int();
      return t;
    }
    case 0x115e: {
      auto t = make<HeapAllocationSiteSymbol>(pdb, id);
      t->offset = r.var_sized_offset(32);
      t->section = parse_segment(r);
      t->instruction_length = r.unsigned_short();
      t->type_record = type_rn(r, 32);
      return t;
    }
    case 0x115f: {
      auto t = make<ModuleTypeReferenceSymbol>(pdb, id);
      const std::uint32_t flags = r.unsigned_int();
      t->no_type_ref = (flags & 0x01) != 0;
      t->references_z7_pch = (flags & 0x02) != 0;
      t->contains_z7_pch = (flags & 0x04) != 0;
      t->contains_z7 = (flags & 0x08) != 0;
      t->contains_zi = (flags & 0x10) != 0;
      t->references_other_module = (flags & 0x20) != 0;
      const int v0 = r.unsigned_short();
      const int v1 = r.unsigned_short();
      if (t->contains_z7) {
        t->type_stream = v0;
        if (t->references_z7_pch) t->pch_module = v1 + 1;
      } else if (!t->no_type_ref) {
        if (t->contains_zi) {
          t->type_stream = v0;
          t->id_stream = v1;
        }
        if (t->references_other_module) t->sharing_module = v0 + 1;
      }
      r.align4();
      return t;
    }
    case 0x1160: {
      auto t = make<MiniPdbReferenceSymbol>(pdb, id);
      PdbByteReader in_union = r.sub_reader(4);
      t->module_index = r.unsigned_short();
      const int flags = r.unsigned_short();
      t->local = (flags & 0x01) != 0;
      t->data = (flags & 0x02) != 0;
      t->udt = (flags & 0x04) != 0;
      t->label = (flags & 0x08) != 0;
      t->constant = (flags & 0x10) != 0;
      if (t->udt) {
        t->type_record = type_rn(in_union, 32);
      } else {
        (void)in_union.long_value();  // eight bytes from four: Java's PdbException
      }
      t->name = r.null_terminated_string();
      return t;
    }
    case 0x1161: {
      auto t = make<MapToMiniPdbSymbol>(pdb, id);
      t->from_name = r.null_terminated_wide_string();
      t->to_name = r.null_terminated_wide_string();
      r.align4();
      return t;
    }
    case 0x1166: {
      auto t = std::make_shared<UnknownSymbol>(id, false);
      t->pdb = &pdb;
      t->data = r.bytes_remaining();
      return t;
    }
    case 0x1167: {
      auto t = make<UnknownX1167Symbol>(pdb, id);
      t->value1 = r.unsigned_short();
      t->value2 = r.unsigned_short();
      t->value3 = r.unsigned_short();
      t->string = r.null_terminated_string();
      r.align4();
      return t;
    }
    case 0x1168: {
      auto t = make<UnknownX1168Symbol>(pdb, id);
      const std::int32_t count = r.int_value();
      for (std::int32_t i = 0; i < count; ++i) t->types.push_back(type_rn(r, 32));
      return t;
    }
    default: {
      auto t = std::make_shared<UnknownSymbol>(id, true);
      t->pdb = &pdb;
      t->data = r.bytes_remaining();
      return t;
    }
  }
}

}  // namespace

// --- The parts records share ---------------------------------------------------------------------

LocalVariableFlags LocalVariableFlags::parse(PdbByteReader& r) {
  LocalVariableFlags f;
  f.flags = r.unsigned_short();
  int v = f.flags;
  const auto bit = [&] {
    const bool b = (v & 1) != 0;
    v >>= 1;
    return b;
  };
  f.parameter = bit();
  f.address_taken = bit();
  f.compiler_generated = bit();
  f.aggregate_whole = bit();
  f.aggregated_part = bit();
  f.aliased = bit();
  f.alias = bit();
  f.return_value = bit();
  f.optimized_out = bit();
  f.enregistered_global = bit();
  f.enregistered_static = bit();
  return f;
}

LocalVariableAttributes LocalVariableAttributes::parse(PdbByteReader& r) {
  LocalVariableAttributes a;
  a.offset = r.unsigned_int();
  a.segment = parse_segment(r);
  a.flags = LocalVariableFlags::parse(r);
  return a;
}

std::int32_t InstructionAnnotation::decompress(PdbByteReader& r) {
  const int v = r.unsigned_byte();
  if (v < 0x80) return v;
  if ((v & 0xc0) == 0x80) return ((v & 0x3f) << 8) | r.unsigned_byte();
  if ((v & 0xe0) == 0xc0) {
    std::uint32_t out = static_cast<std::uint32_t>(v & 0x1f) << 24;
    out |= static_cast<std::uint32_t>(r.unsigned_byte()) << 16;
    out |= static_cast<std::uint32_t>(r.unsigned_byte()) << 8;
    out |= r.unsigned_byte();
    return static_cast<std::int32_t>(out);
  }
  return INT32_MIN;
}

InstructionAnnotation InstructionAnnotation::parse(PdbByteReader& r) {
  InstructionAnnotation a;
  const std::int32_t code = decompress(r);
  a.opcode = code >= 1 && code <= 0x0d ? static_cast<Opcode>(code) : Opcode::Invalid;
  if (a.opcode == Opcode::Invalid) {
    r.align4();
  } else if (a.opcode == Opcode::ChangeCodeLengthAndCodeOffset) {
    a.parameter1 = decompress(r);
    a.parameter2 = decompress(r);
  } else if (a.opcode == Opcode::ChangeLineOffset || a.opcode == Opcode::ChangeColumnEndDelta) {
    a.parameter1 = decode_signed(decompress(r));
    a.parameter2 = -1;
  } else {
    a.parameter1 = decompress(r);
    a.parameter2 = -1;
  }
  return a;
}

// --- MsSymbol ------------------------------------------------------------------------------------

std::string MsSymbol::class_name() const {
  const ClassName* c = find_class(pdb_id);
  return c != nullptr ? c->name : "AbstractMsSymbol";
}

std::string MsSymbol::type_name() const {
  const ClassName* c = find_class(pdb_id);
  return c != nullptr && c->type_name != nullptr ? c->type_name : "";
}

std::string MsSymbol::str() const {
  std::string out;
  emit(out);
  return out;
}

MsTypePtr MsSymbol::lookup(const RecordNumber& n) const { return pdb->type_record(n); }

std::string UnknownSymbol::class_name() const { return unknown ? "UnknownMsSymbol" : MsSymbol::class_name(); }

bool DataSymbol::global() const { return pdb_id == 0x0102 || pdb_id == 0x0202 || pdb_id == 0x1008 || pdb_id == 0x110d || pdb_id == 0x1021 || pdb_id == 0x111d; }

bool DataSymbol::managed() const { return pdb_id == 0x1020 || pdb_id == 0x1021 || pdb_id == 0x111c || pdb_id == 0x111d; }

bool ProcedureStartSymbol::global() const { return pdb_id == 0x0105 || pdb_id == 0x0205 || pdb_id == 0x100b || pdb_id == 0x1110 || pdb_id == 0x1147; }

const char* ProcedureStartSymbol::special_type_string() const { return pdb_id == 0x1146 || pdb_id == 0x1147 || pdb_id == 0x1156 ? "ID" : "Type"; }

const char* ProcedureStartMipsSymbol::special_type_string() const { return pdb_id == 0x1148 || pdb_id == 0x1149 ? "ID" : "Type"; }

const char* ProcedureStartIa64Symbol::special_type_string() const { return pdb_id == 0x114a || pdb_id == 0x114b ? "ID" : "Type"; }

bool UserDefinedTypeSymbol::cobol() const { return pdb_id == 0x000b || pdb_id == 0x1004 || pdb_id == 0x1109; }

// --- SymbolParser --------------------------------------------------------------------------------

std::shared_ptr<MsSymbol> parse_symbol(const Pdb& pdb, PdbByteReader& r) {
  const int id = r.unsigned_short();
  std::shared_ptr<MsSymbol> t;
  try {
    t = parse_id(pdb, r, id);
  } catch (const PdbError&) {
    t = std::make_shared<BadSymbol>(id);
  }
  t->pdb = &pdb;
  return t;
}

std::shared_ptr<MsSymbol> parse_length_and_symbol(const Pdb& pdb, PdbByteReader& r) {
  const int length = r.unsigned_short();
  PdbByteReader record = r.sub_reader(length);
  record.mark_align(2);
  return parse_symbol(pdb, record);
}

SymbolsByOffset deserialize_symbol_records(const Pdb& pdb, PdbByteReader& r) {
  SymbolsByOffset out;
  while (r.has_more()) {
    const int offset = r.index();
    out.emplace_back(offset, parse_length_and_symbol(pdb, r));
  }
  return out;
}

}  // namespace geryon::formats::pdb
