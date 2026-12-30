// The symbol records' emit methods: what toString shows of each, as Java builds it.

#include <array>

#include "emit.hh"
#include "geryon/formats/pdb/pdb.hh"
#include "geryon/formats/pdb/symbols.hh"

namespace geryon::formats::pdb {

namespace {

using emit::bytes_dump;
using emit::Delimiter;
using emit::format;
using emit::ll;
using emit::u;
using emit::ul;

const char* yes_no(bool b) { return b ? "yes" : "no"; }

/// "   Parent: %08X, End: %08X, Next: %08X\n" and "   Debug start: %08X, Debug end: %08X\n".
std::string parent_end_next(std::int64_t parent, std::int64_t end, std::int64_t next) {
  return format("   Parent: %08llX, End: %08llX, Next: %08llX\n", ul(parent), ul(end), ul(next));
}
std::string debug_range(std::int64_t start, std::int64_t end) { return format("   Debug start: %08llX, Debug end: %08llX\n", ul(start), ul(end)); }

/// "[%04X:%08X]" of a segment and offset.
std::string address(int segment, std::int64_t offset) { return format("[%04X:%08llX]", u(segment), ul(offset)); }

const char* hlsl_register_label(int v) {
  static constexpr std::array<const char*, 41> kLabels = {
      "TEMP",          "INPUT",          "OUTPUT",          "INDEXABLE_TEMP",      "IMMEDIATE32",        "IMMEDIATE64",
      "SAMPLER",       "RESOURCE",       "CONSTANT_BUFFER", "IMMEDIATE_CONSTANT_BUFFER", "LABEL",      "INPUT_PRIMITIVEID",
      "OUTPUT_DEPTH",  "NULL",           "RASTERIZER",      "OUTPUT_COVERAGE_MASK", "STREAM",            "FUNCTION_BODY",
      "FUNCTION_TABLE", "INTERFACE",     "FUNCTION_INPUT",  "FUNCTION_OUTPUT",     "OUTPUT_CONTROL_POINT_ID", "INPUT_FORK_INSTANCE_ID",
      "INPUT_JOIN_INSTANCE_ID", "INPUT_CONTROL_POINT", "OUTPUT_CONTROL_POINT", "INPUT_PATCH_CONSTANT", "INPUT_DOMAIN_POINT", "THIS_POINTER",
      "UNORDERED_ACCESS_VIEW", "THREAD_GROUP_SHARED_MEMORY", "INPUT_THREAD_ID", "INPUT_THREAD_GROUP_ID", "INPUT_THREAD_ID_IN_GROUP",
      "INPUT_COVERAGE_MASK", "INPUT_THREAD_ID_IN_GROUP_FLATTENED", "INPUT_GS_INSTANCE_ID", "OUTPUT_DEPTH_GREATER_EQUA", "OUTPUT_DEPTH_LESS_EQUAL",
      "CYCLE_COUNTER"};
  return v >= 0 && v < static_cast<int>(kLabels.size()) ? kLabels[static_cast<std::size_t>(v)] : "INVALID_REG";
}

std::string register_list(const std::vector<RegisterName>& list) {
  Delimiter ds("", ", ");
  std::string out;
  for (const RegisterName& r : list) out += ds.out(true, r.str());
  return out;
}

/// emitRangeAndGaps.
std::string range_and_gaps(const DefinedRangeSymbol& s) {
  std::string out = s.range.str() + format(", %d Gaps", static_cast<int>(s.gaps.size()));
  if (s.gaps.empty()) return out;
  out += " (startOffset, length):";
  for (const AddressGap& g : s.gaps) out += g.str();
  return out;
}

/// The command block Compile2 and the environment block show: name and value pairs, nothing where
/// the count is odd.
std::string command_block(const std::vector<std::string>& strings, const char* heading) {
  if ((strings.size() & 1) != 0) return {};
  std::string out = heading;
  for (std::size_t i = 0; i < strings.size(); i += 2) out += "   " + strings[i] + " = '" + strings[i + 1] + "'\n";
  return out;
}

}  // namespace

const char* language_label(int value) {
  static constexpr std::array<const char*, 17> kLabels = {"C",      "C++",    "FORTRAN", "MASM",        "Pascal", "Basic", "COBOL", "LINK", "CVTRES",
                                                          "CVTPGD", "C#",     "VisualBasic", "ILASM", "Java", "JScript", "MSIL", "HLSL"};
  return value >= 0 && value < static_cast<int>(kLabels.size()) ? kLabels[static_cast<std::size_t>(value)] : "???";
}

std::string RegisterName::str() const { return register_name(pdb->target_processor(), number); }

std::string ProcedureFlags::str() const {
  Delimiter ds("", ", ");
  std::string out = "Flags: ";
  out += ds.out(frame_pointer_present(), "Frame Ptr Present");
  out += ds.out(interrupt_return(), "Interrupt");
  out += ds.out(far_return(), "FAR");
  out += ds.out(does_not_return(), "Never Return");
  out += ds.out(label_not_reached(), "Not Reached");
  out += ds.out(custom_calling_convention(), "Custom Calling Convention");
  out += ds.out(no_inline(), "Do Not Inline");
  out += ds.out(optimized_debug_info(), "Optimized Debug Info");
  return out;
}

void LocalVariableFlags::emit(std::string& out) const {
  out.insert(0, parameter ? "Param: " : "Local: ");
  Delimiter ds(" ", ", ");
  out += ds.out(address_taken, "Address Taken");
  out += ds.out(compiler_generated, "Compiler Generated");
  out += ds.out(aggregate_whole, "aggregate");
  out += ds.out(aggregated_part, "aggregated");
  out += ds.out(aliased, "aliased");
  out += ds.out(alias, "alias");
  out += ds.out(return_value, "return value");
  out += ds.out(optimized_out, "optimized away");
  if (enregistered_global) {
    out += ds.out(true, enregistered_static ? "file static" : "global");
  } else if (enregistered_static) {
    out += ds.out(true, "static local");
  }
}

void LocalVariableAttributes::emit(std::string& out) const {
  flags.emit(out);
  out.insert(0, address(segment, offset) + ": ");
}

std::string AddressRange::str() const {
  return format("   Range: [%04X:%08llX] - [%04X:%08llX]", u(section_start), ul(start_offset), u(section_start), ul(start_offset + length));
}

std::string AddressGap::str() const { return format(" (%04X, %X)", u(gap_start_offset), u(length)); }

std::string InstructionAnnotation::str() const {
  static constexpr std::array<const char*, 14> kLabels = {"Illegal",     "Offset",    "CodeOffsetBase", "CodeOffset",     "CodeLength",
                                                          "File",        "LineOffset", "LineEndDelta",  "RangeKind",      "ColumnStart",
                                                          "ColumnEndDelta", "CodeOffsetAndLineOffset", "CodeLengthAndCodeOffset", "ColumnEnd"};
  const std::string label = std::string("  ") + kLabels[static_cast<std::size_t>(opcode)];
  if (opcode == Opcode::ChangeCodeLengthAndCodeOffset) return label + format(" %llx %llx", ul(parameter1), ul(parameter2));
  if (opcode == Opcode::ChangeCodeOffsetAndLineOffset) return label + format(" %llx %llx", ul((parameter1 >> 4) & 0x0fffffff), ul(parameter1 & 0x0f));
  return label + format(" %x", u(static_cast<std::int32_t>(parameter1)));
}

// --- The records ---------------------------------------------------------------------------------

void MsSymbol::emit(std::string& out) const { out += "NotImplemented(" + class_name() + ")"; }

void BadSymbol::emit(std::string& out) const {
  if (!out.empty()) out.insert(0, " ");
  out.insert(0, format("BAD_SYMBOL: ID=0X%04X", u(bad_id)));
}

std::string UnknownSymbol::type_name() const { return unknown ? format("UNKNOWN_SYMBOL (0X%04X)", u(pdb_id)) : MsSymbol::type_name(); }

void UnknownSymbol::emit(std::string& out) const { out += type_name() + ": Bytes:" + bytes_dump(data); }

void PlainSymbol::emit(std::string& out) const {
  switch (pdb_id) {
    case 0x0007: out += format("Skip Record, Length = 0x%X", u(length)); break;
    case 0x0402: out += format("Align Record, Length = 0x%X", u(length)); break;
    case 0x0008:
    case 0x000a: out += type_name() + format(", Length = 0x%X", u(length)); break;
    case 0x1134:
    case 0x1135: out += type_name() + format(": <NO API DETAILS, %d BYTES>", length); break;
    default: out += type_name(); break;
  }
}

void DataSymbol::emit(std::string& out) const {
  // DataSymbolInternals.emit: the token's number, or the type.
  out += type_name();
  const DataSymbolInternals& d = internals;
  if (d.emit_token) {
    out += ": " + address(d.segment, d.offset) + format(", Token: %08X, ", u(d.type_record.number)) + d.name;
  } else {
    out += ": " + address(d.segment, d.offset) + ", Type: " + text(lookup(d.type_record)) + ", " + d.name;
  }
}

void Public16Symbol::emit(std::string& out) const { out += type_name() + ": " + address(segment, offset) + ", Type: " + text(lookup(type_record)) + ", " + name; }

void Public32Symbol::emit(std::string& out) const { out += type_name() + ": " + address(segment, offset) + format(", Flags: %08llx, ", ul(flags)) + name; }

void ProcedureStartSymbol::emit(std::string& out) const {
  // The special type string, then the internals' prefix inserted before it and their postfix
  // appended, then the type name inserted at the front.
  out += special_type_string();
  const std::string prefix = ": " + address(segment, offset) + format(", Length: %08llX, ", ul(procedure_length));
  std::string postfix = ": " + text(lookup(type_record)) + ", " + name + "\n";
  postfix += parent_end_next(parent_pointer, end_pointer, next_pointer);
  postfix += debug_range(debug_start_offset, debug_end_offset);
  postfix += flags.str();
  out.insert(0, prefix);
  out += postfix;
  out.insert(0, type_name());
}

void ProcedureStartMipsSymbol::emit(std::string& out) const {
  // As ProcedureStartSymbol's, the name not shown.
  out += special_type_string();
  const std::string prefix = ": " + address(segment, offset) + format(", Length: %08llX, ", ul(procedure_length));
  std::string postfix = ": " + text(lookup(type_record)) + ", ";
  postfix += parent_end_next(parent_pointer, end_pointer, next_pointer);
  postfix += debug_range(debug_start_offset, debug_end_offset);
  postfix += format("   Reg Save: %08llX, FP Save: %08llX, Int Offset: %08llX, FP Offset: %08llX\n", ul(integer_register_save_mask),
                    ul(floating_point_register_save_mask), ul(integer_register_save_offset), ul(floating_point_register_save_offset));
  postfix += "   Return Reg: " + return_register.str() + ", Frame Reg: " + frame_pointer_register.str() + "\n";
  out.insert(0, prefix);
  out += postfix;
  out.insert(0, type_name());
}

void ProcedureStartIa64Symbol::emit(std::string& out) const {
  out += type_name() + ": " + address(segment, offset) + format(", Length: %08llX, ", ul(procedure_length)) + special_type_string() + ": " +
         text(lookup(type_record)) + ", ";
  out += name;
  out += parent_end_next(parent_pointer, end_pointer, next_pointer);
  out += debug_range(debug_start_offset, debug_end_offset);
  out += "   " + flags.str() + "\n";
  out += "   Return Reg: " + return_register.str() + "\n";
}

void ManagedProcedureSymbol::emit(std::string& out) const {
  out += type_name() + ": " + address(segment, offset) + format(", Length: %08llX, Token: %lld, ", ul(procedure_length), ll(token));
  out += name;
  out += parent_end_next(parent_pointer, end_pointer, next_pointer);
  out += debug_range(debug_start_offset, debug_end_offset);
  out += "   " + flags.str() + "\n";
  out += "   Return Reg: " + return_register.str() + "\n";
}

void ThunkSymbol::emit(std::string& out) const {
  static constexpr std::array<const char*, 7> kLabels = {"", "Type: Adjustor", "Type: VCall", "Type: 03", "Type: 04", "Type: 05", "Type: 06"};
  const std::string label = kLabels[static_cast<std::size_t>(ordinal)];
  out += type_name() + ": " + address(segment, offset) + format(", Length: %08X, ", u(length)) + name + "\n";
  out += format("   Parent: %08llX, End: %08llX, Next: %08llX\n", ul(parent_pointer), ul(end_pointer), ul(next_pointer));
  switch (ordinal) {
    case Ordinal::NoType: break;
    case Ordinal::Adjustor: out += "   " + label + format(", Delta: %d, Target: ", variant) + variant_string + "\n"; break;
    case Ordinal::VCall: out += "   " + label + format(", Table Entry: %d\n", variant); break;
    default: out += "   " + label + "\n"; break;
  }
}

void BlockSymbol::emit(std::string& out) const {
  out += type_name();
  out += ": " + address(segment, offset) + format(", Length: %08llX, ", ul(length)) + name + "\n";
  out += format("   Parent: %08llX, End: %08llX\n", ul(parent_pointer), ul(end_pointer));
}

void WithSymbol::emit(std::string& out) const {
  out += type_name();
  out += ": " + address(segment, offset) + format(", Length: %08llX, ", ul(length)) + expression + "\n";
  out += format("   Parent: %08llX, End: %08llX\n", ul(parent_pointer), ul(end_pointer));
}

void LabelSymbol::emit(std::string& out) const { out += type_name() + ": " + address(segment, offset) + ", " + name + " " + flags.str() + "\n"; }

void ThreadStorageSymbol::emit(std::string& out) const {
  out += type_name();
  out += ": " + address(segment, offset) + ", Type: " + text(lookup(type_record)) + ", " + name;
}

void ReferenceSymbol::emit(std::string& out) const {
  out += type_name();
  out += format(": %08llX: (%4d, %08llX)", ul(sum_name), module_index, ul(offset_actual_symbol));
  if (name) out += " " + *name;
}

void UserDefinedTypeSymbol::emit(std::string& out) const {
  out += type_name();
  out += ": " + lookup(type_record)->str() + ", " + name;
}

void ConstantSymbol::emit(std::string& out) const { out += type_name() + ": Type: " + lookup(type_record)->str() + ", Value: " + value.str() + ", " + name; }

void BasePointerRelativeSymbol::emit(std::string& out) const {
  out += type_name() + format(": [%08llX], Type: ", ul(offset)) + text(lookup(type_record)) + ", " + name;
}

void RegisterRelativeSymbol::emit(std::string& out) const {
  out += type_name() + ": " + register_name.str() + format("+%08llX, Type: ", ul(offset)) + text(lookup(type_record)) + ", " + name;
}

void RegisterSymbol::emit(std::string& out) const {
  out += type_name() + ": ";
  if (pdb_id == 0x0002) {  // REGISTER_16: the high register only where it isn't none
    if (!register_name.none()) out += register_name.str() + ":";
    out += register2.str();
  } else {
    out += register_name.str();
  }
  out += ", Type: " + text(lookup(type_record)) + ", " + name;
}

void ManyRegisterVariableSymbol::emit(std::string& out) const {
  out += type_name() + ": " + register_list(registers) + " " + text(lookup(type_record)) + " " + name;
}

void ObjectNameSymbol::emit(std::string& out) const { out += type_name() + format(": Signature: %lld, ", ll(signature)) + name; }

void UsingNamespaceSymbol::emit(std::string& out) const { out += type_name() + ": " + name; }

void VirtualFunctionTableSymbol::emit(std::string& out) const {
  out += type_name() + ": " + address(segment, offset) + ", " + lookup(path_type)->str() + ":" + lookup(root_type)->str();
}

void ChangeExecutionModelSymbol::emit(std::string& out) const {
  const char* label = "UNKNOWN MODEL";
  switch (model) {
    case 0x00: label = "DATA"; break;
    case 0x01: label = "JUMPTABLE"; break;
    case 0x02: label = "DATAPAD"; break;
    case 0x20: label = "NATIVE"; break;
    case 0x21: label = "COBOL"; break;
    case 0x22: label = "CODEPAD"; break;
    case 0x23: label = "CODE"; break;
    case 0x30: label = "SQL"; break;
    case 0x40: label = "PCODE"; break;
    case 0x41: label = "PCODE for the Mac"; break;
    case 0x42: label = "PCODE for the Mac (Native Entry Point)"; break;
    case 0x50: label = "JAVAINT"; break;
    default: break;
  }
  out += type_name() + format(":\n   segment, offset = %04X:%08llX, model = ", u(segment), ul(offset)) + label;
  switch (model) {
    case 0x21:
      out += "\n";
      switch (subtype) {
        case 0x00: out += "   don't stop until next execution model\n"; break;
        case 0x01: out += "   inter-segment perform - treat as single call instruction\n"; break;
        case 0x02: out += "   false call - step into even with F10\n"; break;
        case 0x03: out += format("   call to EXTCALL - step into %d call levels\n", flag); break;
        default: out += format("   UNKNOWN COBOL CONTROL 0x%04X\n", u(subtype)); break;
      }
      break;
    case 0x40:
      out += "\n";
      out += format("offsetToPcodeFunctionTable = %08llX, offsetToSegmentPcodeInformation = %08llX\n", ul(offset_pcode_function_table),
                    ul(offset_segment_pcode_information));
      break;
    case 0x41:
    case 0x42: out += format("callTable = %08llX, segment = %08X\n", ul(offset_function_table), u(segment_function_table)); break;
    case 0xff: out += format(" = %04X\n", u(model_value)); break;
    default: break;
  }
}

void Compile2Symbol::emit(std::string& out) const {
  out += type_name();
  out += ":\n   Language: ";
  out += language_label(language);
  out += "\n   Target Processor: ";
  out += label(processor);
  out += std::string("\n   Compiled for edit and continue: ") + yes_no(edit_and_continue);
  out += std::string("\n   Compiled without debugging info: ") + yes_no(no_debug_info);
  out += std::string("\n   Compiled with LTCG: ") + yes_no(ltcg);
  out += std::string("\n   Compiled with /bzalign: ") + yes_no(bzalign);
  out += std::string("\n   Managed code present: ") + yes_no(managed);
  out += std::string("\n   Compiled with /GS: ") + yes_no(gs);
  out += std::string("\n   Compiled with /hotpatch: ") + yes_no(hotpatch);
  out += std::string("\n   Converted by CVTCIL: ") + yes_no(cvtcil);
  out += std::string("\n   Microsoft Intermediate Language Module: ") + yes_no(msil_module);
  out += format("\n   Frontend Version: Major = %d, Minor = %d, Build = %d", front_major, front_minor, front_build);
  out += format("\n   Backend Version: Major = %d, Minor = %d, Build = %d", back_major, back_minor, back_build);
  out += "\n   Version String:" + version;
  out += command_block(strings, "\nCommand block: \n");
}

void Compile3Symbol::emit(std::string& out) const {
  out += type_name();
  out += ":\n   Language: ";
  out += language_label(language);
  out += "\n   Target Processor: ";
  out += label(processor);
  out += std::string("\n   Compiled for edit and continue: ") + yes_no(edit_and_continue);
  out += std::string("\n   Compiled without debugging info: ") + yes_no(no_debug_info);
  out += std::string("\n   Compiled with LTCG: ") + yes_no(ltcg);
  out += std::string("\n   Compiled with /bzalign: ") + yes_no(bzalign);
  out += std::string("\n   Managed code present: ") + yes_no(managed);
  out += std::string("\n   Compiled with /GS: ") + yes_no(gs);
  out += std::string("\n   Compiled with /hotpatch: ") + yes_no(hotpatch);
  out += std::string("\n   Converted by CVTCIL: ") + yes_no(cvtcil);
  out += std::string("\n   Microsoft Intermediate Language Module: ") + yes_no(msil_module);
  out += std::string("\n   Compiled with /sdl: ") + yes_no(sdl);
  out += std::string("\n   Compiled with Profile Guided Optimization (PGO): ") + yes_no(pgo);
  out += std::string("\n   .EXP module: ") + yes_no(exp_module);
  out += format("\n   Frontend Version: Major = %d, Minor = %d, Build = %d, QFE = %d", front_major, front_minor, front_build, front_qfe);
  out += format("\n   Backend Version: Major = %d, Minor = %d, Build = %d, QFE = %d", back_major, back_minor, back_build, back_qfe);
  out += "\n   Version String:" + version;
  out += "\n";
}

void CompileFlagsSymbol::emit(std::string& out) const {
  out += type_name();
  out += ":\n   Language: ";
  out += language_label(language);
  out += "\n   Target Processor: ";
  out += label(processor);
  out += format("\n   Floating-point precision: %d", floating_precision);
  out += format("\n   Floating-point package: %d", float_package);
  out += format("\n   Ambiant data: %d", ambient_data);
  out += format("\n   Ambiant code: %d", ambient_code);
  // Java shows the 32-bit flag as whether p-code is present.
  out += std::string("\n   PCode present: ") + yes_no(compiled_32bit);
  out += "\n   Version String:" + version;
  out += "\n";
}

void FunctionListSymbol::emit(std::string& out) const {
  out += type_name() + format(": Count: %d", count);
  Delimiter ds("", ", ");
  for (std::int32_t i = 0; i < count; ++i) {
    if (i % 4 == 0) out += "\n";
    const auto at = static_cast<std::size_t>(i);
    out += ds.out(true, text(lookup(functions[at])) + format(" (%d, args) ", invocation_counts[at]));
  }
}

void IntermediateLanguageSlotSymbol::emit(std::string& out) const {
  out += type_name() + format(": [%08llX], Type: ", ul(slot_index)) + text(lookup(type_record)) + ", " + name;
}

void FramePointerRelativeSymbol::emit(std::string& out) const {
  std::string mine = std::to_string(type_record.number);
  attributes.emit(mine);
  out += type_name() + format(": [%08llX], ", ul(offset)) + mine + " " + name;
}

void LocalRegisterSymbol::emit(std::string& out) const {
  std::string mine = std::to_string(type_record.number);
  attributes.emit(mine);
  out += type_name() + ": " + register_name.str() + ", " + mine + " " + name;
}

void ManagedRegisterRelativeSymbol::emit(std::string& out) const {
  std::string mine = std::to_string(type_record.number);
  attributes.emit(mine);
  out += type_name() + ": " + register_name.str() + format("+%08llX, ", ul(offset)) + mine + ", " + name;
}

void ManagedManyRegisterSymbol::emit(std::string& out) const {
  out += type_name() + ": " + register_list(registers) + " " + text(lookup(type_record)) + " " + name;
}

void ManagedSlotSymbol::emit(std::string& out) const {
  std::string mine = std::to_string(type_record.number);
  attributes.emit(mine);
  out += type_name() + format(": %lld, ", ll(slot_index)) + mine + " " + name;
}

void LocalSymbol::emit(std::string& out) const {
  std::string mine = format("%08X ", u(type_record.number));
  flags.emit(mine);
  out += type_name() + ": " + mine + ", " + name;
}

void DataHlslSymbol::emit(std::string& out) const {
  out += type_name();
  out += ": Type: " + text(lookup(type_record)) + ". " + hlsl_register_label(register_type) + "\n";
  if (extended) {
    out += format("   register index = %lld, base data offset start = %lld, bind space = %lld, bind slot = %lld\n", ll(register_index), ll(data_offset),
                  ll(bind_space), ll(bind_slot));
  } else {
    out += format("   base data: slot = %lld offset = %lld, texture slot = %lld, sampler slot = %lld, UAV slot = %lld\n", ll(data_slot), ll(data_offset),
                  ll(texture_slot_start), ll(sampler_slot_start), ll(uav_slot_start));
  }
}

void DefinedRangeSymbol::emit(std::string& out) const {
  switch (pdb_id) {
    case 0x113f:  // DEFRANGE: an int's %04X
      out += type_name() + format(": DIA program NI: %04X, ", u(static_cast<std::int32_t>(program))) + range_and_gaps(*this);
      break;
    case 0x1140: out += type_name() + format(": offset at %04llX, DIA Program NI: %04llX, ", ul(offset_in_parent), ul(program)) + range_and_gaps(*this); break;
    case 0x1141: out += type_name() + ":" + attribute.str() + " " + register_name.str() + range_and_gaps(*this); break;
    case 0x1142: out += type_name() + format(": FrameOffset: %04llX ", ul(frame_offset)) + range_and_gaps(*this); break;
    case 0x1143:
      out += type_name() + format(": offset at %04llX: ", ul(offset_in_parent)) + attribute.str() + " " + register_name.str() + range_and_gaps(*this);
      break;
    case 0x1144: out += type_name() + format(": FrameOffset: %04llX FULL_SCOPE", ul(frame_offset)); break;
    case 0x1145:
      out += type_name() + ": [" + register_name.str() + format(" + %04X]", u(base_register_offset));
      if (spilled_udt_member) out += format(" spilledUserDefinedTypeMember offset at %lld", ll(offset_in_parent));
      out += range_and_gaps(*this);
      break;
    default: {  // the register dimensionality ones
      static constexpr std::array<const char*, 4> kSpaces = {"DATA", "SAMPLER", "RESOURCE", "RWRESOURCE"};
      out += type_name() + ": " + register_name.str() + format(", RegisterIndices = %d, ", register_indices);
      out += memory_space >= 0 ? kSpaces[static_cast<std::size_t>(memory_space)] : "INVALID MEMORY SPACE";
      out += range_and_gaps(*this);
      for (const std::int32_t v : dimensional_offsets) out += format(" %d", v);
      break;
    }
  }
}

void AnnotationSymbol::emit(std::string& out) const {
  out += type_name() + ": " + address(segment, offset) + "\n";
  int count = 0;
  for (const std::string& s : annotations) out += format("%5d: ", count++) + s + "\n";
}

void ArmSwitchTableSymbol::emit(std::string& out) const {
  static constexpr std::array<const char*, 11> kTypes = {"signed byte",       "unsigned byte",      "signed two byte",
                                                         "unsigned two byte", "signed four byte",   "unsigned four byte",
                                                         "pointer",           "unsigned byte scaled by two", "unsigned two byte scaled by two",
                                                         "signed byte scaled by two", "signed two byte scaled by two"};
  out += type_name();
  out += ":\n";
  out += "   Base address:   " + address(base_section, base_offset) + "\n";
  out += "   Branch address: " + address(branch_section, branch_offset) + "\n";
  out += "   Table address:  " + address(table_section, table_offset) + "\n";
  out += format("   Entry count = %lld\n", ll(entry_count));
  out += std::string("   Switch entry type = ") + (switch_type >= 0 ? kTypes[static_cast<std::size_t>(switch_type)] : "unknown return") + "\n";
}

void RecordReferenceSymbol::emit(std::string& out) const {
  out += type_name() + ": " + text(lookup(record));
  if (pdb_id == 0x114c) out += "\n";  // BUILDINFO
}

void DpcTagMapSymbol::emit(std::string& out) const {
  out += type_name() + format(": %d entries", static_cast<int>(entries.size()));
  for (const auto& [tag, offset] : entries) out += ", " + format("(%lld, %llX)", ll(tag), ul(offset));
  out += "\n";
}

void DiscardedByLinkSymbol::emit(std::string& out) const {
  static constexpr std::array<const char*, 3> kReasons = {"Unknown", "Not selected", "Not referenced"};
  out += type_name() + ": ";
  if (discarded_value == 0) {
    out += format("(%02X)", u(discarded_value));
  } else {
    out += discarded_value <= 2 ? kReasons[static_cast<std::size_t>(discarded_value)] : "";
  }
  // Java compares the file id with an int's 0xffffffff, -1, which a long read unsigned never is.
  out += format(", FileId: %08llX", ul(file_id));
  out += format(", Line: %8lld", ll(first_line));
  out += "\n";
  for (const MsSymbolPtr& s : symbols) out += s->str() + "\n";
}

void EntryThisSymbol::emit(std::string& out) const {
  out += type_name();
  out += format(", 'this' symbol: %02x", u(this_symbol));
  out += format("; byte length of remaining data = %d", bytes_remaining);
}

void EnvironmentBlockSymbol::emit(std::string& out) const {
  out += type_name();
  out += ":\n";
  out += "Compiled for edit and continue: no\n";  // Java never sets the flag it shows
  out += command_block(strings, "Command block: \n");
}

void ExportSymbol::emit(std::string& out) const {
  out += type_name() + format(": Ordinal = %d", ordinal) + (ordinal_explicit ? "" : " (implicit)") + ", ";
  out += constant ? "CONSTANT, " : "";
  out += data ? "DATA, " : "";
  out += is_private ? "PRIVATE, " : "";
  out += no_name ? "NONAME, " : "";
  out += forwarder ? "FORWARDER, " : "";
  out += name;
}

void FrameProcedureSymbol::emit(std::string& out) const {
  out += type_name() + ":\n";
  out += format("   Frame size = %08llX bytes\n", ul(frame_length));
  out += format("   Pad size = %08llX bytes\n", ul(padding_length));
  out += format("   Offset of pad in frame = %08llX\n", ul(padding_offset));
  out += format("   Size of callee save registers = %08llX\n", ul(callee_save_length));
  out += format("   Address of exception handler = %04X:%08llX\n", u(exception_handler_section), ul(exception_handler_offset));
  out += "   Function info: ";
  static constexpr std::array<const char*, 14> kLow = {"alloca ",   "setjmp ",  "longjmp ",           "inlasm ",     "eh  ",           "inl_specified ", "seh ",
                                                       "naked ",    "gschecks ", "asynceh ",          "gsnostackordering ", "wasinlined ", "strict_gs_check ", "safebuffers "};
  for (int bit = 0; bit < 14; ++bit) out += flag(bit) ? kLow[static_cast<std::size_t>(bit)] : "";
  out += flag(18) ? "pgo_on " : "";
  out += flag(19) ? "valid_pgo_counts " : "invalid_pgo_counts ";
  out += flag(20) ? "opt_for_speed " : "";
  out += "Local=" + local_base_pointer.str() + " ";
  out += "Param=" + parameter_pointer.str() + " ";
  out += flag(21) ? "guardcf " : "";
  out += flag(22) ? "guardcfw " : "";
  out += format("(%08llX)", ul(flags));
}

void FileStaticSymbol::emit(std::string& out) const {
  std::string mine = format("%08X ", u(type_record.number));
  flags.emit(mine);
  out += type_name() + ": " + mine + ", " + name;
  out += "\n   Mod: ";
  out += pdb->names().name_at(module_filename_index).value_or("null");
}

void FrameCookieSymbol::emit(std::string& out) const {
  static constexpr std::array<const char*, 4> kTypes = {"COPY", "XOR_SP", "XOR_BP", "XOR_R13"};
  out += type_name() + ": " + register_name.str() + format("+%08llX, Type: ", ul(offset)) + (cookie_type >= 0 ? kTypes[static_cast<std::size_t>(cookie_type)] : "invalid") +
         format(", %02X", u(flags));
}

void HeapAllocationSiteSymbol::emit(std::string& out) const {
  out += type_name() + ": " + address(section, offset) + format(", instruction length = %d, type = ", instruction_length) + text(lookup(type_record)) + "\n";
}

void CallSiteInfoSymbol::emit(std::string& out) const { out += type_name() + ": " + address(section, offset) + ", Type = " + text(lookup(type_record)) + "\n"; }

void InlineSiteSymbol::emit(std::string& out) const {
  out += type_name();
  out += format(": Parent: %08llX,  End: %08llX, ", ul(parent_pointer), ul(end_pointer));
  if (pdb_id == 0x115d) out += format("PGO Edge Count: %lld, ", ll(invocations));
  out += "Inlinee: " + text(lookup(inlinee)) + "\n";
  int count = 0;
  for (const InstructionAnnotation& a : annotations) {
    // A line break before the fifth, then before every fifth after: Java resets after counting.
    if (count++ == 4) {
      out += "\n";
      count = 0;
    }
    out += a.str();
  }
}

void DpcGroupSharedSymbol::emit(std::string& out) const {
  std::string mine = std::to_string(type_record.number);
  flags.emit(mine);
  out += type_name() + ": " + mine + format(" base data: slot = %d offset = %d, ", data_slot, data_offset) + name;
}

void MapToMiniPdbSymbol::emit(std::string& out) const { out += type_name() + ": " + from_name + " -> " + to_name + "\n"; }

void MiniPdbReferenceSymbol::emit(std::string& out) const {
  out += type_name() + ": ";
  if (udt) {
    out += format("(UDT) moduleIndex = %04X, TypeInformation = ", u(module_index)) + text(lookup(type_record)) + ", " + name + "\n";
    return;
  }
  // Never reached: the other forms don't parse (see the struct).
  std::string kind = local ? "local" : "global";
  kind += data ? " data" : label ? " label" : constant ? " const" : " func";
  out += "(" + kind + ")" + format(" moduleIndex = %04X, coffSection = %X, ", u(module_index), 0U) + name + "\n";
}

void ModuleTypeReferenceSymbol::emit(std::string& out) const {
  out += type_name() + ": ";
  if (no_type_ref) {
    out += "No TypeRef";
  } else if (contains_z7) {
    out += format("/Z7 TypeRef, StreamNumber=%04X", u(type_stream));
    if (contains_z7_pch) out += ", own PCH types";
    if (references_z7_pch) out += format(", reference PCH types in Module %04X", u(pch_module));
  } else {
    out += "/Zi TypeRef";
    if (contains_zi) out += format(", StreamNumber=%04X (type), StreamNumber=%04X (ID)", u(type_stream), u(id_stream));
    if (references_other_module) out += format(", shared with Module %04X", u(sharing_module));
  }
  out += "\n";
}

void OemDefinedSymbol::emit(std::string& out) const {
  // SSOEMID: c6ea3fc9-59b3-49d6-bc25-0902bbabb460; only its user data is shown.
  static constexpr PdbByteReader::Guid kSsOemId{0xc6ea3fc9, 0x59b3, 0x49d6, {0xbc, 0x25, 0x09, 0x02, 0xbb, 0xab, 0xb4, 0x60}};
  out += type_name() + ": " + oem_id.str() + ", Type " + text(lookup(type_record)) + "\n";
  if (oem_id == kSsOemId) {
    for (const std::int64_t v : user_data) out += format("   %08llX\n", ul(v));
  }
}

void CoffGroupSymbol::emit(std::string& out) const {
  out += type_name() + ": " + address(segment, offset) + format(", Length = %08X, Characteristics = %08X, ", u(length), u(characteristics)) + name;
}

void CoffSectionSymbol::emit(std::string& out) const {
  out += type_name() +
         format(": [%04X], RVA = %08x, Length = %08X, Align = %08X, Characteristics = %08X, ", u(section), u(rva), u(length), u(align), u(characteristics)) + name;
}

void PogoInfoSymbol::emit(std::string& out) const {
  out += type_name() + ":\n";
  out += format("Call Count: %lld\n", ll(invocations));
  out += format("Dynamic Instruction Count: %lld\n", ll(dynamic_instructions));
  out += format("Number of Instructions: %lld\n", ll(static_instructions));
  out += format("Number of Live Instructions: %lld\n", ll(live_instructions));
}

void ReturnDescriptionSymbol::emit(std::string& out) const {
  static constexpr std::array<const char*, 7> kStyles = {"void return",
                                                         "return data in registers",
                                                         "indirected caller-allocated near",
                                                         "indirect caller-allocated far",
                                                         "indirect returnee allocated near",
                                                         "indirect returnee allocated far",
                                                         "unused"};
  out += type_name() + ", ";
  out += style >= 0 ? kStyles[static_cast<std::size_t>(style)] : "unknown return";
  out += varargs_right_to_left ? ", varargs right-to-left" : ", varargs left-to-right";
  out += returnee_cleans_stack ? ", returnee cleans stack" : ", caller cleans stack";
  out += format("; byte length of remaining method data = %d", bytes_remaining);
}

void SeparatedCodeSymbol::emit(std::string& out) const {
  out += type_name() + ": " + address(section, offset) + format(", Length: %08llX, ", ul(length));
  out += format("Parent: %08llX, End: %08llX\n", ul(parent_pointer), ul(end_pointer));
  out += "   Parent scope beings: " + address(parent_section, parent_offset) + "\n";
  out += "   Separated code flags:";
  out += lexical_scope ? " lexscope" : "";
  out += returns_to_parent ? " retparent" : "";
}

void StartSearchSymbol::emit(std::string& out) const { out += format("Start search for segment 0x%X at 0x%llX", u(segment), ul(start_symbol)); }

void StaticLinkSymbol::emit(std::string& out) const {
  out += type_name() + format(": framesize = %08llX, offset = %08llX, register = ", ul(frame_size), ul(offset)) + register_name.str();
}

void TrampolineSymbol::emit(std::string& out) const {
  static constexpr std::array<const char*, 2> kTypes = {"Incremental", "BranchIsland"};
  out += type_name();
  out += ": subtype ";
  out += trampoline_type >= 0 ? kTypes[static_cast<std::size_t>(trampoline_type)] : "<unknown subtype>";
  out += format(", code size = %d bytes\n", thunk_size);
  out += "   Thunk address: " + address(thunk_section, thunk_offset) + "\n";
  out += "   Thunk target:  " + address(target_section, target_offset) + "\n";
}

void UnknownX1167Symbol::emit(std::string& out) const {
  out += type_name();
  out += format("\nunknownUnsignedShort1: %04X", u(value1));
  out += format("\nunknownUnsignedShort2: %04X", u(value2));
  out += format("\nunknownUnsignedShort3: %04X", u(value3));
  out += "\nString: " + string;
}

void UnknownX1168Symbol::emit(std::string& out) const {
  out += type_name();
  out += ": Type List: {";
  Delimiter ds("", ", ");
  for (const RecordNumber& n : types) out += ds.out(true, lookup(n)->str());
  out += "}\n";
}

}  // namespace geryon::formats::pdb
