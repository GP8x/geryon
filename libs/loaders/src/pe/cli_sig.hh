#pragma once

// .NET's CLI blobs as Ghidra's ghidra.app.util.bin.format.pe.cli.blobs reads them: the
// signatures (method, field, local, property, type, constant ...), custom attributes and marshal
// specs, each with the data type that replaces its generic blob in the #Blob stream, and the
// types a method's prototype takes from its signature. Method bodies' headers too
// (pe.cli.methods).

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "geryon/loaders/bytes.hh"
#include "pe/cli.hh"

namespace geryon::loaders::pe::cli {

/// InvalidInputException: a type code CliElementType doesn't have.
class InvalidInput : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// CliElementType.toString: the enum constant's name, or none.
[[nodiscard]] const char* element_name(int code);

struct SigType;
using SigTypePtr = std::shared_ptr<SigType>;

/// CliCustomMod.
struct CustomMod {
  int cmod = 0;
  std::int64_t encoded = 0;
  int size = 0;
};
/// CliTypeBase (a CliParam or CliRetType): its modifiers, then its type.
struct TypeBase {
  std::uint64_t offset = 0;
  enum class Mod : std::uint8_t { Custom, Constraint, ByRef };
  std::vector<std::pair<Mod, CustomMod>> mods;
  SigTypePtr type;
};
/// CliArrayShape: each coded integer's size.
struct ArrayShape {
  int rank_bytes = 0, num_sizes_bytes = 0, num_lo_bounds_bytes = 0;
  std::vector<int> size_bytes, lo_bound_bytes;
};
/// The method signatures' shape (CliTypeFnPtr's, and the method sigs').
struct MethodShape {
  std::uint64_t offset = 0;
  int flags = 0;
  int generic_count = 0, generic_bytes = 0, count_bytes = 0;
  std::optional<TypeBase> ret;
  std::vector<std::optional<TypeBase>> params;
  int sentinel = -1;
};
/// A CliSigType.
struct SigType {
  enum class Kind : std::uint8_t { Primitive, Array, Class, FnPtr, GenericInst, VarOrMvar, Ptr, SzArray, ValueType };
  Kind kind = Kind::Primitive;
  int base = 0;  ///< baseTypeCode
  std::uint64_t offset = 0;
  int bytes = 0, count_bytes = 0;
  std::int64_t encoded = 0;
  int first = 0;
  std::vector<CustomMod> mods;
  std::vector<SigTypePtr> types;  ///< an array's, pointer's or SzArray's element; a generic's arguments
  ArrayShape shape;
  std::shared_ptr<MethodShape> fn;
};

/// A blob, read as one of its kinds.
struct Sig {
  enum class Kind : std::uint8_t { MethodDef, MethodRef, StandAloneMethod, Field, LocalVar, Property, TypeSpec, MethodSpec, Constant, CustomAttrib, MarshalSpec, Assembly, AssemblyRef };
  Kind kind = Kind::MethodDef;
  Blob blob;
  MethodShape method;                  ///< the method kinds and Property
  std::optional<TypeBase> field;       ///< FieldSig's type
  bool prolog_ok = true;               ///< FieldSig, LocalVarSig, MethodSpec, Property, CustomAttrib, Assembly
  std::vector<std::optional<TypeBase>> locals;
  SigTypePtr type;                     ///< TypeSpec's
  std::vector<SigTypePtr> generic_args;  ///< MethodSpec's
  int count_bytes = 0;
  int constant_type = 0;               ///< ConstantSig's element type
  bool constant_negative = false;
  std::string constant_text;           ///< its value as Java prints it, where the type wants it
  bool constant_bad_cast = false;      ///< an I2's (int) cast of a Short, which throws
  // CustomAttrib's fixed args (element, string value if any) and named args (kind, type, name).
  bool attrib_params = false;
  std::vector<std::pair<int, std::string>> fixed_args;
  struct Named {
    int field_or_prop = 0, type = 0;
    std::string name;
  };
  std::vector<Named> named_args;
  // MarshalSpec.
  int native = -1, array_elem = -1, param_num = -1, param_num_bytes = 0, num_elem = -1, num_elem_bytes = 0;
  std::string marshaller_type, marshaller_cookie;
  bool has_cookie = false;
  // AssemblySig.
  int sha1_length = 0, pubkey_length = -1;

  [[nodiscard]] std::string contents_name() const;
  [[nodiscard]] std::string contents_comment() const;
  [[nodiscard]] std::string name() const { return contents_name() + "_" + std::to_string(blob.index); }
};

/// Reads a blob as a kind (CliSig*'s constructors). IoError for what can't be read.
[[nodiscard]] Sig read_sig(const ByteProvider& p, const Blob& blob, Sig::Kind kind);
/// CliSigConstant: with the Constant row's element type.
[[nodiscard]] Sig read_constant(const ByteProvider& p, const Blob& blob, int element);
/// CliBlobCustomAttrib: with the parameters of the constructor the row names (none when it names
/// neither a MethodDef nor a MemberRef).
[[nodiscard]] Sig read_custom_attrib(const ByteProvider& p, const Blob& blob, const std::optional<std::vector<std::optional<TypeBase>>>& params);
/// CliSigField.isFieldSig and CliSigLocalVar.isLocalVarSig: the blob's first byte.
[[nodiscard]] int first_byte(const ByteProvider& p, const Blob& blob);

/// The blob's replacement (CliBlob.toDataType of the read blob): Blob_<name>, its coded size and
/// its contents. IoError where Java's would throw.
[[nodiscard]] std::optional<std::string> blob_type(const Sig& sig, const Define& define);

/// CliAbstractSig.convertTypeCodeToDataType of a type's base code (getExecutionDataType).
[[nodiscard]] std::string execution_type(const TypeBase& t);

/// CliMethodDef: a method body's header, read from memory.
struct MethodHeader {
  bool fat = false, tiny = false;
  int flags = 0, header_size = 0, max_stack = 0, method_size = 0;
  [[nodiscard]] bool more_sections() const { return (flags & 0x8) == 0x8; }
  /// toDataType's length: a header neither fat nor tiny is given the tiny one.
  [[nodiscard]] int length() const { return fat ? 12 : 1; }
};
/// CliMethodExtraSections: what each section's first words say.
struct ExtraSection {
  bool fat = false, more = false, filter = false;
  int data_size = 0;
};
[[nodiscard]] std::optional<std::string> method_header_type(const MethodHeader& h, const Define& define);
[[nodiscard]] std::optional<std::string> extra_sections_type(const std::vector<ExtraSection>& sections, const Define& define);

}  // namespace geryon::loaders::pe::cli
