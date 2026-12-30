#pragma once

// DefaultPdbApplicator's state and services, shared by its type and symbol appliers. Java's
// exceptions travel as C++ exceptions inside: a PdbException as formats::pdb::PdbError, a
// RuntimeException as JavaError, an editor failure as ApplyError; the entry points turn them
// into what Java's callers do with them.

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "geryon/analysis/manager.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/formats/pdb/dbi.hh"
#include "geryon/formats/pdb/pdb.hh"
#include "geryon/program/program.hh"
#include "pdb/addresses.hh"
#include "pdb/applicator.hh"
#include "pdb/composite_member.hh"
#include "pdb/paths.hh"

namespace geryon::analysis::pdb {

namespace fp = formats::pdb;
using edit::DataType;
using edit::DataTypePtr;

/// A RuntimeException out of the applicator, by its class's name.
class JavaError : public std::runtime_error {
 public:
  JavaError(std::string java_class, const std::string& message) : std::runtime_error(message), type(std::move(java_class)) {}
  std::string type;
};

/// What the editor couldn't do: the analysis stops.
class ApplyError : public std::runtime_error {
 public:
  explicit ApplyError(Error e) : std::runtime_error(e.to_string()), error(std::move(e)) {}
  Error error;
};

/// An editor result, or the Java exception its error stands for.
[[noreturn]] void raise(const Error& e);
template <class T>
T must(Result<T> r) {
  if (!r) raise(r.error());
  return std::move(*r);
}
inline void must(Result<void> r) {
  if (!r) raise(r.error());
}

/// SymbolPath's order (compareTo): the namespace first, the global ones first, then the name.
struct SymbolPathLess {
  bool operator()(const SymbolPath& a, const SymbolPath& b) const;
};

/// Which applier TypeApplierFactory gives a record's PDB_ID.
enum class Applier {
  NoType, Primitive, Modifier, Pointer, Array, Composite, Enum, Procedure, MemberFunction, VtShape, ArgumentsList, FieldList, Bitfield,
  BaseClass, Enumerate, Member, Nested, VftPointer, UdtSourceLine
};
[[nodiscard]] Applier applier_for(int pdb_id);
/// MsDataTypeApplier: one that makes a data type.
[[nodiscard]] bool makes_data_type(Applier a);
/// The applier's class, as Java names it in its messages.
[[nodiscard]] const char* applier_class(Applier a);

class CppComposite;
class Applicator;

/// MDMangUtils.standarizeSymbolPathUnderscores: a local namespace's "`n'" made "__ln".
[[nodiscard]] SymbolPath standardize_underscores(SymbolPath path);
/// AbstractComplexTypeApplier.getSymbolPath(name, mangledName): from the mangled name where it
/// demangles, else the name's.
[[nodiscard]] SymbolPath complex_symbol_path(const std::optional<std::string>& name, const std::optional<std::string>& mangled);
/// AbstractComplexTypeApplier.getSymbolPath(applicator, recordNumber): a complex type's (its class
/// type's where there's one); none for another.
[[nodiscard]] std::optional<SymbolPath> complex_type_symbol_path(Applicator& a, const fp::RecordNumber& n);

/// PdbUniversalAnalysisState: what the types and main symbols leave for the function internals.
struct AnalysisState {
  AnalysisState();
  ~AnalysisState();
  std::map<fp::RecordNumber, fp::RecordNumber> complex_map;  ///< ComplexTypeMapper's
  std::map<fp::RecordNumber, DataTypePtr> data_types;        ///< dataTypeByMsTypeNum
  std::map<fp::RecordNumber, CppComposite*> class_types;     ///< classTypeByMsTypeNum
  std::vector<std::unique_ptr<CppComposite>> classes;        ///< what class_types points to
  AddressManager addresses;
};

class Applicator {
 public:
  Applicator(Manager& manager, const fp::Pdb& pdb, std::string pdb_path, const ApplicatorOptions& options, AnalysisState& state);
  ~Applicator();
  Applicator(const Applicator&) = delete;
  Applicator& operator=(const Applicator&) = delete;

  /// applyDataTypesAndMainSymbolsAnalysis and applyFunctionInternalsAnalysis, throwing.
  void types_and_main_symbols();
  void function_internals();

  // --- Services -------------------------------------------------------------------------------

  Manager& manager;
  const fp::Pdb& pdb;
  const compat::Profile& profile;
  edit::TypeMaker maker;
  ApplicatorOptions options;
  std::string pdb_path;

  /// appendLogMsg.
  void log(std::string message) { manager.log(std::move(message)); }

  /// getTypeRecord: the record (a PdbRuntimeError from the reader goes on up).
  [[nodiscard]] fp::MsTypePtr type_record(const fp::RecordNumber& n) const { return pdb.type_record(n); }
  [[nodiscard]] fp::RecordNumber mapped(const fp::RecordNumber& n) const;
  [[nodiscard]] fp::MsTypePtr mapped_type_record(const fp::RecordNumber& n) const { return type_record(mapped(n)); }
  [[nodiscard]] Applier applier(const fp::RecordNumber& n) const { return applier_for(type_record(n)->pdb_id); }

  /// The data types made, by mapped record number.
  [[nodiscard]] DataTypePtr data_type(const fp::RecordNumber& n) const;
  void put_data_type(const fp::RecordNumber& n, DataTypePtr type);
  /// getDataTypeOrSchedule: none, with it scheduled, where it isn't made yet.
  [[nodiscard]] DataTypePtr data_type_or_schedule(const fp::RecordNumber& n);
  /// getBaseClassDataTypeOrSchedule: also scheduled until its structure's been filled in.
  [[nodiscard]] DataTypePtr base_class_data_type_or_schedule(const fp::RecordNumber& n);
  void mark_filled_in(const fp::RecordNumber& n) {
    filled_in_.insert(mapped(n));
    ++changes_;
  }
  /// getCompletedDataType.
  [[nodiscard]] DataTypePtr completed_data_type(const fp::RecordNumber& n);
  /// resolve: a made type into the program's manager (none's and stored ones as they are).
  [[nodiscard]] DataTypePtr resolve(const DataTypePtr& type);

  [[nodiscard]] CppComposite* class_type(const fp::RecordNumber& n) const;
  /// putClassType: an existing one is kept (and logged).
  void put_class_type(const fp::RecordNumber& n, CppComposite* type);
  /// The class types made, kept for the applicator's life.
  void adopt_class(std::unique_ptr<CppComposite> type);

  /// bigIntegerToInt and bigIntegerToLong: the most the type holds, with a log, past it.
  [[nodiscard]] int to_int(fp::Int128 v);
  [[nodiscard]] std::int64_t to_long(fp::Int128 v);

  /// predefineClass: the path a class, the namespaces it's in namespaces where not yet known.
  void predefine_class(const std::optional<SymbolPath>& path);

  [[nodiscard]] const Categories& categories() const { return *categories_; }
  /// The PdbBitField offsets of the bit-field types made.
  BitOffsets bit_offsets;

  /// A primitive's data type (PdbPrimitiveTypeApplicator, through PrimitiveTypeApplier).
  [[nodiscard]] DataTypePtr primitive(const fp::PrimitiveType& type);

  /// The made function definition types' DataTypeNamingUtil name.
  void name_function_definition(DataType& f);

  // --- Symbol services (symbol_appliers.cc) ----------------------------------------------------

  /// One change to the program, as the applicator's transaction makes it.
  void step(const std::function<Result<void>()>& body) { must(manager.step("PDB Universal", body)); }
  /// getAddress.
  [[nodiscard]] PdbAddress address(int segment, std::int64_t offset) const { return state_.addresses.address(segment, offset, options.remap_addresses); }
  /// isInvalidAddress: a marker; the bad one is logged.
  bool invalid_address(const PdbAddress& a, const std::string& name);
  /// createSymbol(address, String, isNewFunctionSignature, plateAddition): the name's path less a
  /// "[thunk]:" prefix.
  void create_symbol(program::Address a, const std::string& name, bool new_signature, const std::optional<std::string>& plate = std::nullopt);
  /// createSymbol(address, SymbolPath, isNewFunctionSignature): the path's local namespaces
  /// standardized.
  void create_symbol(program::Address a, const SymbolPath& path, bool new_signature);
  /// getExistingOrCreateOneByteFunction: the function's id.
  std::optional<std::int64_t> one_byte_function(program::Address a);
  /// getExistingFunction.
  [[nodiscard]] const program::Function* existing_function(const PdbAddress& a);
  /// addToPlateUnique.
  bool add_to_plate_unique(program::Address a, std::string comment);
  /// getCurrentModuleNumber.
  [[nodiscard]] int current_module() const { return current_module_; }
  /// setFunctionLength, for the source lines.
  void set_function_length(const PdbAddress& a, int length) { function_lengths_[a.str()] = length; }
  /// getImageBase.
  [[nodiscard]] program::Address image_base() const { return image_base_; }

 private:
  friend class Resolver;
  friend class SymbolAppliers;

  void pre_work();
  void process_types();
  // processSymbols and its parts.
  void process_symbols();
  void process_public_symbols();
  void process_global_typedefs();
  void deferred_function_processing();
  /// SymbolGroup.getSymbolIterator of module `n` (0: the symbol records stream); none where
  /// there's no such group.
  [[nodiscard]] std::optional<fp::MsSymbolIterator> group_iterator(int n) const;
  // PdbSourceLinesApplicator (source_lines.cc).
  void apply_source_lines();
  void apply_c13_sections(const fp::Module& module);
  void apply_c13_file_records(const fp::FileChecksumsC13Section& files, const fp::AbstractLinesC13Section& lines);
  /// getSourceFile: the file of a checksum's name, added to the program.
  program::SourceFile source_file(const fp::FileChecksumsC13Section& files, std::int32_t id);
  /// createSymbolInternal.
  void create_symbol_internal(program::Address a, const SymbolPath& path, bool new_signature, const std::optional<std::string>& plate);
  void do_create_symbol(program::Address a, const SymbolPath& path, bool make_primary, const std::optional<std::string>& plate);
  void map_complex_types();
  void define_classes();
  /// MultiphaseDataTypeResolver.process.
  void resolve_record(const fp::RecordNumber& n);
  void schedule(const fp::RecordNumber& n);
  /// MsDataTypeApplier.apply: false where it scheduled what it needs first.
  bool apply(const fp::MsType& type);

  AnalysisState& state_;
  std::optional<Categories> categories_;
  std::map<fp::RecordNumber, fp::RecordNumber>& complex_map_;
  std::map<fp::RecordNumber, DataTypePtr>& data_types_;
  std::map<fp::RecordNumber, CppComposite*>& class_types_;
  std::vector<std::unique_ptr<CppComposite>>& classes_;
  std::set<fp::RecordNumber> filled_in_;
  // The symbols' side.
  std::unique_ptr<fp::DebugInfo> dbi_;  ///< pdb.getDebugInfo()
  program::Address image_base_;
  int linker_module_ = -1;
  int current_module_ = 0;
  std::map<std::string, int> function_lengths_;  ///< by the address's text
  std::map<SymbolPath, bool, SymbolPathLess> is_class_;
  struct Stack;
  std::unique_ptr<Stack> todo_, to_resolve_;
  /// How many times what an applier finds of the others' types (made, filled in, classes) has
  /// changed: resolve_record's guard against Java's endless loop.
  std::uint64_t changes_ = 0;
  int resolve_count_ = 0, conflict_count_ = 0;

 public:
  /// PdbPrimitiveTypeApplicator's caches.
  struct Primitives {
    DataTypePtr no_type, void_type, char_type, signed_char, unsigned_char, char8;
    std::map<int, DataTypePtr> integral, unsigned_integral, floats, complex;
    std::map<std::string, DataTypePtr> others;
  };

 private:
  std::unique_ptr<Primitives> primitives_;
};

}  // namespace geryon::analysis::pdb
