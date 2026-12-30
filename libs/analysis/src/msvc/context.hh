#pragma once

// What the data type models of Ghidra 12.2's MicrosoftCodeAnalyzer (ghidra.app.cmd.data and its
// rtti package) share for one program: its memory as Memory and DumbMemBufferImpl read it,
// MSDataTypeUtils, the types they build as Java builds them before resolving them (TypeMaker), the
// windows_vs12 archive getMatchingDataType looks in, and EHDataTypeUtilities' markup. The RTTI
// analyzer and the PE exception handling analyzer build on it.

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/analysis/manager.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/address.hh"

namespace geryon::db {
class Database;
}
namespace geryon::program {
class DataTypeManager;
struct MemoryBlock;
struct Symbol;
}  // namespace geryon::program

namespace geryon::analysis::msvc {

using edit::DataTypePtr;
using program::Address;

// Java's exceptions, as these classes throw and catch them.

/// InvalidDataTypeException.
class InvalidDataType : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};
/// InvalidInputException.
class InvalidInput : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};
/// DuplicateNameException.
class DuplicateName : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};
/// CodeUnitInsertionException.
class CodeUnitInsertion : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};
/// AddressOutOfBoundsException.
class AddressOutOfBounds : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};
/// CancelledException: the monitor was canceled.
class Canceled : public std::runtime_error {
 public:
  Canceled() : std::runtime_error("canceled") {}
};
/// One of Java's unchecked exceptions that nothing here catches, of the class named: what the
/// analyzer was doing ends there.
class JavaError : public std::runtime_error {
 public:
  JavaError(std::string java_class, const std::string& message) : std::runtime_error(message), type(std::move(java_class)) {}
  std::string type;
};
/// An editor failure no Java code meets: the run stops.
class EditFailure : public std::runtime_error {
 public:
  explicit EditFailure(Error e) : std::runtime_error(e.to_string()), error(std::move(e)) {}
  Error error;
};

/// DataValidationOptions, with its defaults.
struct ValidationOptions {
  bool validate_referred_to_data = true;
  bool ignore_instructions = false;
  bool ignore_defined_data = true;
};

/// DataApplyOptions, with its defaults.
struct ApplyOptions {
  bool follow_data = true;
  bool clear_instructions = false;
  bool clear_defined_data = true;
  bool create_label = true;
  bool create_function = true;
  bool create_bookmarks = true;
  bool create_comments = true;
};

/// PEUtil.isVisualStudioOrClangPe: a PE whose compiler is Visual Studio or clang.
[[nodiscard]] bool visual_studio_or_clang_pe(const program::Program& p);

/// One analyzer's run over a program: what the models read and write through.
class Context {
 public:
  Context(Manager& manager, std::string analyzer);
  ~Context();
  Context(const Context&) = delete;
  Context& operator=(const Context&) = delete;

  [[nodiscard]] Manager& manager() { return m_; }
  [[nodiscard]] edit::Editor& editor() { return m_.editor(); }
  [[nodiscard]] listing::ListingModel& model() { return m_.model(); }
  [[nodiscard]] const program::Program& program() { return m_.program(); }
  [[nodiscard]] const std::string& analyzer() const { return analyzer_; }
  /// TaskMonitor.checkCancelled.
  void check_canceled();

  /// Program.getDefaultPointerSize, and MSDataTypeUtils.is64Bit (a default pointer of 8 bytes).
  [[nodiscard]] int pointer_size() const { return pointer_size_; }
  [[nodiscard]] bool is_64bit() const { return pointer_size_ == 8; }
  /// Program.getImageBase.
  [[nodiscard]] Address image_base();
  /// Address.toString().
  [[nodiscard]] static std::string str(Address a);

  // Address arithmetic as AbstractAddressSpace does it: an AddressOutOfBounds where it leaves the space.
  [[nodiscard]] static Address add(Address a, std::int64_t d);
  [[nodiscard]] static Address subtract(Address a, std::int64_t d);
  /// addWrap: the offset taken around the space.
  [[nodiscard]] static Address add_wrap(Address a, std::uint64_t d);

  // Memory.
  /// Memory.getBlock.
  [[nodiscard]] const program::MemoryBlock* block(Address a);
  /// Memory.getBlock(name): the first block called that.
  [[nodiscard]] const program::MemoryBlock* block_named(std::string_view name);
  /// Memory.contains: some block holds the address.
  [[nodiscard]] bool contains(Address a) { return block(a) != nullptr; }
  /// getLoadedAndInitializedAddressSet().contains.
  [[nodiscard]] bool loaded_and_initialized(Address a);
  /// Memory.getBytes: up to `n` bytes, through blocks that follow on while they hold bytes.
  [[nodiscard]] std::vector<std::uint8_t> bytes(Address a, int n);
  /// Memory.getInt: none where four bytes can't be read (MemoryAccessException).
  [[nodiscard]] std::optional<std::int32_t> read_int(Address a);
  /// An unsigned value of `size` bytes in memory's order, none where they can't all be read.
  [[nodiscard]] std::optional<std::uint64_t> read_unsigned(Address a, int size);
  /// MSDataTypeUtils.getBytes: the bytes, or the InvalidDataType Java throws.
  void check_bytes(Address a, int length);
  /// MSDataTypeUtils.getAbsoluteAddress: a pointer of the program's size read at `a`, in its space.
  [[nodiscard]] std::optional<Address> absolute_address(Address a);
  /// A pointer of `size` bytes (PointerDataType.getValue).
  [[nodiscard]] std::optional<Address> pointer_value(Address a, int size);
  /// IBO32DataType.getValue: an offset from the image base, none for 0.
  [[nodiscard]] std::optional<Address> image_base_offset(Address a);
  /// MSDataTypeUtils.getReferencedAddress: an image base offset on 64 bits, else a pointer.
  [[nodiscard]] std::optional<Address> referenced_address(Address a);
  /// Listing.getInstructionContaining(start) or an instruction after it, up to `end`.
  [[nodiscard]] bool instruction_in(Address start, Address end);
  /// Listing.getDefinedDataContaining(start) or defined data after it, up to `end`.
  [[nodiscard]] bool defined_data_in(Address start, Address end);

  // Edits.
  /// An edit Java can't fail at: a failure ends the run.
  void edit(const std::function<Result<void>()>& body);
  /// An edit whose failure is an exception Java throws: the error, which ends the run where
  /// it's one no Java code meets.
  [[nodiscard]] Result<void> attempt(const std::function<Result<void>()>& body);
  template <class T>
  T must(Result<T> r) {
    if (!r) throw EditFailure(r.error());
    return std::move(*r);
  }
  /// SourceType storage ids.
  [[nodiscard]] int imported() const;
  [[nodiscard]] int analysis() const;
  /// BookmarkManager.setBookmark(address, ERROR, "Data", message).
  void error_bookmark(Address a, const std::string& message);
  /// Listing.getComment.
  [[nodiscard]] std::optional<std::string> comment(Address a, edit::CommentKind kind);
  /// Listing.setComment.
  void set_comment(Address a, edit::CommentKind kind, const std::string& text);
  /// Options.setBoolean of the program's "Program Information" options.
  void set_program_boolean(const std::string& name, bool value);

  // Symbols.
  /// SymbolTable.getSymbol(name, address, namespace); none for the global namespace's 0.
  [[nodiscard]] std::optional<std::int64_t> symbol(Address a, const std::string& name, std::int64_t parent);
  /// getSymbolsAsIterator(address): the stored symbols there, by id.
  [[nodiscard]] std::vector<const program::Symbol*> symbols_at(Address a);
  [[nodiscard]] std::string name(const program::Symbol& s);
  /// getParentNamespace's id.
  [[nodiscard]] std::int64_t parent(const program::Symbol& s);
  /// Whether a namespace's symbol is gone (Symbol.isDeleted).
  [[nodiscard]] bool deleted(std::int64_t id);
  /// The symbol type of a namespace's symbol, as SymbolTable ids (label_type …); the global
  /// namespace's is a namespace's.
  [[nodiscard]] int symbol_type(std::int64_t id);
  /// SymbolTable.createLabel, then Symbol.setPrimary: the symbol, or InvalidInput.
  std::int64_t create_label(Address a, const std::string& name, std::int64_t parent, int source, bool primary);
  /// SymbolTable.getOrCreateNameSpace: a namespace or class of the name, else one made; InvalidInput
  /// for a name that can't be one, DuplicateName for one a library has.
  std::int64_t get_or_create_namespace(std::int64_t parent, const std::string& name, int source);
  /// NamespaceUtils.convertNamespaceToClass: the class that takes the namespace's place.
  std::int64_t convert_to_class(std::int64_t ns);
  /// SymbolTable.getNamespace(name, parent): a namespace, class or library of that name.
  [[nodiscard]] std::optional<std::int64_t> find_namespace(std::int64_t parent, const std::string& name);
  /// SymbolUtilities.replaceInvalidChars(name, true).
  [[nodiscard]] std::string replace_invalid_chars(std::string_view name);

  // Types.
  [[nodiscard]] edit::TypeMaker& maker() { return *maker_; }
  /// A built-in, by its Java class (DWordDataType …).
  [[nodiscard]] DataTypePtr builtin(std::string_view java_class);
  /// DataType.getLength and getAlignment, as the type's manager measures them.
  [[nodiscard]] int length(const DataTypePtr& t);
  [[nodiscard]] int alignment(const DataTypePtr& t);
  /// DataType.getCategoryPath, from the root.
  [[nodiscard]] static std::vector<std::string> category(const edit::DataType& t);
  /// MSDataTypeUtils.getAlignedPack4Structure and getAlignedPack8Structure: a packed structure.
  [[nodiscard]] DataTypePtr packed_structure(const std::string& name, int pack);
  /// Composite.add, failing as Java's IllegalArgumentException would.
  void add(const DataTypePtr& composite, const DataTypePtr& type, const std::string& name, const std::optional<std::string>& comment, int length = -1);
  /// Structure.replace(ordinal, ...).
  void replace(const DataTypePtr& structure, int ordinal, const DataTypePtr& type, const std::string& name, const std::optional<std::string>& comment);
  [[nodiscard]] DataTypePtr pointer(const DataTypePtr& target, int length = -1);
  [[nodiscard]] DataTypePtr array(const DataTypePtr& element, int count, int element_length);
  /// new TypedefDataType(category, name, base): in the root category unless another's given.
  [[nodiscard]] DataTypePtr typedef_of(const std::string& name, const DataTypePtr& base, const std::vector<std::string>& category = {});
  /// IBO32DataType.createIBO32PointerTypedef: an image-base-relative pointer typedef, named for
  /// what it points to.
  [[nodiscard]] DataTypePtr ibo32_pointer_typedef(const DataTypePtr& referenced);
  /// MSDataTypeUtils.getReferenceDataType: IBO32 on 64 bits, else a pointer to the type.
  [[nodiscard]] DataTypePtr reference_type(const DataTypePtr& referred);
  /// MSDataTypeUtils.getMatchingDataType: the program's type at its path, or one of its name the
  /// same length and equivalent, else the windows_vs12 archive's, else the type itself.
  [[nodiscard]] DataTypePtr matching(const DataTypePtr& comparison);
  /// A type the models build afresh each time Java asks for it, built once while the program's
  /// types stay as they are: what getMatchingDataType finds only changes when they change, and
  /// nothing changes a type once it's built.
  [[nodiscard]] DataTypePtr type_once(const std::string& key, const std::function<DataTypePtr()>& make);
  /// MSDataTypeUtils.getEHStateDataType, getPointerDisplacementDataType and getPMDDataType.
  [[nodiscard]] DataTypePtr eh_state_type();
  [[nodiscard]] DataTypePtr pointer_displacement_type();
  [[nodiscard]] DataTypePtr pmd_type();
  /// DataTypeManager.resolve(type, DEFAULT_HANDLER), in a step: the program's type.
  [[nodiscard]] DataTypePtr resolve(const DataTypePtr& type);
  /// DataUtilities.createData of a resolved type: what Java's CodeUnitInsertionException says
  /// where it can't.
  void create_data(Address a, const DataTypePtr& resolved, bool clear_all);

  // EHDataTypeUtilities.
  /// createPlateCommentIfNeeded.
  void plate_comment_if_needed(const std::string& prefix, const std::string& name, const std::string& suffix, Address a, const ApplyOptions& options);
  /// createSymbolIfNeeded(program, classNamespace, name, address, options): none where one's
  /// there or labels aren't wanted.
  std::optional<std::int64_t> symbol_if_needed(std::optional<std::int64_t> ns, const std::string& name, Address a, const ApplyOptions& options);
  /// createSymbolIfNeeded(program, prefix, address): an ANALYSIS label of the prefix with the
  /// address appended ("prefix@00401000"), unless a symbol there that isn't a default one is primary.
  std::optional<std::int64_t> address_symbol_if_needed(const std::string& prefix, Address a);
  /// createFunctionIfNeeded.
  bool function_if_needed(Address a);
  /// isValidAddress and isValidForFunction.
  [[nodiscard]] bool valid_for_function(Address a);
  /// getAddress, getScalarValue and getIntegerValue of a structure's (or a typedef of one's)
  /// component, read where the structure would be: a pointer's or an image base offset's address,
  /// an integer's value as Java's (int) cast of its Scalar leaves it.
  [[nodiscard]] std::optional<Address> component_address(const DataTypePtr& type, int ordinal, Address base);
  [[nodiscard]] std::int64_t component_scalar(const DataTypePtr& type, int ordinal, Address base);
  [[nodiscard]] std::int32_t component_int(const DataTypePtr& type, int ordinal, Address base) { return static_cast<std::int32_t>(component_scalar(type, ordinal, base)); }
  /// getComponentAddress(dataType, ordinal, memBuffer): where the component is.
  [[nodiscard]] Address component_location(const DataTypePtr& type, int ordinal, Address base);

  // What the run's analyzers share for the program.
  /// RttiUtil.findTypeInfoVftableAddress's cache: whether it's been looked for, and what it found.
  [[nodiscard]] std::optional<std::optional<Address>> cached_type_info_vftable();
  void cache_type_info_vftable(std::optional<Address> found);

 private:
  [[nodiscard]] const edit::DataType::Component& component(const DataTypePtr& type, int ordinal, Address base);
  [[nodiscard]] DataTypePtr find_matching_in_program(const DataTypePtr& comparison);
  [[nodiscard]] DataTypePtr find_matching_in_archive(const DataTypePtr& comparison);
  /// getWinDTM: the windows_vs12 archive for the program's size, opened the first time.
  [[nodiscard]] const program::DataTypeManager* archive();
  [[nodiscard]] int boolean_type();

  Manager& m_;
  std::string analyzer_;
  int pointer_size_ = 4;
  std::unique_ptr<edit::TypeMaker> maker_;
  std::vector<DataTypePtr> typedefs_;  ///< the pointer typedefs made here, cut when this goes
  bool archive_opened_ = false;
  const program::DataTypeManager* archive_ = nullptr;  ///< the manager's, for the run
  std::map<std::int64_t, DataTypePtr> archive_made_;
  std::map<std::string, DataTypePtr, std::less<>> types_once_;
  std::size_t types_seen_ = 0;  ///< how many types the program had when types_once_ was filled
};

}  // namespace geryon::analysis::msvc
