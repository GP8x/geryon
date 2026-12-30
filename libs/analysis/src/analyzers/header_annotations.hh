#pragma once

// The header annotation analyzers (ghidra.app.analyzers' ElfAnalyzer, PortableExecutableAnalyzer,
// MachoAnalyzer, CoffAnalyzer, CoffArchiveAnalyzer and AppleSingleDoubleAnalyzer): each an
// AbstractBinaryFormatAnalyzer over its BinaryAnalysisCommand, which lays down a Raw Binary
// import's headers as Ghidra's ghidra.app.cmd.formats commands do, through what FlatProgramAPI
// gives them. Java's exceptions are C++ exceptions here, thrown and caught where Java's are.

#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/analysis/analyzer.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/edit/editor.hh"
#include "geryon/formats/bytes.hh"
#include "geryon/program/address.hh"

namespace geryon::analysis::headers {

using program::Address;

/// A Java exception, by its class's full name ("ghidra.program.model.util.CodeUnitInsertionException").
class JavaException : public std::exception {
 public:
  JavaException(std::string java_class, std::optional<std::string> message) : java_class_(std::move(java_class)), message_(std::move(message)) {}
  [[nodiscard]] const char* what() const noexcept override { return message_ ? message_->c_str() : java_class_.c_str(); }
  [[nodiscard]] const std::string& java_class() const { return java_class_; }
  [[nodiscard]] const std::optional<std::string>& message() const { return message_; }
  /// getMessage, "null" for none as string concatenation gives it.
  [[nodiscard]] std::string message_text() const { return message_.value_or("null"); }
  /// Throwable.toString: the class, then ": " and the message if there is one.
  [[nodiscard]] std::string text() const { return message_ ? java_class_ + ": " + *message_ : java_class_; }
  /// Whether it's the class or one it extends, of those thrown here.
  [[nodiscard]] bool is(std::string_view java_class) const;

 private:
  std::string java_class_;
  std::optional<std::string> message_;
};

/// What Java's IOException is, from an IoError of the byte layer.
[[nodiscard]] JavaException io_exception(const formats::IoError& e);

/// The editor's own failure (the database's): no Java exception, analysis stops with it.
struct Fatal {
  Error error;
};

/// MessageLog: blank messages dropped, the first 500 kept.
class MessageLog {
 public:
  void append(std::string message);
  /// appendException: ReflectionUtilities.stackTraceToString, its frames left out.
  void append_exception(const JavaException& e);
  [[nodiscard]] const std::vector<std::string>& messages() const { return messages_; }
  /// toString: each message on a line, after a warning if some were dropped.
  [[nodiscard]] std::string text() const;

 private:
  std::vector<std::string> messages_;
  int count_ = 0;
};

/// A data type as StructConverter.toDataType builds it before createData resolves it.
struct Type {
  enum class Kind : std::uint8_t { Builtin, Structure, Union, Enum, Array, Typedef };
  struct Member {
    std::shared_ptr<const Type> type;
    std::string name, comment;
    int length = 0;  ///< a dynamic type's (a string's); 0 for a fixed one
    std::optional<int> bits;  ///< a bit-field of `type` (addBitField), in a packed structure
  };
  Kind kind = Kind::Builtin;
  std::string name;  ///< the built-in's name ("dword"), or the type's own
  std::vector<std::string> category;
  std::vector<Member> members;
  std::vector<edit::EnumMember> values;
  int size = 0;  ///< an enum's
  int initial = 0;  ///< a structure's undefined bytes before its members (new StructureDataType(name, length))
  int packing = -1;  ///< setPackingEnabled(true) makes it 0 (default packing); < 0 not packed
  std::shared_ptr<const Type> element;  ///< an array's, or a typedef's base
  int count = 0;
  int pointer_type = 0;               ///< a pointer typedef's PointerTypeSettingsDefinition (1 image-base-relative)
  std::int64_t offset_mask = -1;      ///< and its OffsetMaskSettingsDefinition, -1 for none

  [[nodiscard]] static std::shared_ptr<const Type> builtin(std::string name);
  /// new StructureDataType(category, name, 0).
  [[nodiscard]] static std::shared_ptr<Type> structure(std::vector<std::string> category, std::string name);
  [[nodiscard]] static std::shared_ptr<Type> union_type(std::vector<std::string> category, std::string name);
  [[nodiscard]] static std::shared_ptr<Type> enumeration(std::vector<std::string> category, std::string name, int size);
  /// new ArrayDataType(element, count, its length).
  [[nodiscard]] static std::shared_ptr<const Type> array(std::shared_ptr<const Type> element, int count);
  /// PointerTypedefBuilder(base, null).type(IMAGE_BASE_RELATIVE).bitMask(mask).build(): auto-named
  /// from its base and settings, in its base's category.
  [[nodiscard]] static std::shared_ptr<const Type> image_base_pointer(std::shared_ptr<const Type> base, std::int64_t mask);
  /// Structure.add(dt, name, comment), or add(dt, length, ...) for a dynamic type.
  Type& add(std::shared_ptr<const Type> type, std::string member, std::string comment = {}, int length = 0);
  /// addBitField(type, bits, name, comment), of a packed structure.
  Type& add_bits(std::shared_ptr<const Type> type, int bits, std::string member, std::string comment = {});
  Type& value(std::string value_name, std::int64_t v, std::string comment = {});

  /// getLength, with the program's pointer size for a pointer.
  [[nodiscard]] int length(int pointer_size = 4) const;
  /// getName: an array's from what it holds.
  [[nodiscard]] std::string type_name() const;
};
using TypePtr = std::shared_ptr<const Type>;

/// The built-ins StructConverter names.
namespace dt {
[[nodiscard]] TypePtr byte();
[[nodiscard]] TypePtr word();
[[nodiscard]] TypePtr dword();
[[nodiscard]] TypePtr qword();
[[nodiscard]] TypePtr ascii();   ///< CharDataType
[[nodiscard]] TypePtr string();  ///< StringDataType, sized by its member
}  // namespace dt

/// Data, as createData gives it back.
struct Data {
  Address address;
  int length = 0;
};

/// FlatProgramAPI, over the analysis manager: each change a step of its own.
class Flat {
 public:
  Flat(Manager& manager, std::string step_name);

  [[nodiscard]] Manager& manager() { return m_; }
  [[nodiscard]] listing::ListingModel& model() { return m_.model(); }
  [[nodiscard]] edit::Editor& editor() { return m_.editor(); }
  [[nodiscard]] const program::Program& program() const { return m_.program(); }
  [[nodiscard]] bool canceled() { return m_.monitor().canceled(); }

  /// A change, as one step; what it fails with that Java throws (a refusal) comes back as the
  /// error, the database's own failures throw Fatal.
  [[nodiscard]] std::optional<Error> change(const std::function<Result<void>()>& body);
  /// change(), a refusal thrown as `java_class`.
  void must(const std::function<Result<void>()>& body, std::string_view java_class);

  // Addresses.
  /// toAddr(long): the default space's address, AddressOutOfBoundsException outside it.
  [[nodiscard]] Address to_addr(std::int64_t offset) const;
  /// toAddr(int): the int taken unsigned.
  [[nodiscard]] Address to_addr_int(std::int32_t offset) const { return to_addr(static_cast<std::int64_t>(static_cast<std::uint32_t>(offset))); }
  /// Address.add: AddressOutOfBoundsException past the space's ends.
  [[nodiscard]] static Address add(Address a, std::int64_t displacement);
  /// Address.subtract(Address).
  [[nodiscard]] static std::int64_t subtract(Address a, Address b) { return static_cast<std::int64_t>(a.offset - b.offset); }
  /// The program's max address (getMaxAddress).
  [[nodiscard]] std::optional<Address> max_address() const;

  // Memory.
  /// MemoryByteProvider.createDefaultAddressSpaceByteProvider(program, false): the default space
  /// from 0, as far as memory there is initialized.
  [[nodiscard]] formats::ByteProvider provider() const;
  /// Memory.getBytes(addr, n) into exactly n bytes; MemoryAccessException where they aren't all there.
  [[nodiscard]] std::vector<std::uint8_t> bytes(Address at, int n) const;
  /// Memory.getInt in the program's byte order.
  [[nodiscard]] std::int32_t get_int(Address at) const;

  // Types and data.
  /// The type made in the program (resolve), for what refers to it.
  [[nodiscard]] Result<edit::TypeSpec> resolve(const Type& type);
  /// createData: equivalent data already there stays; other data there is a
  /// CodeUnitInsertionException, as is no room.
  Data create_data(Address at, const TypePtr& type);
  /// Listing.createData(addr, dt, length), for a dynamic type of that length.
  Data create_data_length(Address at, const TypePtr& type, int length);
  /// createAsciiString: a TerminatedStringDataType.
  Data create_ascii_string(Address at);
  /// createDWord.
  Data create_dword(Address at) { return create_data(at, dt::dword()); }
  /// getDataAt (getDefinedDataAt): none where no data starts.
  [[nodiscard]] std::optional<Data> data_at(Address at);
  /// Data.getValue of string data at `at`, as a String; none for anything else.
  [[nodiscard]] std::optional<std::string> string_value(Address at);
  /// clearListing(start, end): the code units, not the context.
  void clear_listing(Address start, Address end);

  // Comments, labels, bookmarks, references.
  /// SetCommentCmd (setPlateComment and its like): on the code unit holding the address, or the
  /// innermost data there; false where there's no code unit (outside memory).
  bool set_comment(Address at, edit::CommentKind kind, std::string text);
  /// CodeUnit.setComment and Listing.setComment: at the address itself.
  void set_comment_at(Address at, edit::CommentKind kind, std::optional<std::string> text);
  /// createLabel(address, name, makePrimary, source): InvalidInputException for a bad name.
  std::int64_t create_label(Address at, const std::string& name, bool primary, int source);
  void set_bookmark(Address at, std::string_view type, std::string_view category, std::string_view comment);
  /// ReferenceManager.addMemoryReference.
  void add_memory_reference(Address from, Address to, std::string_view type, int source, int op);

  // The program tree (the default tree; a module by name, the root for none).
  /// createFragment(module, name, start, length): the module's fragment of that name, made if
  /// it has none, takes the range.
  void create_fragment(const std::optional<std::string>& module, const std::string& name, Address start, std::int64_t length);
  /// ProgramModule.createModule under the root: DuplicateNameException for a name taken.
  void create_module(const std::string& name);
  /// Whether the module has a child (getChildren's) of that name, and whether it's a module.
  [[nodiscard]] std::optional<bool> child(const std::optional<std::string>& module, const std::string& name);
  /// The commands' removeEmptyFragments: every tree's root's empty fragments removed.
  void remove_empty_fragments();

 private:
  [[nodiscard]] Result<edit::TypeSpec> resolve_in_step(const Type& type);
  Data create(Address at, const TypePtr& type, std::optional<int> length);

  Manager& m_;
  std::string name_;
};

/// BinaryAnalysisCommand and AnalysisWorker: canApply, and analysisWorkerCallback, which may throw
/// a JavaException (or Fatal).
class Command {
 public:
  virtual ~Command() = default;
  [[nodiscard]] virtual std::string_view name() const = 0;
  [[nodiscard]] virtual bool can_apply(const program::Program& p) const = 0;
  [[nodiscard]] virtual bool callback(Flat& api) = 0;
  /// getMessages: kept for the command's life, as Java's field is.
  [[nodiscard]] MessageLog& messages() { return messages_; }

 private:
  MessageLog messages_;
};

/// AbstractBinaryFormatAnalyzer: named and described as its command, FORMAT_ANALYSIS, a byte
/// analyzer, on by default (and able to analyze) where the command can apply.
class FormatAnalyzer final : public Analyzer {
 public:
  explicit FormatAnalyzer(std::unique_ptr<Command> command);
  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return command_->can_apply(p); }
  [[nodiscard]] bool default_enabled(const program::Program& p) const override { return command_->can_apply(p); }
  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet& set) override;

 private:
  std::unique_ptr<Command> command_;
};

/// MemoryByteProvider.createDefaultAddressSpaceByteProvider(program, false), as far as the default
/// space's memory from 0 is initialized and unbroken.
[[nodiscard]] formats::ByteProvider default_space_provider(const program::Program& p);

/// Program.getExecutableFormat.
[[nodiscard]] std::string executable_format(const program::Program& p);
constexpr std::string_view kBinaryName = "Raw Binary";  // BinaryLoader.BINARY_NAME

/// Integer.toHexString and Long.toHexString.
[[nodiscard]] std::string int_hex(std::int32_t v);
[[nodiscard]] std::string long_hex(std::int64_t v);

[[nodiscard]] std::unique_ptr<Command> make_elf_command();
[[nodiscard]] std::unique_ptr<Command> make_pe_command();
[[nodiscard]] std::unique_ptr<Command> make_macho_command();

}  // namespace geryon::analysis::headers
