#pragma once

// Objective-C type metadata (Ghidra 12.2's Objective-C module, ghidra.app.util.bin.format.objc):
// the Objective-C 2 records Objc2TypeMetadata parses from a Mach-O's __objc_* sections (class,
// category and protocol lists, classes and their class_rw_t, method, instance variable and
// property lists, message references, image infos), libobjc's objc_opt_t (LibObjcOptimization),
// and the Objective-C 1 records Objc1TypeMetadata parses from __module_info and __protocol. They
// are read from program memory as MemoryByteProvider and BinaryReader read it, Java's order of
// reads and what each failure ends kept, since what was read before a failure stays. What lays
// them down (applyTo) is the analyzer's.

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"

namespace geryon::formats::objc {

/// Java's StackOverflowError where records refer to themselves without end (a protocol list that
/// holds itself, an Objective-C 1 method list whose obsolete list is itself): a recursion past a
/// depth throws it, where C++ would crash. Java's isn't caught by the analyzers.
class StackOverflow : public std::runtime_error {
 public:
  StackOverflow() : std::runtime_error("java.lang.StackOverflowError") {}
};

/// The program's memory, as a MemoryByteProvider sees it: addresses are offsets in the default
/// space.
class Memory {
 public:
  virtual ~Memory() = default;
  /// Memory.contains: in a block, initialized or not.
  [[nodiscard]] virtual bool contains(std::uint64_t offset) const = 0;
  /// Memory.getBytes: up to `length` bytes from `offset`, as far as initialized memory goes. Where
  /// none can be read, the IoError of Java's MemoryAccessException.
  [[nodiscard]] virtual std::vector<std::uint8_t> bytes(std::uint64_t offset, std::size_t length) const = 0;
  /// findAddressSpaceMax: the last address of memory in the space; none for no memory there.
  [[nodiscard]] virtual std::optional<std::uint64_t> max_offset() const = 0;
};

/// BinaryReader over MemoryByteProvider(memory, base): indexes from `base`, to the last address of
/// memory. Reads that fail are IoErrors with Java's messages.
class Reader {
 public:
  Reader(const Memory& memory, bool little_endian, std::uint64_t base = 0);

  [[nodiscard]] std::uint64_t index() const { return index_; }
  void set_index(std::uint64_t index) { index_ = index; }
  [[nodiscard]] Reader clone(std::uint64_t index) const;
  /// isValidIndex.
  [[nodiscard]] bool valid(std::uint64_t index) const;

  [[nodiscard]] std::int16_t s16(std::uint64_t at) const;
  [[nodiscard]] std::int32_t s32(std::uint64_t at) const;
  [[nodiscard]] std::uint32_t u32(std::uint64_t at) const { return static_cast<std::uint32_t>(s32(at)); }
  [[nodiscard]] std::int64_t s64(std::uint64_t at) const;
  std::int16_t next_s16();
  std::int32_t next_s32();
  std::uint32_t next_u32() { return static_cast<std::uint32_t>(next_s32()); }
  std::int64_t next_s64();
  /// readAsciiString: up to a NUL, anything over 0x7f as U+FFFD.
  [[nodiscard]] std::string ascii(std::uint64_t at) const;
  /// ObjcUtils.readNextIndex: four bytes unsigned on 32-bit, else eight.
  std::uint64_t next_index(bool is32);
  /// ObjcUtils.dereferenceAsciiString: the string an index read next points to; none for 0.
  std::optional<std::string> next_string(bool is32);

 private:
  [[nodiscard]] std::vector<std::uint8_t> read(std::uint64_t index, std::uint64_t length) const;
  [[nodiscard]] std::uint64_t value(std::uint64_t at, int length) const;

  const Memory* memory_;
  bool little_;
  std::uint64_t base_;
  std::uint64_t max_ = 0;
  bool empty_ = true;
  std::uint64_t index_ = 0;
};

/// A memory block, as the parsers pick theirs by name.
struct Block {
  std::string name;
  std::uint64_t start = 0, length = 0;
};

/// ObjcMethodType.
enum class MethodType { Class, Instance };
[[nodiscard]] inline char indicator(MethodType t) { return t == MethodType::Class ? '+' : '-'; }

// --- Objective-C 2 -------------------------------------------------------------------------

/// LibObjcOptimization: libobjc's objc_opt_t, in a dyld shared cache's __objc_opt_ro.
struct LibObjcOptimization {
  std::uint64_t address = 0;
  std::int32_t version = 0, flags = 0, selopt_offset = 0, headeropt_ro_offset = 0, clsopt_offset = 0, protocolopt1_offset = 0,
               headeropt_rw_offset = 0, protocolopt2_offset = 0, large_class_offset = 0, large_protocol_offset = 0;
  std::int64_t relative_selector_base = 0;
};

/// Objc2Implementation: an imp, or a small method's offset to it from its own field.
struct Implementation {
  std::uint64_t base = 0;
  bool small = false;
  std::uint64_t imp = 0;
};

/// Objc2Method.
struct Method {
  std::uint64_t base = 0;
  MethodType type = MethodType::Instance;
  bool small = false;
  std::string name, types;
  Implementation imp;
  /// The dyld cache's objc_opt_t a small method's name is relative to (Objc2Method's
  /// libObjcOptimization).
  std::optional<LibObjcOptimization> opt;
};

/// Objc2MethodList.
struct MethodList {
  std::uint64_t base = 0;
  std::int32_t entsize_and_flags = 0, count = 0;
  std::vector<Method> methods;
  [[nodiscard]] bool small() const { return (static_cast<std::uint32_t>(entsize_and_flags) & 0x80000000U) != 0; }
};

/// Objc2InstanceVariable.
struct Ivar {
  std::uint64_t base = 0, offset = 0;
  std::optional<std::string> name, type;
  std::int32_t alignment = 0, size = 0;
};

/// Objc2InstanceVariableList.
struct IvarList {
  std::uint64_t base = 0;
  std::int32_t entsize = 0, count = 0;
  std::vector<Ivar> ivars;
};

/// Objc2Property.
struct Property {
  std::uint64_t base = 0;
  std::string name, attributes;
};

/// Objc2PropertyList.
struct PropertyList {
  std::uint64_t base = 0;
  std::int32_t entsize = 0, count = 0;
  std::vector<Property> properties;
};

struct Protocol;

/// Objc2ProtocolList.
struct ProtocolList {
  std::uint64_t base = 0;
  std::vector<Protocol> protocols;
};

/// Objc2Protocol.
struct Protocol {
  std::uint64_t base = 0, isa = 0;
  std::optional<std::string> name;
  std::shared_ptr<ProtocolList> protocols;
  std::optional<MethodList> instance_methods, class_methods, optional_instance_methods, optional_class_methods;
  std::optional<PropertyList> instance_properties;
  std::uint64_t unknown0 = 0, unknown1 = 0;
};

/// Objc2ClassRW (class_rw_t, really class_ro_t). The fake one for a class without data has a base
/// of -1.
struct ClassRW {
  std::uint64_t base = 0;
  std::uint64_t flags = 0, instance_start = 0, instance_size = 0, reserved = 0;
  std::optional<std::string> name;
  std::optional<MethodList> base_methods;
  std::shared_ptr<ProtocolList> base_protocols;
  std::optional<IvarList> ivars;
  std::uint64_t weak_ivar_layout = 0;
  std::optional<PropertyList> base_properties;
};

/// Objc2Class: classes refer to each other (isa, superclass), each read once (classIndexMap).
struct Class {
  std::uint64_t base = 0;
  Class* isa = nullptr;
  Class* superclass = nullptr;
  std::optional<std::uint64_t> cache;  ///< Objc2Cache's value; none where it couldn't be read
  std::optional<Implementation> vtable;
  std::optional<ClassRW> data;
};

/// Objc2Category.
struct Category {
  std::uint64_t base = 0;
  std::optional<std::string> name;
  Class* cls = nullptr;
  std::optional<MethodList> instance_methods, class_methods;
  std::shared_ptr<ProtocolList> protocols;
  std::optional<PropertyList> instance_properties;
};

/// Objc2MessageReference.
struct MessageReference {
  std::uint64_t base = 0, implementation = 0;
  std::optional<std::string> selector;
};

/// Objc2ImageInfo.
struct ImageInfo {
  std::uint64_t base = 0;
  std::int32_t version = 0, flags = 0;
};

/// What Objc2TypeMetadata.parse found, in the order it found it.
struct Objc2 {
  std::vector<std::uint64_t> refs;  ///< added to the HashSet in this order
  std::vector<ImageInfo> image_infos;
  std::vector<Category> categories;
  std::vector<Class*> classes;  ///< the class list's
  std::vector<Protocol> protocols;
  std::vector<MessageReference> message_refs;
  std::optional<LibObjcOptimization> opt;
  /// classIndexMap: the class last read from each address. The class list reads its classes
  /// again whether or not they've been read (as another's isa or superclass, or a category's
  /// class), so an address can have been read more than once; every class read is kept.
  std::map<std::uint64_t, Class*> class_index;
  std::vector<std::unique_ptr<Class>> classes_read;
  /// The log's messages ("<what failed>: <the IOException's message>").
  std::vector<std::string> log;
};

/// Objc2TypeMetadata.parse over the program's blocks named "__objc_..." (in memory order). An
/// IOException reading an image info isn't caught there, and is thrown (IoError).
[[nodiscard]] Objc2 parse_objc2(const Memory& memory, bool little_endian, int pointer_size, const std::vector<Block>& blocks);

// --- Objective-C 1 -------------------------------------------------------------------------

namespace v1 {

/// Objc1Method.
struct Method {
  std::uint64_t base = 0;
  MethodType type = MethodType::Instance;
  std::optional<std::string> name, signature;
  std::int32_t address = 0;
};

/// Objc1MethodList: with its obsolete list, read as one too.
struct MethodList {
  std::uint64_t base = 0;
  std::shared_ptr<MethodList> obsolete;
  std::int32_t method_count = 0;
  std::vector<Method> methods;
};

/// Objc1InstanceVariable.
struct Ivar {
  std::uint64_t base = 0;
  std::optional<std::string> name, type;
  std::int32_t offset = 0;
};

/// Objc1InstanceVariableList.
struct IvarList {
  std::uint64_t base = 0;
  std::int32_t ivar_count = 0;
  std::vector<Ivar> ivars;
};

/// Objc1ProtocolMethod.
struct ProtocolMethod {
  std::uint64_t base = 0;
  MethodType type = MethodType::Instance;
  std::optional<std::string> name, types;
};

/// Objc1ProtocolMethodList.
struct ProtocolMethodList {
  std::uint64_t base = 0;
  std::int32_t method_count = 0;
  std::vector<ProtocolMethod> methods;
};

struct ProtocolList;

/// Objc1Protocol.
struct Protocol {
  std::uint64_t base = 0;
  std::int32_t isa = 0;
  std::optional<std::string> name;
  std::shared_ptr<ProtocolList> protocol_list;
  ProtocolMethodList instance_methods, class_methods;
};

/// Objc1ProtocolList: with the next list, read as one too.
struct ProtocolList {
  std::uint64_t base = 0;
  std::shared_ptr<ProtocolList> next;
  std::int32_t count = 0;
  std::vector<Protocol> protocols;
};

/// Objc1MetaClass.
struct MetaClass {
  std::uint64_t base = 0;
  std::optional<std::string> isa, super_class, name;
  std::int32_t version = 0, info = 0, instance_size = 0, cache = 0, unknown0 = 0, unknown1 = 0;
  IvarList variable_list;
  MethodList method_list;
  ProtocolList protocols;
};

/// Objc1Class.
struct Class {
  std::uint64_t base = 0;
  MetaClass isa;
  std::optional<std::string> super_class;
  std::string name;
  std::int32_t version = 0, info = 0, instance_size = 0, cache = 0, unknown0 = 0, unknown1 = 0;
  IvarList variable_list;
  MethodList method_list;
  ProtocolList protocols;
};

/// Objc1Category.
struct Category {
  std::uint64_t base = 0;
  std::string category_name, class_name;
  MethodList instance_methods, class_methods;
  ProtocolList protocols;
  std::int32_t unknown0 = 0, unknown1 = 0;
};

/// Objc1SymbolTable.
struct SymbolTable {
  std::uint64_t base = 0;
  std::int32_t sel_ref_cnt = 0, refs = 0;
  std::int16_t cls_def_cnt = 0, cat_def_cnt = 0;
  std::vector<Class> classes;
  std::vector<Category> categories;
};

/// Objc1Module.
struct Module {
  std::uint64_t base = 0;
  std::int32_t version = 0, size = 0;
  std::optional<std::string> name;
  std::optional<SymbolTable> symbol_table;
};

/// What Objc1TypeMetadata.parse found.
struct Objc1 {
  std::vector<Module> modules;
  std::vector<Protocol> protocols;
  std::vector<std::string> log;
};

/// Objc1TypeMetadata.parse: the modules of each block named __module_info, then the protocols of
/// each named __protocol (ObjcUtils.getObjcBlocks: every block of the name). `is_arm`: the
/// processor is ARM, whose categories have two more words.
[[nodiscard]] Objc1 parse_objc1(const Memory& memory, bool little_endian, int pointer_size, bool is_arm, const std::vector<Block>& blocks);

}  // namespace v1

}  // namespace geryon::formats::objc
