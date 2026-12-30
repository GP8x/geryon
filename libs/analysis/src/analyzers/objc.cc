// ObjcTypeMetadataAnalyzer (Ghidra 12.2's Objective-C module): an Objective-C program's type
// metadata, read by libs/formats' Objective-C readers, laid down as Objc2TypeMetadata.applyTo
// and Objc1TypeMetadata.applyTo do: each record's structure (toDataType) and labels in the "objc"
// namespaces, the methods' labels in their classes' namespaces, then each method disassembled,
// made a function and given the signature its type encoding gives (ObjcUtils.createMethods and
// Objc1TypeEncodings), the references to 0 dropped (ObjcUtils.fixupReferences) and the reference
// sections made read-only.

#include <algorithm>
#include <array>
#include <cctype>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "objc.hh"

namespace geryon::analysis {

namespace objc {

using program::Address;

ProgramMemory::ProgramMemory(listing::ListingModel& model) : model_(model) {
  const program::AddressSpace* space = model.program().addresses().default_space();
  for (const program::MemoryBlock& b : model.program().blocks()) {
    if (b.start.space != space || b.length == 0) continue;
    if (!max_ || b.end().offset > *max_) max_ = b.end().offset;
  }
}

bool ProgramMemory::contains(std::uint64_t offset) const {
  return model_.program().block_at(Address{model_.program().addresses().default_space(), offset}) != nullptr;
}

std::vector<std::uint8_t> ProgramMemory::bytes(std::uint64_t offset, std::size_t length) const {
  const Address a{model_.program().addresses().default_space(), offset};
  std::vector<std::uint8_t> out = model_.bytes(a, static_cast<int>(length));
  if (out.empty() && length > 0) throw formats::IoError("Unable to read bytes at " + program::ghidra_address_string(a));
  return out;
}

std::vector<formats::objc::Block> blocks(const program::Program& p) {
  std::vector<formats::objc::Block> out;
  for (const program::MemoryBlock& b : p.blocks()) out.push_back({b.name, b.start.offset, b.length});
  return out;
}

std::string executable_format(const program::Program& p) { return p.option("Program Information", "Executable Format").value_or(""); }

bool is_objc2(const program::Program& p) {
  const std::string format = executable_format(p);
  if (format != "Mac OS X Mach-O" && format != "DYLD Cache" && format != "Extracted DYLD Component") return false;
  return std::ranges::any_of(p.blocks(), [](const program::MemoryBlock& b) { return b.name.starts_with("__objc_"); });
}

bool is_objc1(const program::Program& p) {
  if (executable_format(p) != "Mac OS X Mach-O") return false;
  return std::ranges::any_of(p.blocks(), [](const program::MemoryBlock& b) { return b.name == "OBJC_SECTION_"; });
}

const formats::objc::Block* block_named(const std::vector<formats::objc::Block>& blocks, std::string_view name) {
  for (const formats::objc::Block& b : blocks) {
    if (b.name == name) return &b;
  }
  return nullptr;
}

}  // namespace objc

namespace {

using edit::DataType;
using edit::DataTypePtr;
using objc::EditFailure;
using objc::JavaError;
using program::Address;
using K = DataType::Kind;
namespace fo = formats::objc;

constexpr std::string_view kName = "Objective-C Type Metadata Analyzer";
const std::vector<std::string> kObjc2Category{"_objc2_"};  // Objc2Constants.CATEGORY_PATH
const std::vector<std::string> kObjc1Category{"objc"};     // Objc1Constants.CATEGORY_PATH
constexpr std::string_view kNamespace = "objc";           // Objc1Constants.NAMESPACE, which the Objective-C 2 records use too

/// What an editor failure is in Java: a database error is the analyzer's, anything else the
/// checked exception the call throws.
bool fatal(const Error& e) { return e.code == Errc::Io || e.code == Errc::Internal; }

/// "%s at 0x%x" of ObjcTypeMetadataStructure.toString.
std::string structure_text(std::string_view java_class, std::uint64_t base) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string hex;
  do {
    hex.insert(hex.begin(), kDigits[base & 15]);
    base >>= 4;
  } while (base != 0);
  return std::string(java_class) + " at 0x" + hex;
}

/// Objc1TypeEncodings: Objective-C type encodings as data types, each composite named in the
/// encodings' category, the anonymous ones numbered as they're met and an equivalent anonymous
/// one used again.
class Encodings {
 public:
  Encodings(edit::TypeMaker& maker, int pointer_size, std::vector<std::string> category) : maker_(maker), pointer_size_(pointer_size), category_(std::move(category)) {}

  /// parseDataType: the type, its category set where it's one that takes it (GenericDataType).
  DataTypePtr parse(std::string& b) {
    DataTypePtr dt = proper(b);
    set_category(dt);
    return dt;
  }

  /// parseNumber: an unknown ('?') first is dropped; Integer.parseInt of the digits.
  int number(std::string& b) {
    if (at(b) == '?') b.erase(0, 1);
    std::string digits;
    while (!b.empty() && std::isdigit(static_cast<unsigned char>(b.front())) != 0) {
      digits.push_back(b.front());
      b.erase(0, 1);
    }
    if (digits.empty()) throw JavaError("NumberFormatException", "For input string: \"\"");
    long long v = 0;
    for (const char c : digits) {
      v = v * 10 + (c - '0');
      if (v > 0x7fffffffLL) throw JavaError("NumberFormatException", "For input string: \"" + digits + "\"");
    }
    return static_cast<int>(v);
  }

  /// StringBuffer.charAt(0).
  static char at(const std::string& b) {
    if (b.empty()) throw JavaError("StringIndexOutOfBoundsException", "index 0,length 0");
    return b.front();
  }

  /// DataType.getDisplayName: a pointer's and an array's from what they hold, without sizes.
  static std::string display_name(const DataType& t) {
    if (t.kind == K::Pointer) return t.target == nullptr ? "pointer" : display_name(*t.target) + " *";
    if (t.kind == K::Array) {
      std::string inner = t.target == nullptr ? "undefined" : display_name(*t.target);
      const std::size_t bracket = t.target != nullptr && t.target->kind == K::Array ? inner.find('[') : std::string::npos;
      const std::string count = "[" + std::to_string(t.count) + "]";
      return bracket == std::string::npos ? inner + count : inner.insert(bracket, count);
    }
    return edit::TypeMaker::name_of(t);
  }

 private:
  enum class Anonymous { Structure, Union, BitField };

  void set_category(const DataTypePtr& dt) {
    // GenericDataType.setCategoryPath; built-ins, pointers and arrays don't take one, nor an
    // auto-named typedef.
    if (dt == nullptr) return;
    if (dt->kind == K::Structure || dt->kind == K::Union || dt->kind == K::Function || dt->kind == K::Enum || (dt->kind == K::Typedef && !dt->auto_named)) {
      dt->category = category_;
    }
  }

  DataTypePtr builtin(std::string_view java_class) { return maker_.builtin(java_class); }

  DataTypePtr typedef_of(const std::string& name, const DataTypePtr& base) {
    auto r = maker_.typedef_type({}, name, base);
    if (!r) throw JavaError("IllegalArgumentException", r.error().message);
    return *r;
  }

  /// PointerDataType.getPointer(dt, pointerSize).
  DataTypePtr pointer(const DataTypePtr& target) {
    auto r = maker_.pointer(target, pointer_size_ < 1 || pointer_size_ > 8 ? -1 : pointer_size_);
    if (!r) throw JavaError("IllegalArgumentException", r.error().message);
    return *r;
  }

  /// createTypeDef: a typedef of a DWORD or a QWORD, by the pointer size.
  DataTypePtr word_typedef(const std::string& name) {
    if (pointer_size_ == 4) return typedef_of(name, builtin("DWordDataType"));
    if (pointer_size_ == 8) return typedef_of(name, builtin("QWordDataType"));
    throw JavaError("RuntimeException", "Invalid pointer size specified.");
  }

  DataTypePtr proper(std::string& b) {
    const char c = at(b);
    const auto take = [&] { b.erase(0, 1); };
    const auto wrapped = [&](const std::string& prefix) {
      take();
      DataTypePtr dt = parse(b);
      return typedef_of(prefix + display_name(*dt), dt);
    };
    switch (c) {
      case '@': {
        take();
        if (const std::optional<std::string> quoted = quoted_name(b)) return pointer(word_typedef(*quoted));
        return word_typedef("ID");
      }
      case '#': take(); return word_typedef("CLASS");
      case ':': take(); return typedef_of("SEL", pointer(builtin("CharDataType")));
      case 'c': take(); return builtin("CharDataType");
      case 'C': take(); return typedef_of("unsigned char", builtin("CharDataType"));
      case 's': take(); return typedef_of("short", builtin("WordDataType"));
      case 'S': take(); return typedef_of("unsigned short", builtin("WordDataType"));
      case 'i': take(); return typedef_of("int", builtin("DWordDataType"));
      case 'I': take(); return typedef_of("unsigned int", builtin("DWordDataType"));
      // Java's: a long is a QWORD on 32-bit too, and a bool a DWORD.
      case 'l': take(); return typedef_of("long", builtin("QWordDataType"));
      case 'L': take(); return typedef_of("unsigned long", builtin("QWordDataType"));
      case 'q': take(); return typedef_of("long long", builtin("QWordDataType"));
      case 'Q': take(); return typedef_of("unsigned long long", builtin("QWordDataType"));
      case 'f': take(); return builtin("FloatDataType");
      case 'd': take(); return builtin("DoubleDataType");
      case 'B': take(); return typedef_of("bool", builtin("DWordDataType"));
      case 'v': take(); return builtin("VoidDataType");
      case '?': take(); return builtin("Undefined4DataType");
      case '^': {
        take();
        return pointer(parse(b));
      }
      case '*': take(); return pointer(builtin("CharDataType"));
      case '%': throw JavaError("UnsupportedOperationException", "atom not supported");
      case '[': {
        take();
        const int count = number(b);
        DataTypePtr dt = parse(b);
        take_at(b);  // ']'
        if (count > 0) {
          auto r = maker_.array(dt, count, maker_.length(*dt));
          if (!r) throw JavaError("IllegalArgumentException", r.error().message);
          return *r;
        }
        // No elements: a pointer in place of the array.
        if (dt->kind == K::Pointer) return dt;
        return pointer(dt);
      }
      case '(': {
        take();
        const std::string name = composite_name(b, ')', Anonymous::Union);
        DataTypePtr u = maker_.union_type({}, name);
        while (at(b) != ')') add(*u, parse(b), std::nullopt);
        take();
        return existing_anonymous(u);
      }
      case '{': {
        take();
        const std::string name = composite_name(b, '}', Anonymous::Structure);
        DataTypePtr s = maker_.structure({}, name, 0);
        while (at(b) != '}') {
          const std::optional<std::string> field = quoted_name(b);
          if (at(b) == 'b') {
            // A structure of bit fields: the name goes back for the union of them.
            reinsert(b, field);
            add(*s, existing_anonymous(bit_fields(b)), field);
          } else {
            add(*s, parse(b), field);
          }
        }
        take();
        // Java's `if (struct.getLength() == 0) struct.add(DataType.DEFAULT)` never runs: an empty
        // structure's length is 1.
        return existing_anonymous(s);
      }
      case '!': throw JavaError("UnsupportedOperationException", "vector not supported");
      case 'r': return wrapped("const ");
      case 'n': return wrapped("IN ");
      case 'N': return wrapped("INOUT ");
      case 'o': return wrapped("OUT ");
      case 'O':
      case 'R': take(); return parse(b);
      case 'V': return wrapped("ONEWAY ");
      case 'A': return wrapped("ATOMIC ");
      default: break;
    }
    throw JavaError("UnsupportedOperationException", std::string("Unsupported Objective C type encoding: ") + c);
  }

  static void take_at(std::string& b) {
    if (b.empty()) throw JavaError("StringIndexOutOfBoundsException", "index 0,length 0");
    b.erase(0, 1);
  }

  void add(DataType& c, const DataTypePtr& dt, const std::optional<std::string>& name) {
    if (auto r = maker_.add(c, dt, -1, name, std::nullopt); !r) throw JavaError("IllegalArgumentException", r.error().message);
  }

  /// parseBitFields: Ghidra's bit fields simulated, a union of a typedef as wide as them all,
  /// a member per field.
  DataTypePtr bit_fields(std::string& b) {
    DataTypePtr u = maker_.union_type(category_, unique_name(Anonymous::BitField));
    std::vector<std::string> names;
    int next_default = 0, total = 0;
    while (true) {
      std::optional<std::string> name = quoted_name(b);
      if (at(b) != 'b') {
        reinsert(b, name);
        break;
      }
      if (!name) name = "bitField" + std::to_string(next_default++);
      b.erase(0, 1);
      const int bits = number(b);
      names.push_back(*name + "_" + std::to_string(bits));
      total += bits;
    }
    DataTypePtr dt = bit_field_type(total);
    dt->category = category_;
    for (const std::string& n : names) add(*u, dt, n);
    return u;
  }

  DataTypePtr bit_field_type(int bits) {
    const int remainder = bits % 8 == 0 ? 0 : 8 - bits % 8;
    switch ((bits + remainder) / 8) {
      case 1: return typedef_of("OneByteBitField", builtin("ByteDataType"));
      case 2: return typedef_of("TwoByteBitField", builtin("WordDataType"));
      case 3:
      case 4: return typedef_of("FourByteBitField", builtin("DWordDataType"));
      case 5:
      case 6:
      case 7:
      case 8: return typedef_of("EightByteBitField", builtin("QWordDataType"));
      default: break;
    }
    throw JavaError("IllegalArgumentException", "");
  }

  /// checkForExistingAnonymousEquivalent: every composite is kept, but only an anonymous one is
  /// looked for among them.
  DataTypePtr existing_anonymous(const DataTypePtr& c) {
    if (c->name.starts_with("Anonymous")) {
      for (const DataTypePtr& known : anonymous_) {
        auto same = maker_.editor().equivalent(known, c);
        if (!same) throw EditFailure(same.error());
        if (*same) return known;
      }
    }
    anonymous_.push_back(c);
    return c;
  }

  /// parseCompositeName: an unknown name is a new anonymous one; else up to an '=' before the
  /// first end character anywhere after, or up to that end.
  std::string composite_name(std::string& b, char end, Anonymous kind) {
    if (at(b) == '?') {
      b.erase(0, 1);
      if (at(b) == '=') b.erase(0, 1);
      return unique_name(kind);
    }
    const std::size_t end_at = b.find(end);
    const std::size_t equal_at = b.find('=');
    if (equal_at != std::string::npos && end_at != std::string::npos && equal_at < end_at) {
      std::string name = b.substr(0, equal_at);
      b.erase(0, equal_at + 1);
      return name;
    }
    if (end_at != std::string::npos) {
      std::string name = b.substr(0, end_at);
      b.erase(0, end_at);
      return name;
    }
    throw JavaError("IllegalArgumentException", "Name cannot be null.");
  }

  std::string unique_name(Anonymous kind) {
    static constexpr const char* kPrefixes[] = {"AnonymousStructure", "AnonymousUnion", "AnonymousBitField"};
    const int i = static_cast<int>(kind);
    return kPrefixes[i] + std::to_string(index_[i]++);
  }

  static std::optional<std::string> quoted_name(std::string& b) {
    if (at(b) != '"') return std::nullopt;
    const std::size_t close = b.find('"', 1);
    if (close == std::string::npos) throw JavaError("StringIndexOutOfBoundsException", "begin 1, end -1, length " + std::to_string(b.size()));
    std::string name = b.substr(1, close - 1);
    b.erase(0, close + 1);
    return name;
  }

  static void reinsert(std::string& b, const std::optional<std::string>& name) {
    if (name) b.insert(0, "\"" + *name + "\"");
  }

  edit::TypeMaker& maker_;
  int pointer_size_;
  std::vector<std::string> category_;
  std::vector<DataTypePtr> anonymous_;
  int index_[3] = {0, 0, 0};
};

/// ObjcState and what both metadata kinds share: the edits as Java makes them, each a step.
class Session {
 public:
  Session(Manager& m, std::vector<std::string> category)
      : m_(m), maker_(m.editor()), encodings_(maker_, m.program().pointer_size(), std::move(category)), pointer_size_(m.program().pointer_size()) {}
  ~Session() { maker_.release(); }
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  Manager& manager() { return m_; }
  edit::Editor& ed() { return m_.editor(); }
  listing::ListingModel& model() { return m_.model(); }
  const program::Program& program() { return m_.program(); }
  edit::TypeMaker& maker() { return maker_; }
  int pointer_size() const { return pointer_size_; }
  bool is32() const { return pointer_size_ == 4; }
  const program::AddressSpace* space() { return program().addresses().default_space(); }

  /// AddressSpace.getAddress(offset): past the space, Java's AddressOutOfBoundsException.
  Address address(std::uint64_t offset) {
    const program::AddressSpace* s = space();
    if (offset > s->max_offset()) throw JavaError("AddressOutOfBoundsException", "Offset must be between 0x0 and 0x" + hex(s->max_offset()) + ", got 0x" + hex(offset) + " instead!");
    return Address{s, offset};
  }

  static std::string hex(std::uint64_t v) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    do {
      out.insert(out.begin(), kDigits[v & 15]);
      v >>= 4;
    } while (v != 0);
    return out;
  }

  /// An edit as its own step; what Java throws for it is `java_class`.
  void edit(std::string_view java_class, const std::function<Result<void>()>& body) {
    auto r = m_.step(std::string(kName), body);
    if (r) return;
    if (fatal(r.error())) throw EditFailure(r.error());
    throw JavaError(std::string(java_class), r.error().message);
  }

  // Types.
  DataTypePtr builtin(std::string_view java_class) { return maker_.builtin(java_class); }
  DataTypePtr dword() { return builtin("DWordDataType"); }
  DataTypePtr qword() { return builtin("QWordDataType"); }
  DataTypePtr word() { return builtin("WordDataType"); }
  DataTypePtr ascii() { return builtin("CharDataType"); }
  DataTypePtr string() { return builtin("StringDataType"); }
  DataTypePtr void_type() { return builtin("VoidDataType"); }
  DataTypePtr word_or_qword() { return is32() ? dword() : qword(); }
  /// new PointerDataType(dt): the program's size.
  DataTypePtr pointer(const DataTypePtr& target) { return must(maker_.pointer(target, -1)); }
  /// PointerDataType.getPointer(dt, size).
  DataTypePtr pointer(const DataTypePtr& target, int size) { return must(maker_.pointer(target, size < 1 || size > 8 ? -1 : size)); }
  DataTypePtr structure(const std::string& name) { return maker_.structure({}, name, 0); }
  DataTypePtr typedef_of(const std::string& name, const DataTypePtr& base) { return must(maker_.typedef_type({}, name, base)); }
  /// new PointerTypedef(null, referenced, 4, null, RELATIVE): auto-named from the pointer and its
  /// setting, in the referenced type's category.
  DataTypePtr relative_pointer(const DataTypePtr& referenced) {
    DataTypePtr ptr = pointer(referenced, 4);
    auto out = std::make_shared<DataType>();
    out->kind = K::Typedef;
    out->auto_named = true;
    out->pointer_type = 2;  // PointerType.RELATIVE
    out->target = ptr;
    out->category = referenced != nullptr ? referenced->category : std::vector<std::string>{};
    out->name = edit::TypeMaker::name_of(*ptr) + " __((relative))";
    return out;
  }
  /// Structure.add(dt, length, name, comment); a length of -1 is the type's own.
  void add(DataType& s, const DataTypePtr& type, int length, const std::string& name, const std::optional<std::string>& comment = std::nullopt) {
    if (auto r = maker_.add(s, type, length, name, comment); !r) throw JavaError("IllegalArgumentException", r.error().message);
  }
  void add(DataType& s, const DataTypePtr& type, const std::string& name, const std::optional<std::string>& comment = std::nullopt) { add(s, type, -1, name, comment); }
  int length(const DataType& t) { return maker_.length(t); }

  template <typename T>
  T must(Result<T> r) {
    if (!r) throw JavaError(r.error().code == Errc::InvalidArgument ? "IllegalArgumentException" : "RuntimeException", r.error().message);
    return std::move(*r);
  }

  // Data.
  /// Listing.getDefinedDataAt.
  const program::DefinedData* defined_at(Address a) {
    const auto& all = model().defined_data();
    const auto it = all.find(a);
    return it == all.end() || it->second.type == 0 ? nullptr : &it->second;
  }

  /// DataTypeManager.resolve of a type made here, as a step of its own (the data made of it after
  /// sees it, for its references).
  std::int64_t resolve(const DataTypePtr& dt) {
    if (dt->program_id) return *dt->program_id;
    std::int64_t id = 0;
    edit("IllegalArgumentException", [&]() -> Result<void> {
      auto r = maker_.resolve(dt, edit::ConflictHandler::Default);
      if (!r) return std::unexpected(r.error());
      id = *(*r)->program_id;
      return {};
    });
    return id;
  }

  /// CodeManager.createCodeUnit resolves the type only once checkValidAddressRange has found room:
  /// a create that fails adds no type. CodeUnitInsertionException when it fails.
  void check_room(Address at, const DataTypePtr& dt, edit::ClearData mode) {
    if (dt->program_id) return;
    const auto same = [&](std::int64_t id) {
      if (id == 0) return false;
      auto e = ed().equivalent(id, dt);
      return e && *e;
    };
    auto r = ed().check_apply_data(at, length(*dt), edit::TypeMaker::name_of(*dt), model(), mode, same);
    if (r) return;
    if (fatal(r.error())) throw EditFailure(r.error());
    throw JavaError("CodeUnitInsertionException", r.error().message);
  }

  /// DataUtilities.createData(program, at, dt, -1, mode): CodeUnitInsertionException when it fails.
  void apply(Address at, const DataTypePtr& dt, edit::ClearData mode) {
    check_room(at, dt, mode);
    const std::int64_t id = resolve(dt);
    edit("CodeUnitInsertionException", [&]() -> Result<void> { return ed().apply_data(at, edit::TypeSpec::stored(id), model(), mode); });
  }

  /// ObjcUtils.createData: data of an equivalent type there stays, else what's in the way of
  /// default data is cleared.
  void create_data(Address at, const DataTypePtr& dt) {
    if (const program::DefinedData* d = defined_at(at)) {
      auto same = ed().equivalent(d->type, dt);
      if (!same) throw EditFailure(same.error());
      if (*same) return;
    }
    apply(at, dt, edit::ClearData::Default);
  }

  /// Listing.clearCodeUnits(at, at + length - 1, false) and Listing.createData(at, dt): Objective-C
  /// 1's way.
  void clear_and_create(Address at, const DataTypePtr& dt) {
    const int len = length(*dt);
    const std::uint64_t last = at.offset + static_cast<std::uint64_t>(len - 1);
    if (len < 1 || last < at.offset || last > at.space->max_offset()) throw JavaError("AddressOutOfBoundsException", "Address Overflow in add");
    edit("IllegalArgumentException", [&]() -> Result<void> { return ed().clear_code_units(at, Address{at.space, last}, false, model()); });
    check_room(at, dt, edit::ClearData::None);
    const std::int64_t id = resolve(dt);
    edit("CodeUnitInsertionException", [&]() -> Result<void> { return ed().create_data(at, edit::TypeSpec::stored(id), model()); });
  }

  // Symbols.
  /// SymbolTable.getNamespace(name, parent), else createNameSpace(parent, name, IMPORTED).
  std::int64_t get_namespace(std::int64_t parent, const std::string& name) {
    std::int64_t id = 0;
    edit("DuplicateNameException", [&]() -> Result<void> {
      auto found = ed().find_namespace(parent, name, true);
      if (!found) return std::unexpected(found.error());
      if (*found) {
        id = **found;
        return {};
      }
      auto made = ed().create_namespace(parent, name, ed().imported_source());
      if (!made) return std::unexpected(made.error());
      id = *made;
      return {};
    });
    return id;
  }

  /// ObjcUtils.createNamespace: the path from the global namespace, made as need be. A name
  /// Java has as null is an InvalidInputException.
  std::int64_t create_namespace(const std::vector<std::optional<std::string>>& path) {
    std::int64_t parent = 0;
    for (const std::optional<std::string>& name : path) {
      if (!name) throw JavaError("InvalidInputException", "Symbol name can't be null");
      parent = get_namespace(parent, *name);
    }
    return parent;
  }

  /// ObjcUtils.getClassNamespace(program, null, name): the global class of the name, else a new one.
  std::int64_t class_namespace(const std::optional<std::string>& name) {
    if (!name) throw JavaError("InvalidInputException", "Symbol name can't be null");
    std::int64_t id = 0;
    edit("DuplicateNameException", [&]() -> Result<void> {
      auto found = ed().find_namespace(0, *name, false);
      if (!found) return std::unexpected(found.error());
      if (*found) {
        auto is = ed().is_class(**found);
        if (!is) return std::unexpected(is.error());
        if (*is) {
          id = **found;
          return {};
        }
      }
      auto made = ed().create_class(0, *name, ed().imported_source());
      if (!made) return std::unexpected(made.error());
      id = *made;
      return {};
    });
    return id;
  }

  /// A namespace's name (Namespace.getName): the global one's is "Global".
  std::string namespace_name(std::int64_t id) {
    if (id == 0) return "Global";
    const program::Symbol* s = model().symbols().find(id);
    return s == nullptr ? std::string() : model().symbols().name(*s);
  }

  /// ObjcUtils.createSymbol: an IMPORTED label made primary.
  void create_symbol(std::int64_t ns, const std::optional<std::string>& name, Address at) {
    if (!name) throw JavaError("InvalidInputException", "Symbol name can't be null");
    edit("InvalidInputException", [&]() -> Result<void> {
      auto id = ed().create_label(at, *name, ns, ed().imported_source());
      if (!id) return std::unexpected(id.error());
      auto p = ed().set_primary(*id);
      if (!p) return std::unexpected(p.error());
      return {};
    });
  }

  /// SymbolTable.createLabel(at, name, ANALYSIS) in the global namespace, left as it is.
  void create_label(const std::string& name, Address at) {
    edit("InvalidInputException", [&]() -> Result<void> {
      auto id = ed().create_label(at, name, 0, ed().analysis_source());
      if (!id) return std::unexpected(id.error());
      return {};
    });
  }

  void log(std::string message) { m_.log(std::string(kName), std::move(message)); }

  // ObjcState.
  std::set<std::uint64_t> been_applied;
  /// methodMap: the order a HashMap of the addresses gives, each with the last method put.
  std::vector<Address> method_order;
  std::map<Address, std::pair<std::string, fo::MethodType>> methods;
  std::set<Address> thumb;

  /// ObjcMethod.applyTo: the implementation labeled in `ns` and kept for createMethods.
  void apply_method(std::int64_t ns, std::uint64_t implementation, const std::optional<std::string>& name, const std::string& types, fo::MethodType type) {
    if (implementation == 0) return;
    if (!name || name->empty()) return;
    const bool is_thumb = this->is_thumb(implementation);
    if (is_thumb) implementation -= 1;
    const Address at = address(implementation);
    create_symbol(ns, name, at);
    if (!methods.contains(at)) method_order.push_back(at);
    methods.insert_or_assign(at, std::pair{types, type});
    if (is_thumb) thumb.insert(at);
  }

  /// ObjcUtils.isThumb: an odd address in an executable block of an ARM program.
  bool is_thumb(std::uint64_t offset) {
    if (program().language().processor != "ARM") return false;
    const program::MemoryBlock* b = program().block_at(address(offset));
    return b != nullptr && (b->flags & program::MemoryBlock::Execute) != 0 && offset % 2 != 0;
  }

  /// ObjcUtils.createMethods: each method, in methodMap's order, disassembled, made a function
  /// and given its signature.
  void create_methods() {
    for (const Address& at : program::java_hash_order(method_order)) {
      if (m_.monitor().canceled()) break;
      // setThumbBit.
      if (thumb.contains(at) && program().registers().find("TMode") != nullptr) {
        edit("RuntimeException", [&]() -> Result<void> { return ed().set_register_value("TMode", at, at, 1); });
      }
      program::AddressSet start;
      start.add(at);
      DisassembleCommand disassemble(start, std::nullopt, true);
      if (auto r = disassemble.apply(m_); !r) throw EditFailure(r.error());
      CreateFunctionCommand function(start);
      if (auto r = function.apply(m_); !r) throw EditFailure(r.error());
      const auto& [types, type] = methods.at(at);
      try {
        method_signature(at, types);
      } catch (const JavaError&) {
        // Msg.error: "Unhandled method signature: ", to the application's log.
      }
    }
  }

  /// Objc1TypeEncodings.processMethodSignature: the encoding's return and parameters (each the
  /// program's type of its name where there's just one) over the function's formal signature,
  /// applied, and its stack size the function's comment if it has none.
  void method_signature(Address at, const std::string& types) {
    const program::Function* method = model().function_at(at);
    if (method == nullptr) return;
    std::string buffer = types;
    DataTypePtr result = encodings_.parse(buffer);
    const program::FunctionManager& functions = model().functions();
    auto definition = std::make_shared<DataType>();
    definition->kind = K::Function;
    definition->name = model().symbols().name(*method->symbol);
    definition->varargs = method->varargs();
    definition->noreturn = method->noreturn();
    definition->convention = functions.convention_name(*method);
    definition->managed = true;
    if (auto r = maker_.set_return(*definition, result); !r) throw JavaError("IllegalArgumentException", r.error().message);
    const int total = encodings_.number(buffer);
    std::vector<DataType::Parameter> params;
    while (!buffer.empty()) {
      DataTypePtr param = encodings_.parse(buffer);
      if (std::isdigit(static_cast<unsigned char>(Encodings::at(buffer))) != 0) encodings_.number(buffer);
      // findDataTypes(name): the program's, where it has one type of the name.
      const std::vector<const program::DataTypeRecord*> named = model().types().named_like(edit::TypeMaker::name_of(*param));
      if (named.size() == 1) {
        auto stored = maker_.stored(named.front()->id);
        if (!stored) throw EditFailure(stored.error());
        param = *stored;
      }
      auto p = maker_.parameter(std::nullopt, param, std::nullopt);
      if (!p) throw JavaError("IllegalArgumentException", p.error().message);
      params.push_back(std::move(*p));
    }
    maker_.set_arguments(*definition, std::move(params));
    // updateFunction resolves the return and then each parameter's type; here a step ahead, so
    // the apply sees the types (a typedef of void, which a return may be, among them).
    edit("RuntimeException", [&]() -> Result<void> {
      const auto resolved = [&](DataTypePtr& t) -> Result<void> {
        if (t == nullptr || t->program_id) return {};
        auto r = maker_.resolve(t, edit::ConflictHandler::Default);
        if (!r) return std::unexpected(r.error());
        t = *r;
        return {};
      };
      if (auto r = resolved(definition->target); !r) return r;
      for (DataType::Parameter& param : definition->parameters) {
        if (auto r = resolved(param.type); !r) return r;
      }
      return {};
    });
    const std::int64_t id = method->symbol->id;
    edit("RuntimeException", [&]() -> Result<void> {
      auto applied = ed().apply_signature(id, *definition, ed().analysis_source());
      if (!applied) return std::unexpected(applied.error());
      return {};
    });
    // Function.getComment: the plate comment at its entry.
    auto existing = ed().comment(at, edit::CommentKind::Plate);
    if (!existing) throw EditFailure(existing.error());
    if (!*existing) {
      const std::string text = "Function Stack Size: 0x" + hex(static_cast<std::uint32_t>(total)) + " bytes";
      edit("RuntimeException", [&]() -> Result<void> { return ed().set_comment(at, edit::CommentKind::Plate, text); });
    }
  }

  /// ObjcUtils.fixupReferences: in the named sections, references to offset 0 removed and Thumb
  /// ones moved off their odd byte.
  void fixup_references(const std::vector<std::string>& sections) {
    program::AddressSet set;
    for (const std::string& name : sections) {
      // Memory.getBlock: the first of the name.
      for (const program::MemoryBlock& b : program().blocks()) {
        if (b.name != name) continue;
        set.add(b.start, b.end());
        break;
      }
    }
    std::vector<program::Reference> refs;
    for (const program::AddressSet::Range& r : set.ranges()) {
      const auto& from = model().references().from();
      for (auto it = from.lower_bound(r.first); it != from.end() && it->first <= r.last; ++it) refs.insert(refs.end(), it->second.begin(), it->second.end());
    }
    for (const program::Reference& ref : refs) {
      if (m_.monitor().canceled()) break;
      if (ref.to.offset == 0) {
        edit("RuntimeException", [&]() -> Result<void> { return ed().remove_reference(ref.from, ref.to, ref.op); });
      }
      if (ref.to.space != nullptr && ref.to.space == space() && is_thumb(ref.to.offset)) {
        edit("RuntimeException", [&]() -> Result<void> {
          if (auto r = ed().remove_reference(ref.from, ref.to, ref.op); !r) return r;
          return ed().add_memory_reference(ref.from, Address{ref.to.space, ref.to.offset - 1}, ref.type, ref.source, ref.op);
        });
      }
    }
  }

  /// ObjcUtils.setBlocksReadOnly: the first block of each name.
  void set_read_only(const std::vector<std::string>& names) {
    for (const std::string& name : names) {
      for (const program::MemoryBlock& b : program().blocks()) {
        if (b.name != name) continue;
        const Address start = b.start;
        const auto flags = static_cast<std::uint8_t>(b.flags & ~program::MemoryBlock::Write);
        edit("RuntimeException", [&]() -> Result<void> { return ed().set_block_flags(start, flags); });
        break;
      }
    }
  }

 private:
  Manager& m_;
  edit::TypeMaker maker_;
  Encodings encodings_;
  int pointer_size_;
};

// --- Objective-C 2 ---------------------------------------------------------------------------

/// Objc2TypeMetadata.applyTo and the Objc2* structures' toDataType and applyTo.
class Objc2Apply {
 public:
  Objc2Apply(Session& s, const fo::Objc2& md) : s_(s), md_(md) {}

  void apply() {
    std::vector<Address> refs;
    for (const std::uint64_t r : md_.refs) refs.push_back(s_.address(r));
    for (const Address& at : program::java_hash_order(refs)) {
      try {
        s_.apply(at, s_.pointer(nullptr), edit::ClearData::Single);
      } catch (const JavaError& e) {
        s_.log("Objc2TypeMetadata> Failed to create pointer at " + program::ghidra_address_string(at) + ": " + e.what());
      }
    }
    for (const fo::ImageInfo& info : md_.image_infos) guarded("Objc2ImageInfo", info.base, [&] { s_.create_data(s_.address(info.base), image_info_type()); });
    for (const fo::Category& c : md_.categories) guarded("Objc2Category", c.base, [&] { apply_category(c); });
    for (const fo::Class* c : md_.classes) guarded("Objc2Class", c->base, [&] { apply_class(*c, 0); });
    for (const fo::Protocol& p : md_.protocols) {
      guarded("Objc2Protocol", p.base, [&] { apply_protocol(p, s_.create_namespace({std::string(kNamespace), std::string("Protocols"), p.name})); });
    }
    for (const fo::MessageReference& m : md_.message_refs) guarded("Objc2MessageReference", m.base, [&] { apply_message_ref(m); });
    s_.create_methods();
    // getObjectiveC2SectionNames: Objc2Constants' section fields, then __data.
    s_.fixup_references({"__objc_catlist", "__objc_classlist", "__objc_classrefs", "__objc_const", "__objc_data", "__objc_imageinfo", "__objc_msgrefs",
                         "__objc_nlclslist", "__objc_protolist", "__objc_protorefs", "__objc_selrefs", "__objc_superrefs", "__objc_stubs", "__data"});
    // createInstanceVariables: processInstanceVariableSignature does nothing (its body is a TODO).
    s_.set_read_only({"__objc_data", "__objc_classrefs", "__objc_msgrefs", "__objc_selrefs", "__objc_superrefs", "__objc_protorefs"});
  }

 private:
  /// The applyTo loop's catch: what's thrown is logged, and on to the next.
  void guarded(std::string_view java_class, std::uint64_t base, const std::function<void()>& body) {
    try {
      body();
    } catch (const JavaError& e) {
      s_.log("Objc2TypeMetadata> Failed to markup: " + structure_text(java_class, base) + ": " + e.what());
    }
  }

  /// A try whose catch does nothing.
  static void quietly(const std::function<void()>& body) {
    try {
      body();
    } catch (const JavaError&) {
    }
  }

  DataTypePtr in_category(DataTypePtr s) {
    s->category = kObjc2Category;
    return s;
  }

  // toDataType.
  DataTypePtr image_info_type() {
    DataTypePtr s = s_.structure("objc_image_info");
    s_.add(*s, s_.dword(), "version");
    s_.add(*s, s_.dword(), "flags");
    return in_category(s);
  }

  DataTypePtr generic(const std::string& name, const std::string& count_name) {
    DataTypePtr s = s_.structure(name);
    s_.add(*s, s_.dword(), count_name.empty() ? "entsize" : count_name);
    s_.add(*s, s_.dword(), "count");
    return in_category(s);
  }
  DataTypePtr method_list_generic() { return generic("method_list_t", "entsizeAndFlags"); }
  DataTypePtr ivar_list_generic() { return generic("ivar_list_t", ""); }
  DataTypePtr property_list_generic() { return generic("objc_property_list", ""); }
  DataTypePtr protocol_list_generic() {
    DataTypePtr s = s_.structure("protocol_list_t");
    s_.add(*s, s_.word_or_qword(), "count");
    return in_category(s);
  }

  DataTypePtr method_type(const fo::Method& m) {
    DataTypePtr s = s_.structure(std::string("method") + (m.small ? "_small" : "") + "_t");
    if (m.small) {
      const std::string comment = "RelativePointer";
      if (m.opt && m.opt->relative_selector_base > 0) {
        s_.add(*s, s_.dword(), "name", comment + " + " + Session::hex(m.opt->address + static_cast<std::uint64_t>(m.opt->relative_selector_base)));
      } else {
        s_.add(*s, s_.relative_pointer(s_.pointer(s_.string())), "name", comment);
      }
      s_.add(*s, s_.relative_pointer(s_.string()), "types", comment);
      s_.add(*s, s_.relative_pointer(s_.void_type()), "imp", comment);
    } else {
      s_.add(*s, s_.pointer(s_.string()), s_.pointer_size(), "name");
      s_.add(*s, s_.pointer(s_.string()), s_.pointer_size(), "types");
      s_.add(*s, s_.pointer(s_.void_type()), s_.pointer_size(), "imp");
    }
    return in_category(s);
  }

  DataTypePtr method_list_type(const fo::MethodList& l) {
    DataTypePtr s = s_.structure("method_list_t" + std::string(l.small() ? "_small" : "") + "_" + std::to_string(l.count) + "_");
    s_.add(*s, s_.dword(), "entsizeAndFlags");
    s_.add(*s, s_.dword(), "count");
    for (std::size_t i = 0; i < l.methods.size(); ++i) s_.add(*s, method_type(l.methods[i]), "method" + std::to_string(i));
    return in_category(s);
  }

  DataTypePtr ivar_type() {
    DataTypePtr s = s_.structure("ivar_t");
    s_.add(*s, s_.pointer(s_.word_or_qword()), s_.pointer_size(), "offset");
    s_.add(*s, s_.pointer(s_.string()), s_.pointer_size(), "name");
    s_.add(*s, s_.pointer(s_.string()), s_.pointer_size(), "type");
    s_.add(*s, s_.dword(), "alignment");
    s_.add(*s, s_.dword(), "size");
    return in_category(s);
  }

  DataTypePtr ivar_list_type(const fo::IvarList& l) {
    DataTypePtr s = s_.structure("ivar_list_t_" + std::to_string(l.count) + "_");
    s_.add(*s, s_.dword(), "entsize");
    s_.add(*s, s_.dword(), "count");
    for (std::size_t i = 0; i < l.ivars.size(); ++i) s_.add(*s, ivar_type(), "var" + std::to_string(i));
    return in_category(s);
  }

  DataTypePtr property_type() {
    DataTypePtr s = s_.structure("objc_property");
    // Java's: both fields are named "name".
    s_.add(*s, s_.pointer(s_.ascii()), s_.pointer_size(), "name");
    s_.add(*s, s_.pointer(s_.ascii()), s_.pointer_size(), "name");
    return in_category(s);
  }

  DataTypePtr property_list_type(const fo::PropertyList& l) {
    DataTypePtr s = s_.structure("objc_property_list_" + std::to_string(l.count) + "_");
    s_.add(*s, s_.dword(), "entsize");
    s_.add(*s, s_.dword(), "count");
    for (std::size_t i = 0; i < l.properties.size(); ++i) s_.add(*s, property_type(), "property" + std::to_string(i));
    return in_category(s);
  }

  DataTypePtr protocol_type() {
    DataTypePtr s = s_.structure("protocol_t");
    const int ptr = s_.pointer_size();
    s_.add(*s, s_.word_or_qword(), "isa");
    s_.add(*s, s_.pointer(s_.string()), ptr, "name");
    s_.add(*s, s_.pointer(protocol_list_generic()), ptr, "protocols");
    for (const char* name : {"instanceMethods", "classMethods", "optionalInstanceMethods", "optionalClassMethods"}) s_.add(*s, s_.pointer(method_list_generic()), ptr, name);
    s_.add(*s, s_.pointer(property_list_generic()), ptr, "instanceProperties");
    s_.add(*s, s_.word_or_qword(), "unknown0");
    s_.add(*s, s_.word_or_qword(), "unknown1");
    return in_category(s);
  }

  DataTypePtr protocol_list_type(const fo::ProtocolList& l) {
    DataTypePtr s = s_.structure("protocol_list_t_" + std::to_string(l.protocols.size()) + "_");
    s_.add(*s, s_.word_or_qword(), "count");
    for (std::size_t i = 0; i < l.protocols.size(); ++i) s_.add(*s, s_.pointer(protocol_type()), s_.pointer_size(), "protocol" + std::to_string(i));
    return in_category(s);
  }

  DataTypePtr class_rw_type() {
    DataTypePtr s = s_.structure("class_rw_t");
    const int ptr = s_.pointer_size();
    if (s_.is32()) {
      for (const char* name : {"flags", "instanceStart", "instanceSize", "reserved"}) s_.add(*s, s_.dword(), name);
    } else {
      for (const char* name : {"flags", "instanceStart", "instanceSize"}) s_.add(*s, s_.qword(), name);
    }
    s_.add(*s, s_.pointer(s_.ascii()), ptr, "name");
    s_.add(*s, s_.pointer(method_list_generic()), ptr, "baseMethods");
    s_.add(*s, s_.pointer(protocol_list_generic()), ptr, "baseProtocols");
    s_.add(*s, s_.pointer(ivar_list_generic()), ptr, "ivars");
    s_.add(*s, s_.word_or_qword(), "weakIvarLayout");
    s_.add(*s, s_.pointer(property_list_generic()), ptr, "baseProperties");
    return in_category(s);
  }

  /// Objc2Class.toDataType: a class without its cache or vtable throws (NullPointerException);
  /// one without data points to a fake class_rw_t, the same structure.
  DataTypePtr class_type(const fo::Class& c) {
    DataTypePtr s = s_.structure("class_t");
    const int ptr = s_.pointer_size();
    s_.add(*s, s_.pointer(s), ptr, "isa");
    s_.add(*s, s_.pointer(s), ptr, "superclass");
    if (!c.cache) throw JavaError("NullPointerException", "");
    s_.add(*s, s_.typedef_of("Cache", s_.word_or_qword()), "cache");
    if (!c.vtable) throw JavaError("NullPointerException", "");
    s_.add(*s, s_.typedef_of(c.vtable->small ? "ImplementationOffset" : "Implementation", c.vtable->small ? s_.dword() : s_.word_or_qword()), "vtable");
    s_.add(*s, s_.pointer(class_rw_type()), ptr, "data");
    return in_category(s);
  }

  DataTypePtr category_type(const fo::Category& c) {
    DataTypePtr s = s_.structure(c.cls == nullptr ? "category_t<no_class>" : "category_t");
    const int ptr = s_.pointer_size();
    s_.add(*s, s_.pointer(s_.string()), ptr, "name");
    s_.add(*s, c.cls == nullptr ? s_.pointer(s_.void_type()) : s_.pointer(class_type(*c.cls)), ptr, "cls");
    s_.add(*s, s_.pointer(method_list_generic()), ptr, "instanceMethods");
    s_.add(*s, s_.pointer(method_list_generic()), ptr, "classMethods");
    s_.add(*s, s_.pointer(protocol_list_generic()), ptr, "protocols");
    s_.add(*s, s_.pointer(property_list_generic()), ptr, "instanceProperties");
    return in_category(s);
  }

  DataTypePtr message_ref_type() {
    DataTypePtr s = s_.structure("message_ref");
    s_.add(*s, s_.pointer(s_.void_type()), s_.pointer_size(), "imp");
    s_.add(*s, s_.pointer(s_.ascii()), s_.pointer_size(), "sel");
    return in_category(s);
  }

  // applyTo.
  /// Objc2Class.applyTo: once (circular references), then its isa, superclass and data.
  void apply_class(const fo::Class& c, std::int64_t ns) {
    if (!s_.been_applied.insert(c.base).second) return;
    const Address at = s_.address(c.base);
    quietly([&] { s_.create_data(at, class_type(c)); });
    quietly([&] {
      const std::int64_t class_ns = s_.create_namespace({std::string(kNamespace), std::string("class_t")});
      if (!c.data) throw JavaError("NullPointerException", "");
      s_.create_symbol(class_ns, c.data->name, at);
    });
    if (c.isa != nullptr) apply_class(*c.isa, ns);
    if (c.superclass != nullptr) apply_class(*c.superclass, ns);
    if (c.data) apply_class_rw(*c.data);
  }

  /// Objc2ClassRW.applyTo: its lists go in the class of its name, made where there's none.
  void apply_class_rw(const fo::ClassRW& rw) {
    const Address at = s_.address(rw.base);
    quietly([&] { s_.create_data(at, class_rw_type()); });
    quietly([&] { s_.create_symbol(s_.create_namespace({std::string(kNamespace), std::string("class_rw_t")}), rw.name, at); });
    const std::int64_t class_ns = s_.class_namespace(rw.name);
    if (rw.base_methods) apply_method_list(*rw.base_methods, class_ns);
    if (rw.base_protocols) apply_protocol_list(*rw.base_protocols, class_ns);
    if (rw.ivars) apply_ivar_list(*rw.ivars, class_ns);
    if (rw.base_properties) apply_property_list(*rw.base_properties, class_ns);
  }

  /// ObjcMethodList.applyTo: once, labeled in objc::method_list_t by its namespace's name, then
  /// its methods. A failed structure is only Msg.warn's.
  void apply_method_list(const fo::MethodList& l, std::int64_t ns) {
    if (l.base == 0) return;
    if (!s_.been_applied.insert(l.base).second) return;
    const Address at = s_.address(l.base);
    quietly([&] { s_.create_data(at, method_list_type(l)); });
    quietly([&] { s_.create_symbol(s_.create_namespace({std::string(kNamespace), std::string("method_list_t")}), s_.namespace_name(ns), at); });
    for (const fo::Method& m : l.methods) s_.apply_method(ns, m.imp.imp, m.name, m.types, m.type);
  }

  void apply_ivar_list(const fo::IvarList& l, std::int64_t ns) {
    const Address at = s_.address(l.base);
    quietly([&] { s_.create_data(at, ivar_list_type(l)); });
    quietly([&] { s_.create_symbol(s_.create_namespace({std::string(kNamespace), std::string("ivar_list_t")}), s_.namespace_name(ns), at); });
    for (const fo::Ivar& v : l.ivars) {
      // Objc2InstanceVariable.applyTo. Java's quirk: `name == null && name.length() == 0`, so a
      // variable without a name throws rather than being skipped.
      if (v.offset == 0) continue;
      if (!v.name) throw JavaError("NullPointerException", "");
      s_.create_symbol(ns, v.name, s_.address(v.offset));
    }
  }

  void apply_property_list(const fo::PropertyList& l, std::int64_t ns) {
    const Address at = s_.address(l.base);
    quietly([&] { s_.create_data(at, property_list_type(l)); });
    quietly([&] { s_.create_symbol(s_.create_namespace({std::string(kNamespace), std::string("objc_property_list")}), s_.namespace_name(ns), at); });
  }

  void apply_protocol_list(const fo::ProtocolList& l, std::int64_t ns) {
    const Address at = s_.address(l.base);
    quietly([&] { s_.create_data(at, protocol_list_type(l)); });
    quietly([&] { s_.create_symbol(s_.create_namespace({std::string(kNamespace), std::string("protocol_list_t")}), s_.namespace_name(ns), at); });
    for (const fo::Protocol& p : l.protocols) apply_protocol(p, ns);
  }

  void apply_protocol(const fo::Protocol& p, std::int64_t ns) {
    const Address at = s_.address(p.base);
    quietly([&] { s_.create_data(at, protocol_type()); });
    quietly([&] { s_.create_symbol(s_.create_namespace({std::string(kNamespace), std::string("protocol_t")}), p.name, at); });
    if (p.protocols) apply_protocol_list(*p.protocols, ns);
    const std::array<const std::optional<fo::MethodList>*, 4> lists{&p.instance_methods, &p.class_methods, &p.optional_instance_methods, &p.optional_class_methods};
    for (const std::optional<fo::MethodList>* l : lists) {
      if (*l) apply_method_list(**l, ns);
    }
    if (p.instance_properties) apply_property_list(*p.instance_properties, ns);
  }

  /// Objc2Category.applyTo: its lists go in objc::Categories::<class>_<category>_ (the category's
  /// name alone where the class or its data is missing).
  void apply_category(const fo::Category& c) {
    const Address at = s_.address(c.base);
    quietly([&] { s_.create_data(at, category_type(c)); });
    quietly([&] { s_.create_symbol(s_.create_namespace({std::string(kNamespace), std::string("category_t")}), c.name, at); });
    std::optional<std::string> name = c.name;
    if (c.cls != nullptr && c.cls->data) {
      // String concatenation: a null name is "null".
      name = c.cls->data->name.value_or("null") + "_" + c.name.value_or("null") + "_";
    }
    const std::int64_t ns = s_.create_namespace({std::string(kNamespace), std::string("Categories"), name});
    if (c.cls != nullptr) apply_class(*c.cls, ns);
    if (c.instance_methods) apply_method_list(*c.instance_methods, ns);
    if (c.class_methods) apply_method_list(*c.class_methods, ns);
    if (c.protocols) apply_protocol_list(*c.protocols, ns);
    if (c.instance_properties) apply_property_list(*c.instance_properties, ns);
  }

  /// Objc2MessageReference.applyTo: its structure, and where its selector points to data, a
  /// global label "<that data's value>_message_ref".
  void apply_message_ref(const fo::MessageReference& m) {
    const Address at = s_.address(m.base);
    s_.create_data(at, message_ref_type());
    // getComponent(1).getValue(): where the sel pointer points; a pointer that can't be read or
    // made an address is null, and getDataAt(null) throws.
    const Address field{at.space, at.offset + static_cast<std::uint64_t>(s_.pointer_size())};
    const std::vector<std::uint8_t> bytes = s_.model().bytes(field, s_.pointer_size());
    if (static_cast<int>(bytes.size()) != s_.pointer_size()) throw JavaError("NullPointerException", "");
    std::uint64_t stored = 0;
    for (int i = 0; i < s_.pointer_size(); ++i) {
      stored |= std::uint64_t{bytes[static_cast<std::size_t>(s_.program().big_endian() ? s_.pointer_size() - 1 - i : i)]} << (8 * i);
    }
    const std::optional<Address> sel = program::pointer_address(s_.program(), field, stored, s_.pointer_size());
    if (!sel) throw JavaError("NullPointerException", "");
    const std::optional<std::string> value = data_value(*sel);
    if (!value) return;
    s_.create_symbol(0, *value + "_message_ref", at);
  }

  /// Listing.getDataAt(a).getValue() as String.valueOf gives it: a string's text, an undefined
  /// byte's Scalar, null; none where there's no data there (an instruction, or no memory).
  std::optional<std::string> data_value(Address a) {
    const program::MemoryBlock* b = s_.program().block_at(a);
    if (b == nullptr) return std::nullopt;
    if (const auto unit = s_.model().defined_unit(a)) {
      if (unit->instruction || unit->first != a) return std::nullopt;
      const auto& all = s_.model().defined_data();
      const auto it = all.find(a);
      if (it != all.end() && it->second.type != 0) {
        const program::StringData str = program::string_data(s_.program(), s_.model().types(), s_.model().data_settings(), it->second);
        if (str.is_string && str.value) {
          std::string out;
          for (const char32_t c : *str.value) {
            if (c < 0x80) {
              out.push_back(static_cast<char>(c));
            } else if (c < 0x800) {
              out.push_back(static_cast<char>(0xc0 | (c >> 6)));
              out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
            } else if (c < 0x10000) {
              out.push_back(static_cast<char>(0xe0 | (c >> 12)));
              out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
              out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
            } else {
              out.push_back(static_cast<char>(0xf0 | (c >> 18)));
              out.push_back(static_cast<char>(0x80 | ((c >> 12) & 0x3f)));
              out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
              out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
            }
          }
          return out;
        }
        // Another type's value: not one this needs; Java's label would carry its text.
        return "null";
      }
    }
    // An undefined byte: its Scalar, or null where it can't be read.
    const std::vector<std::uint8_t> byte = s_.model().bytes(a, 1);
    if (byte.empty()) return "null";
    return "0x" + Session::hex(byte[0]);
  }

  Session& s_;
  const fo::Objc2& md_;
};

// --- Objective-C 1 ---------------------------------------------------------------------------

/// Objc1TypeMetadata.applyTo and the Objc1* structures' toDataType and applyTo.
class Objc1Apply {
 public:
  Objc1Apply(Session& s, const fo::v1::Objc1& md) : s_(s), md_(md) {}

  void apply() {
    for (const fo::v1::Module& m : md_.modules) {
      try {
        apply_module(m);
      } catch (const JavaError& e) {
        s_.log("Objc1TypeMetadata> Failed to markup: " + m.name.value_or("null") + ": " + e.what());
      }
    }
    for (const fo::v1::Protocol& p : md_.protocols) {
      try {
        apply_protocol(p);
      } catch (const JavaError& e) {
        s_.log("Objc1TypeMetadata> Failed to markup: " + p.name.value_or("null") + ": " + e.what());
      }
    }
    s_.create_methods();
    // Objc1Constants.getObjectiveCSectionNames, which holds "OBJC_SECTION_" alone.
    s_.fixup_references({"OBJC_SECTION_"});
    s_.set_read_only({"__data", "__cls_refs", "__message_refs"});
  }

 private:
  int ptr() const { return s_.pointer_size(); }
  DataTypePtr p(const DataTypePtr& t) { return s_.pointer(t, ptr()); }
  DataTypePtr in_category(DataTypePtr s) {
    s->category = kObjc1Category;
    return s;
  }
  DataTypePtr structure(const std::string& name) { return in_category(s_.structure(name)); }

  DataTypePtr symtab_generic() {
    DataTypePtr s = structure("objc_symtab");
    s_.add(*s, s_.dword(), "sel_ref_cnt");
    s_.add(*s, s_.dword(), "refs");
    s_.add(*s, s_.word(), "cls_def_cnt");
    s_.add(*s, s_.word(), "cat_def_cnt");
    return s;
  }
  /// Java's quirk: the instance variable list's generic structure is named objc_method_list.
  DataTypePtr ivar_list_generic() {
    DataTypePtr s = structure("objc_method_list");
    s_.add(*s, s_.dword(), "ivar_count");
    return s;
  }
  DataTypePtr method_list_generic() {
    DataTypePtr s = structure("objc_method_list");
    s_.add(*s, p(s), "obsolete");
    s_.add(*s, s_.dword(), "method_count");
    return s;
  }
  DataTypePtr protocol_list_generic() {
    DataTypePtr s = structure("objc_protocol_list");
    s_.add(*s, p(s), "next");
    s_.add(*s, s_.dword(), "count");
    return s;
  }
  DataTypePtr protocol_method_list_generic() {
    DataTypePtr s = structure("objc_protocol_method_list");
    s_.add(*s, s_.dword(), "method_count");
    return s;
  }

  DataTypePtr module_type() {
    DataTypePtr s = structure("objc_module");
    s_.add(*s, s_.dword(), "version");
    s_.add(*s, s_.dword(), "size");
    s_.add(*s, p(s_.ascii()), "name");
    s_.add(*s, p(symtab_generic()), "symtab");
    return s;
  }

  DataTypePtr symtab_type(const fo::v1::SymbolTable& t) {
    DataTypePtr s = structure("objc_symtab_" + std::to_string(t.cls_def_cnt) + "_" + std::to_string(t.cat_def_cnt) + "_");
    s_.add(*s, s_.dword(), "sel_ref_cnt");
    s_.add(*s, s_.dword(), "refs");
    s_.add(*s, s_.word(), "cls_def_cnt");
    s_.add(*s, s_.word(), "cat_def_cnt");
    for (int i = 0; i < t.cls_def_cnt; ++i) s_.add(*s, p(class_type(t.classes.at(static_cast<std::size_t>(i)))), "class" + std::to_string(i));
    for (int i = 0; i < t.cat_def_cnt; ++i) s_.add(*s, p(category_type()), "category" + std::to_string(i));
    return s;
  }

  /// objc_class and objc_metaclass have the same fields.
  DataTypePtr class_like(const std::string& name, bool metaclass, const DataTypePtr& isa) {
    DataTypePtr s = structure(name);
    s_.add(*s, metaclass ? p(s_.ascii()) : p(isa), "isa");
    s_.add(*s, p(s_.ascii()), "super_class");
    s_.add(*s, p(s_.ascii()), "name");
    s_.add(*s, s_.dword(), "version");
    s_.add(*s, s_.dword(), "info");
    s_.add(*s, s_.dword(), "instance_size");
    s_.add(*s, p(ivar_list_generic()), "instance_vars");
    s_.add(*s, p(method_list_generic()), "method_lists");
    s_.add(*s, s_.dword(), "cache");
    s_.add(*s, p(protocol_list_generic()), "protocols");
    s_.add(*s, s_.dword(), "unknown0");
    s_.add(*s, s_.dword(), "unknown1");
    return s;
  }
  DataTypePtr metaclass_type() { return class_like("objc_metaclass", true, nullptr); }
  DataTypePtr class_type(const fo::v1::Class&) { return class_like("objc_class", false, metaclass_type()); }

  DataTypePtr category_type() {
    DataTypePtr s = structure("objc_category");
    s_.add(*s, p(s_.ascii()), "category_name");
    s_.add(*s, p(s_.ascii()), "class_name");
    s_.add(*s, p(method_list_generic()), "instance_methods");
    s_.add(*s, p(method_list_generic()), "class_methods");
    s_.add(*s, p(protocol_list_generic()), "protocols");
    if (s_.program().language().processor == "ARM") {
      s_.add(*s, s_.dword(), "unknown0");
      s_.add(*s, s_.dword(), "unknown1");
    }
    return s;
  }

  DataTypePtr array(const DataTypePtr& element, int count) { return s_.must(s_.maker().array(element, count, s_.length(*element))); }

  DataTypePtr ivar_type() {
    DataTypePtr s = structure("objc_ivar");
    s_.add(*s, p(s_.ascii()), "ivar_name");
    s_.add(*s, p(s_.ascii()), "ivar_type");
    s_.add(*s, s_.dword(), "ivar_offset");
    return s;
  }
  DataTypePtr ivar_list_type(const fo::v1::IvarList& l) {
    DataTypePtr s = structure("objc_ivar_list_" + std::to_string(l.ivar_count) + "_");
    s_.add(*s, s_.dword(), "ivar_count");
    if (l.ivar_count > 0) s_.add(*s, array(ivar_type(), l.ivar_count), "ivar_list");
    return s;
  }

  DataTypePtr method_type() {
    DataTypePtr s = structure("objc_method");
    s_.add(*s, p(s_.ascii()), "method_name");
    s_.add(*s, p(s_.ascii()), "method_types");
    s_.add(*s, p(s_.void_type()), "method_imp");
    return s;
  }
  DataTypePtr method_list_type(const fo::v1::MethodList& l) {
    DataTypePtr s = structure("objc_method_list_" + std::to_string(l.method_count) + "_");
    s_.add(*s, l.obsolete == nullptr ? p(s_.void_type()) : p(method_list_type(*l.obsolete)), "obsolete");
    s_.add(*s, s_.dword(), "method_count");
    if (l.method_count > 0) s_.add(*s, array(method_type(), l.method_count), "method_list");
    return s;
  }

  DataTypePtr protocol_type() {
    DataTypePtr s = structure("objc_protocol");
    s_.add(*s, s_.dword(), "isa");
    s_.add(*s, p(s_.ascii()), "name");
    s_.add(*s, p(protocol_list_generic()), "protocolList");
    s_.add(*s, p(protocol_method_list_generic()), "instanceMethods");
    s_.add(*s, p(protocol_method_list_generic()), "classMethods");
    return s;
  }
  DataTypePtr protocol_list_type(const fo::v1::ProtocolList& l) {
    DataTypePtr s = structure("objc_protocol_list_" + std::to_string(l.count) + "_");
    s_.add(*s, p(protocol_list_generic()), "next");
    s_.add(*s, s_.dword(), "count");
    if (l.count > 0) {
      DataTypePtr element = p(protocol_type());
      s_.add(*s, array(element, l.count), "protocols");
    }
    return s;
  }
  DataTypePtr protocol_method_type() {
    DataTypePtr s = structure("objc_protocol_method");
    s_.add(*s, p(s_.ascii()), "name");
    s_.add(*s, p(s_.ascii()), "types");
    return s;
  }
  DataTypePtr protocol_method_list_type(const fo::v1::ProtocolMethodList& l) {
    DataTypePtr s = structure("objc_protocol_method_list_" + std::to_string(l.method_count) + "_");
    s_.add(*s, s_.dword(), "method_count");
    if (l.method_count > 0) s_.add(*s, array(protocol_method_type(), l.method_count), "method_list");
    return s;
  }

  bool once(std::uint64_t base) { return s_.been_applied.insert(base).second; }

  /// DataUtilities.createData with CLEAR_ALL_DEFAULT_CONFLICT_DATA, a failure only Msg.warn's.
  void create_quietly(std::uint64_t base, const DataTypePtr& dt) {
    try {
      s_.apply(s_.address(base), dt, edit::ClearData::Default);
    } catch (const JavaError&) {
    }
  }

  void apply_module(const fo::v1::Module& m) {
    if (!once(m.base)) return;
    create_quietly(m.base, module_type());
    if (m.symbol_table) apply_symtab(*m.symbol_table);
  }

  void apply_symtab(const fo::v1::SymbolTable& t) {
    if (!once(t.base)) return;
    create_quietly(t.base, symtab_type(t));
    for (const fo::v1::Class& c : t.classes) apply_class(c);
    for (const fo::v1::Category& c : t.categories) apply_category(c);
  }

  /// Objc1Class.applyTo: no once-only check; its label "objc_class_<name>" is ANALYSIS's.
  void apply_class(const fo::v1::Class& c) {
    const Address at = s_.address(c.base);
    s_.clear_and_create(at, class_type(c));
    s_.create_label("objc_class_" + c.name, at);
    const std::int64_t class_ns = s_.class_namespace(c.name);
    apply_metaclass(c.isa);
    apply_ivar_list(c.variable_list);
    apply_method_list(c.method_list, class_ns);
  }

  void apply_metaclass(const fo::v1::MetaClass& m) {
    if (!once(m.base)) return;
    s_.clear_and_create(s_.address(m.base), metaclass_type());
    const std::int64_t ns = s_.create_namespace({std::string(kNamespace), std::string("Meta-classes"), m.name});
    apply_ivar_list(m.variable_list);
    apply_method_list(m.method_list, ns);
    apply_protocol_list(m.protocols);
  }

  void apply_category(const fo::v1::Category& c) {
    if (!once(c.base)) return;
    s_.clear_and_create(s_.address(c.base), category_type());
    const std::int64_t ns = s_.create_namespace({std::string(kNamespace), std::string("Categories"), c.class_name + "(" + c.category_name + ")"});
    apply_method_list(c.instance_methods, ns);
    apply_method_list(c.class_methods, ns);
    apply_protocol_list(c.protocols);
  }

  void apply_ivar_list(const fo::v1::IvarList& l) {
    if (l.base == 0 || !once(l.base)) return;
    s_.clear_and_create(s_.address(l.base), ivar_list_type(l));
  }

  /// ObjcMethodList.applyTo, as Objective-C 2's: labeled in objc::objc_method_list.
  void apply_method_list(const fo::v1::MethodList& l, std::int64_t ns) {
    if (l.base == 0 || !once(l.base)) return;
    const Address at = s_.address(l.base);
    try {
      s_.create_data(at, method_list_type(l));
    } catch (const JavaError&) {
    }
    try {
      s_.create_symbol(s_.create_namespace({std::string(kNamespace), std::string("objc_method_list")}), s_.namespace_name(ns), at);
    } catch (const JavaError&) {
    }
    for (const fo::v1::Method& m : l.methods) {
      s_.apply_method(ns, static_cast<std::uint32_t>(m.address), m.name, m.signature.value_or(""), m.type);
    }
  }

  void apply_protocol_list(const fo::v1::ProtocolList& l) {
    if (l.base == 0 || !once(l.base)) return;
    s_.clear_and_create(s_.address(l.base), protocol_list_type(l));
    for (const fo::v1::Protocol& p : l.protocols) {
      if (s_.manager().monitor().canceled()) break;
      apply_protocol(p);
    }
  }

  void apply_protocol(const fo::v1::Protocol& p) {
    if (!once(p.base)) return;
    s_.clear_and_create(s_.address(p.base), protocol_type());
    if (p.protocol_list) apply_protocol_list(*p.protocol_list);
    apply_protocol_method_list(p.instance_methods);
    apply_protocol_method_list(p.class_methods);
  }

  void apply_protocol_method_list(const fo::v1::ProtocolMethodList& l) {
    if (l.base == 0 || !once(l.base)) return;
    s_.clear_and_create(s_.address(l.base), protocol_method_list_type(l));
  }

  Session& s_;
  const fo::v1::Objc1& md_;
};

/// ObjcTypeMetadataAnalyzer.
class TypeMetadataAnalyzer final : public Analyzer {
 public:
  TypeMetadataAnalyzer() : Analyzer(std::string(kName), "Discovers Objective-C type metadata records.", AnalyzerType::Byte) {
    set_default_enabled(true);
    set_priority(priority::kFormat);
  }

  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return objc::is_objc1(p) || objc::is_objc2(p); }

  void analysis_ended(Manager&) override { done_ = false; }

  /// Once a run: the metadata parsed and applied. Whatever Java's code throws is false (a
  /// StackOverflowError isn't caught, and is the task's error).
  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet&) override {
    if (done_) return true;
    const program::Program& p = manager.program();
    try {
      const objc::ProgramMemory memory(manager.model());
      const std::vector<fo::Block> blocks = objc::blocks(p);
      if (objc::is_objc1(p)) {
        const fo::v1::Objc1 md = fo::v1::parse_objc1(memory, !p.big_endian(), p.pointer_size(), p.language().processor == "ARM", blocks);
        done_ = true;
        Session s(manager, kObjc1Category);
        for (const std::string& line : md.log) s.log(line);
        Objc1Apply(s, md).apply();
      } else if (objc::is_objc2(p)) {
        const fo::Objc2 md = fo::parse_objc2(memory, !p.big_endian(), p.pointer_size(), blocks);
        done_ = true;
        Session s(manager, kObjc2Category);
        for (const std::string& line : md.log) s.log(line);
        Objc2Apply(s, md).apply();
      }
      return true;
    } catch (const EditFailure& e) {
      return std::unexpected(e.error);
    } catch (const fo::StackOverflow&) {
      return fail(Errc::Internal, "java.lang.StackOverflowError (Ghidra 12.2's analysis aborts here)");
    } catch (const formats::IoError&) {
      return false;
    } catch (const JavaError&) {
      return false;
    } catch (const std::out_of_range&) {
      return false;  // Address.add past the space's end
    }
  }

 private:
  bool done_ = false;
};

}  // namespace

void add_objc_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<TypeMetadataAnalyzer>());
  add_objc_message_analyzer(out);
}

}  // namespace geryon::analysis
