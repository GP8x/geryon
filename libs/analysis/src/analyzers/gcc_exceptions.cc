// GccExceptionAnalyzer of Ghidra 12.2 (GCC Exception Handlers): .eh_frame_hdr, .eh_frame and the
// .debug_frame blocks marked up as its section and structure classes mark them up
// (ghidra.app.plugin.exceptionhandlers.gcc), then each call site that has a landing pad
// disassembled, with its landing pad, and given try and catch comments. What Java's classes get
// wrong is done as they do it; what they throw ends what it ends there. Where Java would never
// leave a loop, the loop is left with an exception that ends what the loop's in.

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using edit::CommentKind;

constexpr std::string_view kName = "GCC Exception Handlers";
constexpr std::string_view kEhFrameHeader = ".eh_frame_hdr";
constexpr std::string_view kEhFrame = ".eh_frame";
constexpr std::string_view kDebugFrame = ".debug_frame";
constexpr std::string_view kOutOfBounds = "ghidra.program.model.address.AddressOutOfBoundsException";

/// MemoryAccessException.
class MemoryAccess : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// ExceptionHandlerFrameException.
class FrameError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// One of Java's unchecked exceptions, of the class named.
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

std::string hex(std::uint64_t v) {
  char buffer[24];
  std::snprintf(buffer, sizeof buffer, "%llx", static_cast<unsigned long long>(v));
  return buffer;
}

std::string str(Address a) { return program::ghidra_address_string(a); }

[[noreturn]] void out_of_bounds(const std::string& message) { throw JavaError(std::string(kOutOfBounds), message); }

// Address arithmetic as AbstractAddressSpace does it for a space of unsigned offsets.

/// The space's size, 0 for one of 64 bits (spaceSize).
std::uint64_t space_size(const program::AddressSpace* s) { return s->max_offset() + 1; }

Address subtract(Address a, std::int64_t d);

/// Address.add (addNoWrap): an AddressOutOfBoundsException where it leaves the space.
Address add(Address a, std::int64_t d) {
  if (d == 0) return a;
  if (d < 0) {
    if (d == INT64_MIN) out_of_bounds("Address Overflow in subtract: " + str(a));
    return subtract(a, -d);
  }
  const auto u = static_cast<std::uint64_t>(d);
  const std::uint64_t size = space_size(a.space);
  if (size != 0 && u > size) out_of_bounds("Address Overflow in add: " + str(a) + " + 0x" + hex(u));
  const std::uint64_t result = a.offset + u;
  if (result > a.space->max_offset() || result < a.offset) out_of_bounds("Address Overflow in add: " + str(a) + " 0x" + hex(u));
  return {a.space, result};
}

/// Address.subtract(long) (subtractNoWrap).
Address subtract(Address a, std::int64_t d) {
  if (d == 0) return a;
  if (d < 0) {
    if (d == INT64_MIN) out_of_bounds("Address Overflow in subtract: " + str(a));
    return add(a, -d);
  }
  const auto u = static_cast<std::uint64_t>(d);
  const std::uint64_t size = space_size(a.space);
  if (size != 0 && u > size) out_of_bounds("Address Overflow in subtract: " + str(a) + " - 0x" + hex(u));
  const std::uint64_t result = a.offset - u;
  if (result > a.offset) out_of_bounds("Address Overflow in subtract: " + str(a) + " - 0x" + hex(u));
  return {a.space, result};
}

/// Address.subtract(Address): the offsets' difference.
std::int64_t distance(Address a, Address b) { return static_cast<std::int64_t>(a.offset - b.offset); }

/// AddressSpace.getAddress(offset) (makeValidOffset): a sign-extended offset taken back into the space.
Address address_in(const program::AddressSpace* s, std::int64_t offset) {
  const std::uint64_t max = s->max_offset();
  if (s->bits >= 64 || space_size(s) == 0) return {s, static_cast<std::uint64_t>(offset)};
  if (offset >= 0 && static_cast<std::uint64_t>(offset) <= max) return {s, static_cast<std::uint64_t>(offset)};
  if (offset < 0 && offset >= -static_cast<std::int64_t>(max) - 1) return {s, static_cast<std::uint64_t>(offset) + max + 1};
  out_of_bounds("Offset must be between 0x0 and 0x" + hex(max) + ", got 0x" + hex(static_cast<std::uint64_t>(offset)) + " instead!");
}

// DwarfDecoderFactory's decoders.

enum Format : int {
  kAbsptr = 0x00,
  kUleb128 = 0x01,
  kUdata2 = 0x02,
  kUdata4 = 0x03,
  kUdata8 = 0x04,
  kSigned = 0x08,
  kSleb128 = 0x09,
  kSdata2 = 0x0a,
  kSdata4 = 0x0b,
  kSdata8 = 0x0c,
  kOmit = 0x0f,
};

enum Application : int { kAppAbsptr = 0x00, kPcrel = 0x10, kTexrel = 0x20, kDatarel = 0x30, kFuncrel = 0x40, kAligned = 0x50, kAppOmit = 0xf0 };

/// A mode's value format (DwarfEHDataDecodeFormat), how the value applies (DwarfEHDataApplicationMode)
/// and whether it's where the value is.
struct Decoder {
  int format = kOmit;
  int application = kAppAbsptr;
  bool indirect = false;
};

/// DwarfDecoderFactory.getDecoder: 0xFF omits; a format it doesn't know decodes as omitted, an
/// application it doesn't know as absolute.
Decoder decoder(int mode) {
  if ((mode & 0xFF) == 0xFF) return {kOmit, kAppOmit, false};
  int format = mode & 0x0F;
  switch (format) {
    case kAbsptr:
    case kUleb128:
    case kUdata2:
    case kUdata4:
    case kUdata8:
    case kSigned:
    case kSleb128:
    case kSdata2:
    case kSdata4:
    case kSdata8: break;
    default: format = kOmit;
  }
  int application = mode & 0x70;
  if (application > kAligned) application = kAppAbsptr;
  return {format, application, (mode & 0x80) == 0x80};
}

/// DwarfDecodeContext: where the value is, the block DATAREL counts from, the entry FUNCREL counts
/// from, and how long the value was.
struct Context {
  explicit Context(Address a, std::optional<Address> block = std::nullopt, std::optional<Address> entry_point = std::nullopt)
      : at(a), eh_block(block), entry(entry_point) {}
  Address at;
  std::optional<Address> eh_block;
  std::optional<Address> entry;
  int length = 0;
};

struct Leb {
  std::int64_t value = 0;
  int length = 0;
};

// What the sections and structures find.

/// Cie.
struct Cie {
  Address base;
  bool end_of_frame = false;
  int length = 0;
  bool has_ext_length = false;
  std::int8_t version = 0;
  std::string augmentation;
  int code_align = 0;
  int fde_encoding = 0, lsda_encoding = 0;
  int cur_size = 0;
  std::optional<Address> next;
};

/// FrameDescriptionEntry.
struct Fde {
  Address base;
  bool end_of_frame = false, has_ext_length = false;
  int length = 0, cur_size = 0, aug_length = 0;
  Address pc_begin;
  std::optional<Address> pc_end;
  std::optional<Address> aug_data;  // augmentationDataAddr where it isn't null
  std::optional<Address> next;
};

/// LSDACallSiteRecord.
struct CallSite {
  Address first, last;  // getCallSite
  Address landing_pad;
  std::int64_t landing_pad_offset = 0;
  int action_offset = 0;
  Address next;
};

/// LSDAActionRecord.
struct ActionRecord {
  Address address;
  int type_filter = 0;
  std::optional<Address> next_action;  // none for NO_ADDRESS
  int size = 0;
  Address next;
};

/// LSDATable and what it holds: each part there once its object is made.
struct LsdaTable {
  int lp_start_encoding = 0xFF, ttype_encoding = 0xFF, call_site_encoding = -1;
  Address lp_start;
  std::int64_t ttype_offset = 0;
  std::optional<Address> ttype_address;
  int call_site_length = 0;
  bool has_call_sites = false, has_actions = false, has_types = false;
  std::vector<CallSite> call_sites;
  Address action_table;
  std::vector<ActionRecord> actions;
  std::vector<Address> type_infos;
};

/// RegionDescriptor.
struct Region {
  const program::MemoryBlock* eh_block = nullptr;
  Address first, last;  // the IP range
  std::optional<Address> aug_ex;  // the FDE's getAugmentationExDataAddress where it isn't NO_ADDRESS
  std::shared_ptr<LsdaTable> lsda;
};

/// StringUtilities.mergeStrings with a second string that isn't empty.
std::string merge(const std::optional<std::string>& first, const std::string& second) {
  if (!first || first->empty()) return second;
  if (second.size() <= first->size() && first->find(second) != std::string::npos) return *first;
  if (first->size() <= second.size() && second.find(*first) != std::string::npos) return second;
  return *first + "\n" + second;
}

/// One run of the analyzer over a program.
class Run {
 public:
  Run(Manager& manager, bool comments) : m_(manager), comments_(comments) {}

  void analyze() {
    standard_sections();
    debug_frame_sections();
  }

 private:
  edit::Editor& ed() { return m_.editor(); }
  listing::ListingModel& model() { return m_.model(); }
  const program::Program& program() { return m_.program(); }
  int analysis() { return model().symbols().analysis_source; }
  void log(const std::string& text) { m_.log(std::string(kName), text); }

  // Steps.

  /// An edit Java can't fail at.
  void edit(const std::function<Result<void>()>& body) {
    if (auto r = m_.step(std::string(kName), body); !r) throw EditFailure(r.error());
  }
  /// An edit whose failure is an exception Java catches: whether it was made.
  bool attempt(const std::function<Result<void>()>& body) {
    auto r = m_.step(std::string(kName), body);
    if (!r && (r.error().code == Errc::Internal || r.error().code == Errc::Io)) throw EditFailure(r.error());
    return r.has_value();
  }
  template <class T>
  T must(Result<T> r) {
    if (!r) throw EditFailure(r.error());
    return std::move(*r);
  }

  // Memory, as Memory and MemoryBufferImpl read it.

  /// Memory.getBytes: how much of `n` bytes it reads, through blocks that follow on while they
  /// hold bytes; nothing at all is an exception.
  std::int64_t readable(Address a, std::int64_t n) {
    std::int64_t read = 0;
    Address at = a;
    while (read < n) {
      const program::MemoryBlock* b = program().block_at(at);
      if (b == nullptr || !(b->initialized() || b->mapped())) break;
      const std::uint64_t take = std::min<std::uint64_t>(b->end().offset - at.offset + 1, static_cast<std::uint64_t>(n - read));
      read += static_cast<std::int64_t>(take);
      if (at.offset + take > at.space->max_offset() || at.offset + take < at.offset) break;
      at.offset += take;
    }
    if (read == 0 && n > 0) throw MemoryAccess("Unable to read bytes at " + str(a));
    return read;
  }

  /// getByte, getShort, getInt and getLong: signed, in memory's byte order.
  std::int64_t value(Address a, int size) {
    const std::vector<std::uint8_t> b = model().bytes(a, size);
    if (static_cast<int>(b.size()) != size) throw MemoryAccess("Could not get " + std::to_string(size) + " bytes at " + str(a));
    return signed_value(b, size);
  }

  /// DataConverter.getSignedValue.
  std::int64_t signed_value(const std::vector<std::uint8_t>& b, int size) {
    std::uint64_t v = 0;
    if (program().big_endian()) {
      for (int i = 0; i < size; ++i) v = (v << 8) | b[static_cast<std::size_t>(i)];
    } else {
      for (int i = size; i-- > 0;) v = (v << 8) | b[static_cast<std::size_t>(i)];
    }
    const int spare = 64 - 8 * size;
    return spare > 0 ? static_cast<std::int64_t>(v << spare) >> spare : static_cast<std::int64_t>(v);
  }

  /// GccAnalysisUtils.readLEB128Info: LEB128.read through the memory, whose failures are all a
  /// MemoryAccessException.
  Leb leb(Address a, bool is_signed) {
    std::uint64_t value = 0;
    int shift = 0, length = 0, next = 0;
    while (true) {
      const std::uint64_t offset = a.offset + static_cast<std::uint64_t>(length);
      if (offset < a.offset || offset > a.space->max_offset()) throw MemoryAccess("Error reading LEB128 value at " + str(a));
      const std::vector<std::uint8_t> b = model().bytes({a.space, offset}, 1);
      if (b.empty()) throw MemoryAccess("Error reading LEB128 value at " + str(a));
      next = b[0];
      ++length;
      if (shift == 70 || (!is_signed && shift == 63 && next > 1)) throw MemoryAccess("Error reading LEB128 value at " + str(a));
      value |= static_cast<std::uint64_t>(next & 0x7f) << shift;
      shift += 7;
      if ((next & 0x80) == 0) break;
    }
    if (is_signed && shift < 64 && (next & 0x40) != 0) value |= ~std::uint64_t{0} << shift;
    return {static_cast<std::int64_t>(value), length};
  }

  /// Memory.getBlock(name): the first block called that.
  const program::MemoryBlock* block_named(std::string_view name) {
    for (const program::MemoryBlock& b : program().blocks()) {
      if (b.name == name) return &b;
    }
    return nullptr;
  }
  bool in_memory(Address a) { return program().block_at(a) != nullptr; }
  bool initialized(Address a) {
    const program::MemoryBlock* b = program().block_at(a);
    return b != nullptr && b->initialized();
  }

  // Decoding (AbstractDwarfEHDecoder and the factory's decoders).

  /// The default space's pointer size, as an absolute pointer is decoded: 3 bytes take 4, 5 to 7 take 8.
  int pointer_decode_size() {
    const int size = program().addresses().default_space()->pointer_size();
    if (size == 3) return 4;
    if (size >= 5 && size <= 7) return 8;
    return size;
  }

  /// getDecodeSize.
  int decode_size(const Decoder& d) {
    switch (d.format) {
      case kAbsptr: return pointer_decode_size();
      case kOmit: return 0;
      case kUdata2:
      case kSdata2: return 2;
      case kUdata4:
      case kSdata4: return 4;
      case kUdata8:
      case kSdata8: return 8;
      default: return -1;
    }
  }

  const edit::TypeSpec& type(const std::string& name) {
    auto it = types_.find(name);
    if (it == types_.end()) it = types_.emplace(name, must(ed().builtin_type(name))).first;
    return it->second;
  }

  /// getDataType.
  edit::TypeSpec data_type(const Decoder& d) {
    switch (d.format) {
      case kAbsptr: {
        const int size = pointer_decode_size();
        if (size == 2) return type("word");
        if (size == 4) return type("dword");
        if (size == 8) return type("qword");
        throw JavaError("java.lang.IllegalStateException", "Don't have a type for " + std::to_string(size) + "-byte pointers");
      }
      case kUleb128: return type("uleb128");
      case kSleb128: return type("sleb128");
      case kUdata2:
      case kSdata2: return type("word");
      case kUdata4:
      case kSdata4: return type("dword");
      case kUdata8:
      case kSdata8: return type("qword");
      default: return type("void");
    }
  }

  /// decode: the value, moved as its application says.
  std::int64_t decode(const Decoder& d, Context& c) {
    std::int64_t val = 0;
    switch (d.format) {
      case kAbsptr: {
        const int size = pointer_decode_size();
        if (size != 2 && size != 4 && size != 8) {
          throw JavaError("ghidra.program.model.address.AddressTranslationException", "Don't know how to make a " + std::to_string(size) + "-byte pointer");
        }
        val = value(c.at, size);
        c.length = size;
        break;
      }
      case kUleb128:
      case kSleb128: {
        const Leb l = leb(c.at, d.format == kSleb128);
        val = l.value;
        c.length = l.length;
        break;
      }
      case kUdata2:
      case kSdata2:
      case kUdata4:
      case kSdata4:
      case kUdata8:
      case kSdata8:
        c.length = decode_size(d);
        val = value(c.at, c.length);
        break;
      case kSigned: throw MemoryAccess("Don't know now to decode DW_EH_PE_signed-encoded values");
      default: c.length = 0; break;
    }
    return resolve(d, val, c);
  }

  /// resolveRelativeOffset.
  std::int64_t resolve(const Decoder& d, std::int64_t val, const Context& c) {
    if ((val == 0 || val == static_cast<std::int64_t>(c.at.offset)) && d.indirect) return val;
    switch (d.application) {
      case kDatarel:
        if (!c.eh_block) throw JavaError("java.lang.NullPointerException", "no EH block");
        val = static_cast<std::int64_t>(add(*c.eh_block, val).offset);
        break;
      case kFuncrel:
        if (!c.entry) throw JavaError("java.lang.NullPointerException", "no function entry point");
        val = static_cast<std::int64_t>(add(*c.entry, val).offset);
        break;
      case kPcrel: val = static_cast<std::int64_t>(add(c.at, val).offset); break;
      case kTexrel: {
        const program::MemoryBlock* text = block_named(".text");
        if (text == nullptr) throw JavaError("java.lang.NullPointerException", "no .text block");
        val = static_cast<std::int64_t>(add(text->start, val).offset);
        break;
      }
      default: break;
    }
    if (d.indirect) val = pointer_at(address_in(program().addresses().default_space(), val));
    return val;
  }

  /// ptrval(program, addr): as the address's space measures pointers, an 8-byte one read as 4.
  std::int64_t pointer_at(Address a) {
    const int size = a.space->pointer_size();
    if (size == 2) return value(a, 2);
    if (size == 4 || size == 8) return value(a, 4);
    throw JavaError("ghidra.program.model.address.AddressTranslationException", "Don't know how to make a " + std::to_string(size) + "-byte pointer");
  }

  /// decodeAddress: an absolute value with no relocation where it's read is moved as the image
  /// base has been since loading.
  Address decode_address(const Decoder& d, Context& c) {
    std::int64_t offset = decode(d, c);
    if (d.application == kAppAbsptr && !m_.relocations().contains(c.at)) offset += image_base_adjustment();
    return address_in(program().addresses().default_space(), offset);
  }

  /// ElfLoader.getElfOriginalImageBase against the image base.
  std::int64_t image_base_adjustment() {
    const auto original = program().option("Program Information", "ELF Original Image Base");
    if (!original) return 0;
    return static_cast<std::int64_t>(program().image_base().offset - std::stoull(*original, nullptr, 16));
  }

  // Markup (GccAnalysisClass and the commands).

  /// GccAnalysisClass.createData: Listing.createData, else CreateDataCmd. A void type makes nothing.
  void create_data(Address a, const edit::TypeSpec& t) {
    if (is_void(t)) return;
    if (attempt([&] { return ed().create_data(a, t, model()); })) return;
    (void)attempt([&] { return ed().apply_data(a, t, model(), edit::ClearData::Undefined); });
  }

  /// CreateDataCmd alone.
  void create_data_cmd(Address a, const edit::TypeSpec& t) {
    if (is_void(t)) return;
    (void)attempt([&] { return ed().apply_data(a, t, model(), edit::ClearData::Undefined); });
  }

  /// VoidDataType: zero-length data, which createData and CreateDataCmd refuse.
  static bool is_void(const edit::TypeSpec& t) { return t.kind == edit::TypeSpec::Kind::Builtin && t.builtin->name == "void"; }

  void create_and_comment(Address a, const edit::TypeSpec& t, const std::string& comment, CommentKind kind) {
    if (made_and_commented(a, t, comment, kind)) return;
    create_data(a, t);
    set_comment(a, kind, comment);
  }

  /// create_and_comment in one step, where nothing is defined at the address and the type is a
  /// built-in one: there the comment's unit and the comment it has are what they'd be once the
  /// data is made (the data starts there, a built-in type has no components' comments), so the
  /// listing needn't follow the data first. False, with nothing made, if any of it fails: the
  /// two steps go again from where they were, as they would have.
  bool made_and_commented(Address a, const edit::TypeSpec& t, const std::string& comment, CommentKind kind) {
    if (t.kind != edit::TypeSpec::Kind::Builtin || is_void(t) || !in_memory(a) || model().defined_unit(a)) return false;
    std::string text = comment;
    std::erase(text, '\0');  // CommentUtils.sanitize
    auto r = m_.step(std::string(kName), [&]() -> Result<void> {
      if (auto made = ed().create_data(a, t, model()); !made) return made;
      auto old = ed().unit_comment(a, kind, model());
      if (!old) return std::unexpected(old.error());
      if (*old == text) return {};
      return ed().set_comment(a, kind, text);
    });
    if (!r && (r.error().code == Errc::Internal || r.error().code == Errc::Io)) throw EditFailure(r.error());
    return r.has_value();
  }

  /// SetCommentCmd: on the code unit holding the address, or the innermost data there; none
  /// outside memory. Only a change is written.
  void set_comment(Address a, CommentKind kind, std::string text) {
    const std::optional<Address> at = comment_unit(a);
    if (!at) return;
    std::erase(text, '\0');  // CommentUtils.sanitize
    if (must(ed().unit_comment(a, kind, model())) == text) return;
    edit([&] { return ed().set_comment(*at, kind, text); });
  }

  /// SetCommentCmd.getCodeUnit.
  std::optional<Address> comment_unit(Address a) {
    if (!in_memory(a)) return std::nullopt;
    const auto unit = model().defined_unit(a);
    if (!unit) return a;
    if (unit->instruction || unit->first == a) return unit->first;
    return model().primitive_at(a);
  }

  /// CreateArrayCmd of bytes: refused where an instruction starts in its bytes; else what's there
  /// is cleared, with the references from there.
  void create_array(Address a, std::int64_t count) {
    if (count <= 0 || count > INT32_MAX) return;
    const std::uint64_t last = a.offset + static_cast<std::uint64_t>(count) - 1;
    if (last < a.offset || last > a.space->max_offset()) return;
    const Address end{a.space, last};
    const std::vector<listing::ListingModel::DefinedUnit> units = model().defined_units(a, end);
    if (std::ranges::any_of(units, [](const listing::ListingModel::DefinedUnit& u) { return u.instruction; })) return;
    if (model().defined_unit(a) || !units.empty() || references_from(a, end)) edit([&] { return ed().clear_code_units(a, end, false, model()); });
    (void)attempt([&] { return ed().create_data(a, edit::TypeSpec::array(type("byte"), static_cast<int>(count)), model()); });
  }

  bool references_from(Address first, Address last) {
    const auto& from = model().references().from();
    const auto it = from.lower_bound(first);
    return it != from.end() && it->first <= last;
  }

  /// CreateStructureCmd: what's in the way cleared, the structure made, and the references from
  /// its bytes put back.
  void create_structure(Address a, std::int64_t id, int length) {
    const std::uint64_t last = a.offset + static_cast<std::uint64_t>(length) - 1;
    if (last < a.offset || last > a.space->max_offset()) return;
    const Address end{a.space, last};
    if (!model().defined_unit(a) && model().defined_units(a, end).empty()) {
      (void)attempt([&] { return ed().create_data(a, edit::TypeSpec::stored(id), model()); });
      return;
    }
    std::vector<program::Reference> kept;
    const auto& from = model().references().from();
    for (auto it = from.lower_bound(a); it != from.end() && it->first <= end; ++it) kept.insert(kept.end(), it->second.begin(), it->second.end());
    edit([&] { return ed().clear_code_units(a, end, false, model()); });
    if (!attempt([&] { return ed().create_data(a, edit::TypeSpec::stored(id), model()); })) return;
    edit([&]() -> Result<void> {
      for (const program::Reference& r : kept) {
        if (r.offset || r.shifted || !r.to.space->is_memory()) continue;
        if (auto w = ed().add_memory_reference(r.from, r.to, r.type, r.source, r.op); !w) return w;
      }
      return {};
    });
  }

  static edit::TypeMember member(const edit::TypeSpec& t, std::string name, std::string comment) {
    edit::TypeMember m;
    m.type = t;
    m.name = std::move(name);
    m.comment = std::move(comment);
    return m;
  }

  /// DataTypeManager.addDataType of a structure of these members, at the root.
  std::int64_t define_structure(const std::string& name, const std::vector<edit::TypeMember>& members) {
    edit::TypeDefinition definition;
    definition.what = edit::DefinedType::What::Structure;
    definition.name = name;
    definition.members = members;
    std::int64_t id = 0;
    edit([&]() -> Result<void> {
      auto r = ed().define_type(definition);
      if (!r) return std::unexpected(r.error());
      id = *r;
      return {};
    });
    return id;
  }

  void reference(Address from, Address to, std::string_view type) {
    edit([&] { return ed().add_memory_reference(from, to, ed().ref_type(type), analysis(), 0); });
  }

  /// The primary symbol renamed, or a label made where there's none but a dynamic one or nothing;
  /// whatever that throws is caught.
  void name_primary(Address a, const std::string& name) {
    if (const program::Symbol* s = model().primary_symbol(a)) {
      const std::int64_t id = s->id;
      (void)attempt([&] { return ed().rename_symbol(id, name, analysis()); });
      return;
    }
    (void)attempt([&] { return create_label(a, name); });
  }

  Result<void> create_label(Address a, const std::string& name) {
    auto r = ed().create_label(a, name, 0, analysis());
    if (!r) return std::unexpected(r.error());
    return {};
  }

  /// getPrimarySymbol(addr) != null: a stored symbol, or references that give a dynamic one.
  bool has_primary_symbol(Address a) { return model().primary_symbol(a) != nullptr || model().has_dynamic_symbol(a); }

  /// Listing.getDataAt(addr).getValue() as a String (Cie.processAugmentationString).
  std::string string_at(Address a) {
    if (!in_memory(a)) throw FrameError("Couldn't process augmentation string @ " + str(a) + ".");
    const auto unit = model().defined_unit(a);
    if (!unit || unit->instruction || unit->first != a || model().data_type_at(a) != "string") {
      throw JavaError("java.lang.ClassCastException", "the data at " + str(a) + " isn't a string");
    }
    // StringDataType's value in US-ASCII: a character a byte, up to the terminator.
    const auto length = static_cast<int>(unit->last.offset - unit->first.offset + 1);
    const std::vector<std::uint8_t> b = model().bytes(a, length);
    std::string text;
    for (std::uint8_t c : b) {
      if (c == 0) break;
      text.push_back(static_cast<char>(c));
    }
    return text;
  }

  // The standard sections.

  /// GccExceptionAnalyzer.handleStandardSections.
  void standard_sections() {
    const int count = eh_frame_header();
    (void)count;  // EhFrameSection.analyze takes it and doesn't use it
    try {
      std::vector<Region> regions;
      if (const program::MemoryBlock* b = block_named(kEhFrame)) regions = frame_section(*b, false);
      for (Region& region : regions) {
        if (region.lsda == nullptr || !region.lsda->has_call_sites) continue;
        const std::vector<CallSite> sites = region.lsda->call_sites;
        for (const CallSite& site : sites) call_site(region, site);
      }
    } catch (const MemoryAccess& e) {
      log("Error analyzing GCC exception tables");
      log(e.what());
    } catch (const FrameError& e) {
      log("Error analyzing GCC exception tables");
      log(e.what());
    }
  }

  /// GccExceptionAnalyzer.handleDebugFrameSection: each .debug_frame block, in memory's order.
  void debug_frame_sections() {
    try {
      for (const program::MemoryBlock& b : program().blocks()) {
        if (b.name.starts_with(kDebugFrame)) (void)frame_section(b, true);
      }
    } catch (const MemoryAccess& e) {
      log("Error analyzing GCC DebugFrame exception tables");
      log(e.what());
    } catch (const FrameError& e) {
      log("Error analyzing GCC DebugFrame exception tables");
      log(e.what());
    }
  }

  /// EhFrameHeaderSection.analyze: the header, its frame pointer and count, and the FDE table; the
  /// table's count.
  int eh_frame_header() {
    try {
      const program::MemoryBlock* b = block_named(kEhFrameHeader);
      if (b == nullptr) return 0;
      Address at = b->start;
      // ExceptionHandlerFrameHeader: the structure added, then made at the block's start.
      const std::int64_t header = define_structure("eh_frame_hdr", {member(type("byte"), "eh_frame_hdr_version", "Exception Handler Frame Header Version"),
                                                                    member(type("dwfenc"), "eh_frame_pointer_encoding", "Exception Handler Frame Pointer Encoding"),
                                                                    member(type("dwfenc"), "eh_frame_desc_entry_count_encoding", "Encoding of # of Exception Handler FDEs"),
                                                                    member(type("dwfenc"), "eh_frame_table_encoding", "Exception Handler Table Encoding")});
      create_structure(at, header, 4);
      set_comment(at, CommentKind::Plate, "Exception Handler Frame Header");
      (void)value(at, 1);
      const int pointer_encoding = static_cast<int>(value(add(at, 1), 1) & 0xFF);
      const int count_encoding = static_cast<int>(value(add(at, 2), 1) & 0xFF);
      const int table_encoding = static_cast<int>(value(add(at, 3), 1) & 0xFF);
      at = add(at, 4);
      // processEncodedFramePointer
      {
        const Decoder d = decoder(pointer_encoding);
        Context c(at, b->start, std::nullopt);
        const Address frame = decode_address(d, c);
        reference(at, frame, "DATA");
        create_data_cmd(at, data_type(d));
        set_comment(at, CommentKind::Eol, "Encoded eh_frame_ptr");
        at = add(at, c.length);
      }
      // markupEncodedFdeCount
      const Decoder count_decoder = decoder(count_encoding);
      const Address count_at = at;
      {
        Context c(at);
        (void)decode(count_decoder, c);
        create_data_cmd(at, data_type(count_decoder));
        set_comment(at, CommentKind::Eol, "Encoded FDE count");
        at = add(at, c.length);
      }
      Context c(count_at, b->start, std::nullopt);
      const auto count = static_cast<int>(decode(count_decoder, c));
      if (count > 0) {
        fde_table(at, decoder(table_encoding), count);
        set_comment(at, CommentKind::Plate, "Frame Description Entry Table");
      }
      return count;
    } catch (const MemoryAccess& e) {
      log("Error analyzing GCC EH Frame Header exception table");
      log(e.what());
    } catch (const FrameError& e) {
      log("Error analyzing GCC EH Frame Header exception table");
      log(e.what());
    } catch (const JavaError& e) {
      if (e.type != kOutOfBounds) throw;
      log("Error analyzing GCC EH Frame Header exception table");
      log(e.what());
    }
    return 0;
  }

  /// FdeTable.create: an entry of initial and data locations for each FDE, while the block lasts.
  void fde_table(Address at, const Decoder& d, std::int64_t count) {
    const edit::TypeSpec t = data_type(d);
    if (is_void(t) || d.format == kUleb128 || d.format == kSleb128) throw FrameError("Cannot build FDE structure with Dynamic or Void value type");
    const int length = ed().type_length(t);
    const std::int64_t entry = define_structure("fde_table_entry", {member(t, "initial_loc", "Initial Location"), member(t, "data_loc", "Data location")});
    const program::MemoryBlock* b = block_named(kEhFrameHeader);
    std::int64_t made = 0;
    while (b != nullptr && at < b->end() && made < count) {
      create_structure(at, entry, 2 * length);
      // (Structure) getDataAt(addr).getDataType()
      if (!in_memory(at)) throw JavaError("java.lang.NullPointerException", "no data at " + str(at));
      if (model().data_type_id_at(at) != entry) throw JavaError("java.lang.ClassCastException", "the data at " + str(at) + " isn't the FDE table entry");
      Context location(at, b->start, std::nullopt);
      reference(at, decode_address(d, location), "INDIRECTION");
      const Address data_at = add(at, length);
      Context data(data_at, b->start, std::nullopt);
      reference(data_at, decode_address(d, data), "DATA");
      ++made;
      at = add(at, 2 * length);
    }
  }

  /// EhFrameSection.analyzeSection and DebugFrameSection.analyzeSection: each CIE with the FDEs
  /// after it. The .eh_frame's regions so far all have their augmentation data made again with
  /// each CIE's alignment; a .debug_frame's, only the CIE's own.
  std::vector<Region> frame_section(const program::MemoryBlock& block, bool debug) {
    std::map<Address, Cie> cies;  // AbstractFrameSection's cieMap
    const std::function<const Cie&(Address)> cie_at = [&](Address a) -> const Cie& {
      if (auto it = cies.find(a); it != cies.end()) return it->second;
      Cie made = create_cie(a, debug);
      return cies.emplace(a, std::move(made)).first->second;
    };
    std::vector<Region> regions;
    std::optional<Address> at = block.start;
    const Address end = block.end();
    while (at && *at < end) {
      const Cie& cie = cie_at(*at);
      if (cie.end_of_frame) break;
      at = cie.next;
      std::vector<Region> fresh;
      std::vector<Region>& into = debug ? fresh : regions;
      while (at && *at < end) {
        const Address fde_at = *at;
        try {
          Fde fde;
          std::optional<Region> region = create_fde(fde_at, cie_at, fde);
          if (fde.end_of_frame) break;
          if (region) {
            into.push_back(std::move(*region));
            set_comment(fde_at, CommentKind::Plate, "Frame Descriptor Entry");
          }
          at = fde.next;
        } catch (const FrameError&) {
          // May have run into another CIE.
          at = fde_at;
          break;
        }
      }
      augmentation_data(into, cie);
      if (debug) std::move(fresh.begin(), fresh.end(), std::back_inserter(regions));
    }
    return regions;
  }

  /// AbstractFrameSection.createAugmentationData: bytes from each augmentation's extra data up to
  /// the next symbol, a code alignment at a time.
  void augmentation_data(const std::vector<Region>& regions, const Cie& cie) {
    for (const Region& region : regions) {
      if (!region.aug_ex) continue;
      const Address start = *region.aug_ex;
      const program::MemoryBlock* block = program().block_at(start);
      Address a = start;
      int length = 0;
      const int alignment = cie.code_align;
      while (true) {
        length += alignment;
        a = add(a, alignment);
        if (has_primary_symbol(a) || block == nullptr || a < block->start || a > block->end()) break;
        if (alignment == 0) throw JavaError("java.lang.IllegalStateException", "a code alignment of 0 never moves on from " + str(start));
      }
      if (length > 0) create_array(start, length);
    }
  }

  /// Cie.create, with AbstractFrameSection.createCie's label and comment.
  Cie create_cie(Address at, bool debug) {
    Cie c;
    c.base = at;
    if (value(at, 4) == 0) {
      end_of_frame(at);
      c.end_of_frame = true;
      return c;
    }
    Address a = at;
    // processCieLength
    create_and_comment(a, type("dword"), "(CIE) Length", CommentKind::Eol);
    (void)readable(a, 4);
    c.cur_size += 4;
    c.length = static_cast<int>(value(a, 4));
    a = add(a, 4);
    // processExtendedLength
    if (c.length == -1) {
      c.has_ext_length = true;
      create_and_comment(a, type("qword"), "(CIE) Extended Length", CommentKind::Eol);
      (void)readable(a, 8);
      a = add(a, 8);
      c.cur_size += 8;
    }
    // processCieId: curSize is set, not added to.
    create_and_comment(a, type("dword"), "(CIE) ID", CommentKind::Eol);
    (void)readable(a, 4);
    (void)value(a, 4);
    c.cur_size = 4;
    a = add(a, 4);
    // processVersion
    create_and_comment(a, type("byte"), "(CIE) Version", CommentKind::Eol);
    c.version = static_cast<std::int8_t>(value(a, 1));
    c.cur_size += 1;
    a = add(a, 1);
    // processAugmentationString
    create_and_comment(a, type("string"), "(CIE) Augmentation String", CommentKind::Eol);
    c.augmentation = string_at(a);
    c.cur_size += static_cast<int>(c.augmentation.size()) + 1;
    a = add(a, static_cast<std::int64_t>(c.augmentation.size()) + 1);
    if (c.version >= 4) {
      create_and_comment(a, type("byte"), "(CIE) Pointer Size", CommentKind::Eol);
      (void)value(a, 1);
      c.cur_size += 1;
      a = add(a, 1);
      create_and_comment(a, type("byte"), "(CIE) Segment Size", CommentKind::Eol);
      (void)value(a, 1);
      c.cur_size += 1;
      a = add(a, 1);
    }
    // processCodeAlign
    {
      const Leb l = leb(a, false);
      c.code_align = static_cast<int>(l.value);
      create_and_comment(a, type("uleb128"), "(CIE) Code Alignment", CommentKind::Eol);
      c.cur_size += l.length;
      a = add(a, l.length);
    }
    // processDataAlign
    {
      const Leb l = leb(a, true);
      create_and_comment(a, type("sleb128"), "(CIE) Data Alignment", CommentKind::Eol);
      c.cur_size += l.length;
      a = add(a, l.length);
    }
    // processReturnAddrRegister
    {
      int length = 1;
      std::string name = "byte";
      if (c.version == 1) {
        (void)value(a, 1);
      } else {
        length = leb(a, false).length;
        name = "uleb128";
      }
      create_and_comment(a, type(name), "(CIE) Return Address Register Column", CommentKind::Eol);
      c.cur_size += length;
      a = add(a, length);
    }
    std::optional<Address> next = a;
    if (debug) {
      c.fde_encoding = 0;
    } else {
      next = augmentation_info(c, a);
    }
    if (c.has_ext_length) throw FrameError("ExtLength is not completely implemented.");
    if (c.cur_size < c.length) next = initial_instructions(c, *next);
    c.next = next;
    // createCie: a label and a comment for what isn't the end of the frame.
    name_primary(at, "cie_" + str(at));
    set_comment(at, CommentKind::Plate, "Common Information Entry");
    return c;
  }

  /// Cie.processAugmentationInfo: for a 'z', the data's length and data, and in the data each
  /// encoding and the personality pointer the string's letters call for.
  Address augmentation_info(Cie& c, Address a) {
    if (c.augmentation.empty() || c.augmentation[0] != 'z') return a;
    const Leb l = leb(a, false);
    const auto length = static_cast<int>(l.value);
    create_and_comment(a, type("uleb128"), "(CIE) Augmentation Data Length", CommentKind::Eol);
    c.cur_size += l.length;
    a = add(a, l.length);
    const Address data = a;
    // grabAugmentationData
    if (length < 0) throw JavaError("java.lang.NegativeArraySizeException", std::to_string(length));
    const std::int64_t read = readable(a, length);
    c.cur_size += static_cast<int>(read);
    a = add(a, read);
    const auto byte_at = [&](int index) { return index < read ? static_cast<int>(value(add(data, index), 1) & 0xFF) : 0; };
    int index = 0;
    for (std::size_t i = 1; i < c.augmentation.size(); ++i) {
      if (index >= length) break;
      const int encoding = byte_at(index);
      switch (c.augmentation[i]) {
        case 'L':
          c.lsda_encoding = encoding;
          create_and_comment(add(data, index), type("dwfenc"), "(CIE Augmentation Data) LSDA Personality Function Pointer Encoding", CommentKind::Eol);
          ++index;
          break;
        case 'R':
          c.fde_encoding = encoding;
          create_and_comment(add(data, index), type("dwfenc"), "(CIE Augmentation Data) FDE Encoding", CommentKind::Eol);
          ++index;
          break;
        case 'P': {
          const Decoder personality = decoder(encoding);
          create_and_comment(add(data, index), type("dwfenc"), "(CIE Augmentation Data) Personality Function Pointer Encoding", CommentKind::Eol);
          ++index;
          const Address pointer = add(data, index);
          Context ctx(pointer);
          const Address function = decode_address(personality, ctx);
          create_and_comment(pointer, data_type(personality), "(CIE Augmentation Data) Personality Function Pointer (" + str(function) + ")", CommentKind::Eol);
          reference(pointer, function, "DATA");
          index += ctx.length;
          break;
        }
        default: break;
      }
    }
    return a;
  }

  /// Cie.processInitialInstructions: the rest of the CIE a byte array.
  std::optional<Address> initial_instructions(Cie& c, Address a) {
    const int count = c.length - c.cur_size;
    create_array(a, count);
    set_comment(a, CommentKind::Eol, "(CIE) Initial Instructions");
    const std::int64_t read = readable(a, count);
    c.cur_size += static_cast<int>(read);
    try {
      return add(a, read);
    } catch (const JavaError& e) {
      if (e.type != kOutOfBounds) throw;
      return std::nullopt;  // reached the end of the block
    }
  }

  /// Cie.markEndOfFrame and FrameDescriptionEntry.markEndOfFrame.
  void end_of_frame(Address a) {
    create_and_comment(a, type("dword"), "End of Frame", CommentKind::Eol);
    set_comment(a, CommentKind::Plate, "END OF FRAME");
  }

  /// FrameDescriptionEntry.create: the region it describes, none at the end of the frame.
  std::optional<Region> create_fde(Address base, const std::function<const Cie&(Address)>& cie_at, Fde& f) {
    f.base = base;
    const program::MemoryBlock* eh_block = program().block_at(base);
    Region region;
    region.eh_block = eh_block;
    if (value(base, 4) == 0) {
      end_of_frame(base);
      f.end_of_frame = true;
      return std::nullopt;
    }
    Address a = base;
    // createFdeLength: curSize isn't added to.
    create_and_comment(a, type("dword"), "(FDE) Length", CommentKind::Eol);
    f.length = static_cast<int>(value(a, 4));
    a = add(a, 4);
    // createExtendedLength
    if (f.length == -1) {
      f.has_ext_length = true;
      create_and_comment(a, type("qword"), "(FDE) Extended Length", CommentKind::Eol);
      a = add(a, 8);
      f.cur_size += 8;
    }
    // createCiePointer: in .debug_frame an absolute offset, in .eh_frame back from here.
    create_and_comment(a, type("dword"), "(FDE) CIE Reference Pointer ", CommentKind::Eol);
    const auto pointer = static_cast<int>(value(a, 4));
    const program::MemoryBlock* here = program().block_at(a);
    if (here == nullptr) throw JavaError("java.lang.NullPointerException", "no block at " + str(a));
    Address cie_address;
    if (here->name == kDebugFrame) {
      if (pointer == -1) throw FrameError("Invalid CIE Reference Pointer (0xffffffff)");
      cie_address = address_in(a.space, pointer);
    } else {
      if (pointer == 0) throw FrameError("Invalid CIE Reference Pointer (0x0)");
      cie_address = subtract(a, pointer);
    }
    const Cie& cie = cie_at(cie_address);
    f.cur_size += 4;
    reference(a, cie_address, "DATA");
    a = add(a, 4);
    // createPcBegin: the entry point given is the EH block's start.
    {
      if (eh_block == nullptr) throw JavaError("java.lang.NullPointerException", "no EH block");
      const Decoder d = decoder(cie.fde_encoding);
      Context c(a, std::nullopt, eh_block->start);
      f.pc_begin = decode_address(d, c);
      create_and_comment(a, data_type(d), "(FDE) PcBegin", CommentKind::Eol);
      if (f.pc_begin.offset != 0) reference(a, f.pc_begin, "DATA");
      f.cur_size += c.length;
      a = add(a, c.length);
    }
    std::optional<Address> at = pc_range(f, a);
    // new AddressRangeImpl(pcBeginAddr, pcEndAddr): NO_ADDRESS where the range was negative.
    if (!f.pc_end) throw JavaError("java.lang.IllegalArgumentException", "Start and end addresses must be in same address space!");
    region.first = std::min(f.pc_begin, *f.pc_end);
    region.last = std::max(f.pc_begin, *f.pc_end);
    if (model().function_at(f.pc_begin) == nullptr) {
      program::AddressSet start;
      start.add(f.pc_begin);
      schedule_disassembly(m_, start);
    }
    if (f.cur_size < f.length) {
      at = augmentation_fields(f, cie, at);
      if (f.has_ext_length) throw FrameError("ExtLength is not completely implemented.");
      if (at && f.cur_size < f.length) at = call_frame_instructions(f, *at);
    }
    name_primary(base, "fde_" + str(base));
    augmentation_info(f, cie, region);
    f.next = at;
    return region;
  }

  /// FrameDescriptionEntry.createPcRange: none where the range is negative.
  std::optional<Address> pc_range(Fde& f, Address a) {
    const int size = pointer_decode_size();
    std::string name;
    if (size == 2) {
      name = "word";
    } else if (size == 4) {
      name = "dword";
    } else if (size == 8) {
      name = "qword";
    } else {
      throw JavaError("java.lang.IllegalArgumentException", "Unhandled pointer size -- " + std::to_string(size) + " bytes");
    }
    // readBytes: what memory has, the rest left zero.
    std::vector<std::uint8_t> bytes = model().bytes(a, size);
    if (bytes.empty()) throw MemoryAccess("Unable to read bytes at " + str(a));
    bytes.resize(static_cast<std::size_t>(size), 0);
    auto range = static_cast<int>(signed_value(bytes, size));
    if (range < 0) return std::nullopt;
    if (range == 0) range = 1;
    f.pc_end = add(f.pc_begin, range - 1);
    int length = size;
    if (size == 8 && static_cast<int>(value(add(a, 4), 4)) != 0) {
      // A 64-bit range given in 4 bytes: what follows is the call frame instructions.
      name = "dword";
      length = 4;
    }
    create_and_comment(a, type(name), "(FDE) PcRange", CommentKind::Eol);
    f.cur_size += length;
    try {
      return add(a, length);
    } catch (const JavaError& e) {
      if (e.type != kOutOfBounds) throw;
      return std::nullopt;
    }
  }

  /// FrameDescriptionEntry.createAugmentationFields: for a CIE string with a 'z', the data's length and data.
  std::optional<Address> augmentation_fields(Fde& f, const Cie& cie, std::optional<Address> a) {
    f.aug_data.reset();
    if (!a || cie.augmentation.empty() || cie.augmentation[0] != 'z') return a;
    const Leb l = leb(*a, false);
    f.aug_length = static_cast<int>(l.value);
    create_and_comment(*a, type("uleb128"), "(FDE) Augmentation Data Length", CommentKind::Eol);
    f.cur_size += l.length;
    a = add(*a, l.length);
    f.aug_data = a;
    // createAugmentationData
    set_comment(*a, CommentKind::Eol, "(FDE) Augmentation Data");
    if (f.aug_length < 0) throw JavaError("java.lang.NegativeArraySizeException", std::to_string(f.aug_length));
    (void)readable(*a, f.aug_length);
    f.cur_size += f.aug_length;
    return add(*a, f.aug_length);
  }

  /// FrameDescriptionEntry.createCallFrameInstructions: the rest of the FDE a byte array.
  Address call_frame_instructions(Fde& f, Address a) {
    const int count = f.length - f.cur_size;
    create_data(a, edit::TypeSpec::array(type("byte"), count));
    set_comment(a, CommentKind::Eol, "(FDE) Call Frame Instructions");
    (void)readable(a, count);
    f.cur_size += count;
    try {
      return add(a, count);
    } catch (const JavaError& e) {
      if (e.type != kOutOfBounds) throw;
      return add(a, count - 1);  // the instructions end exactly at the block's end
    }
  }

  /// FrameDescriptionEntry.createAugmentationInfo: an LSDA where the CIE's string has an 'L' past
  /// its second letter; else what the data points at, if that's in memory.
  void augmentation_info(Fde& f, const Cie& cie, Region& region) {
    if (!f.aug_data || f.aug_length == 0) return;
    const std::size_t l = cie.augmentation.find('L');
    if (l != std::string::npos && l > 1) {
      lsda(f, cie, region);
      return;
    }
    if (region.eh_block == nullptr) throw JavaError("java.lang.NullPointerException", "no EH block");
    Context c(*f.aug_data, std::nullopt, region.eh_block->start);
    const Address potential = decode_address(decoder(cie.lsda_encoding), c);
    if (in_memory(potential)) {
      region.aug_ex = potential;
      create_data(*f.aug_data, type("dword"));
      reference(*f.aug_data, potential, "DATA");
      (void)attempt([&] { return create_label(potential, "eh_augmentation_" + str(f.pc_begin) + ".." + str(*f.pc_end) + "_" + str(potential)); });
    } else {
      create_array(*f.aug_data, f.aug_length);
    }
  }

  /// FrameDescriptionEntry.createLsda: what an LSDA throws is caught, the table kept as far as it got.
  void lsda(const Fde& f, const Cie& cie, Region& region) {
    Context c(*f.aug_data, region.eh_block != nullptr ? std::optional(region.eh_block->start) : std::nullopt, std::nullopt);
    const Decoder d = decoder(cie.lsda_encoding);
    const Address table = decode_address(d, c);
    create_and_comment(*f.aug_data, data_type(d), "(FDE Augmentation Data) LSDA Data Pointer", CommentKind::Eol);
    if (*f.aug_data == table) return;  // a reference back to itself: none
    reference(*f.aug_data, table, "DATA");
    if (!initialized(table)) {
      const std::string message = "Can't create LSDA data @ " + str(table) + ". The address is not in the program's initialized memory!  CIE @ " + str(cie.base) +
                                  " FDE @ " + str(f.base);
      edit([&] { return ed().set_bookmark(*f.aug_data, "Error", "Exception Handling Data", message); });
      return;
    }
    try {
      lsda_table(table, region);
    } catch (const MemoryAccess&) {
    } catch (const FrameError&) {
    } catch (const JavaError&) {
    }
  }

  // The LSDA (gccexcepttable).

  /// LSDATable.create.
  void lsda_table(Address at, Region& region) {
    region.lsda = std::make_shared<LsdaTable>();
    LsdaTable& t = *region.lsda;
    const Address base = at;
    std::optional<Address> next = lsda_header(t, at, region);
    t.has_call_sites = true;
    next = call_site_table(t, next);
    int max_action = 0;
    bool actions = false;
    for (const CallSite& site : t.call_sites) {
      max_action = std::max(max_action, site.action_offset);
      if (site.action_offset != 0) actions = true;
    }
    if (actions) {
      if (!next) throw JavaError("java.lang.NullPointerException", "no action table address");
      const Address max = add(*next, max_action);
      t.has_actions = true;
      next = action_table(t, *next, max);
    }
    // The encoding read as a signed byte is never 0xFF, so there's always a type table.
    if (t.ttype_encoding != 0xFF && t.ttype_address) {
      t.has_types = true;
      type_table(t, *t.ttype_address, next);
    }
    set_comment(base, CommentKind::Plate, "Language-Specific Data Area");
  }

  /// LSDAHeader.create: where the call site table starts.
  Address lsda_header(LsdaTable& t, Address at, const Region& region) {
    const Address base = at;
    int cur_size = 0;
    // createLPStartEncoding
    create_and_comment(at, type("dwfenc"), "(LSDA) LPStart Encoding", CommentKind::Eol);
    t.lp_start_encoding = static_cast<std::int8_t>(value(at, 1));
    cur_size += 1;
    at = add(at, 1);
    // createLPStartPointer
    if (const Decoder d = decoder(t.lp_start_encoding); d.format == kOmit) {
      t.lp_start = region.first;
    } else {
      Context c(at, std::nullopt, region.first);
      const std::int64_t raw = decode(d, c) | 0xF;  // the bottom 4 bits aren't part of the pointer
      t.lp_start = address_in(program().addresses().default_space(), raw);
      create_and_comment(at, data_type(d), "(LSDA) LPStart Offset", CommentKind::Eol);
      cur_size += c.length;
      at = add(at, c.length);
    }
    // createTTypeEncoding
    t.ttype_encoding = static_cast<std::int8_t>(value(at, 1));
    create_and_comment(at, type("dwfenc"), "(LSDA) TType Encoding", CommentKind::Eol);
    cur_size += 1;
    at = add(at, 1);
    // createTTypeOffset: from the end of the field, less one; curSize isn't added to.
    if (decoder(t.ttype_encoding).format == kOmit) {
      t.ttype_offset = 0;
    } else {
      const Leb l = leb(at, false);
      t.ttype_offset = l.value + cur_size + l.length - 1;
      create_and_comment(at, type("uleb128"), "(LSDA) TType Offset", CommentKind::Eol);
      at = add(at, l.length);
    }
    // createCallSiteTableEncoding
    t.call_site_encoding = static_cast<std::int8_t>(value(at, 1));
    create_and_comment(at, type("dwfenc"), "(LSDA) Call Site Table Encoding", CommentKind::Eol);
    at = add(at, 1);
    // createCallSiteTableLength
    {
      const Leb l = leb(at, false);
      t.call_site_length = static_cast<int>(l.value);
      create_and_comment(at, type("uleb128"), "(LSDA) Call Site Table Length", CommentKind::Eol);
      at = add(at, l.length);
    }
    (void)add(at, t.call_site_length - 1);  // the table's extent
    if (t.ttype_encoding != 0xFF) t.ttype_address = add(base, t.ttype_offset);
    name_primary(base, "lsda_exception_table_" + str(base));
    set_comment(base, CommentKind::Plate, "(LSDA) Exception Table");
    return at;
  }

  /// LSDACallSiteTable.create: records until the table's last byte but one; where it ends, none
  /// for a table it didn't make.
  std::optional<Address> call_site_table(LsdaTable& t, std::optional<Address> at) {
    t.call_sites.clear();
    if (!at || t.call_site_length <= 0) return std::nullopt;
    const Address base = *at;
    set_comment(base, CommentKind::Plate, "(LSDA) Call Site Table");
    const Address limit = add(base, t.call_site_length - 1);
    const Decoder d = decoder(t.call_site_encoding);
    Address a = base;
    std::int64_t remain = 0;
    do {
      CallSite site = call_site_record(t, a, d);
      a = site.next;
      t.call_sites.push_back(std::move(site));
      remain = distance(limit, a);
    } while (remain > 0);
    return a;
  }

  /// LSDACallSiteRecord.create.
  CallSite call_site_record(const LsdaTable& t, Address at, const Decoder& d) {
    CallSite site;
    const Address base = at;
    const auto field = [&](const std::string& comment) {
      Context c(at);
      const std::int64_t v = decode(d, c);
      create_and_comment(at, data_type(d), comment, CommentKind::Eol);
      at = add(at, c.length);
      return v;
    };
    const Address position_at = at;
    const std::int64_t position = field("(LSDA Call Site) IP Offset");
    const std::int64_t length = field("(LSDA Call Site) IP Range Length");
    const Address landing_pad_at = at;
    site.landing_pad_offset = field("(LSDA Call Site) Landing Pad Address");
    {
      const Leb l = leb(at, false);
      site.action_offset = static_cast<int>(l.value);
      std::string comment = "(LSDA Call Site) Action Table Offset";
      if (site.action_offset == 0) comment += " (No action -- cleanup)";
      create_and_comment(at, type("uleb128"), comment, CommentKind::Eol);
      at = add(at, l.length);
    }
    const Address first = add(t.lp_start, position);
    const Address extent = add(first, length - 1);
    site.first = std::min(first, extent);  // AddressRangeImpl puts them in order
    site.last = std::max(first, extent);
    site.landing_pad = add(t.lp_start, site.landing_pad_offset);
    set_comment(base, CommentKind::Plate, "(LSDA) Call Site Record");
    if (in_memory(first)) reference(position_at, first, "DATA");
    if (in_memory(site.landing_pad)) reference(landing_pad_at, site.landing_pad, "DATA");
    site.next = at;
    return site;
  }

  /// LSDAActionTable.create: records through the highest offset a call site gives.
  Address action_table(LsdaTable& t, Address at, Address max) {
    t.action_table = at;
    while (at <= max) {
      ActionRecord r = action_record(at);
      at = r.next;
      t.actions.push_back(std::move(r));
    }
    set_comment(t.action_table, CommentKind::Plate, "(LSDA) Action Table");
    return at;
  }

  /// LSDAActionRecord.create.
  ActionRecord action_record(Address at) {
    ActionRecord r;
    r.address = at;
    const Leb filter = leb(at, true);
    r.type_filter = static_cast<int>(filter.value);
    create_and_comment(at, type("sleb128"), "(LSDA Action Table) Type Filter", CommentKind::Eol);
    r.size += filter.length;
    const Address next_at = add(at, filter.length);
    const Leb next = leb(next_at, true);
    const auto displacement = static_cast<int>(next.value);
    if (displacement != 0) r.next_action = add(next_at, displacement);
    create_and_comment(next_at, type("sleb128"), "(LSDA Action Table) Next-Action Reference", CommentKind::Eol);
    r.size += next.length;
    set_comment(at, CommentKind::Plate, "(LSDA) Action Record");
    r.next = add(next_at, next.length);
    return r;
  }

  /// LSDATypeTable.create: entries from just below its base down to the top, aligned to 4, after
  /// the action table; none where there's no top.
  void type_table(LsdaTable& t, Address bottom, std::optional<Address> top) {
    if (!top) return;
    const Decoder d = decoder(t.ttype_encoding);
    const edit::TypeSpec entry = data_type(d);
    const int stride = decode_size(d);
    const Address aligned = align4(*top);
    Address a = subtract(bottom, stride - 1);
    while (a >= aligned) {
      if (stride <= 0) throw JavaError("java.lang.IllegalStateException", "a type table stride of " + std::to_string(stride) + " never reaches its top");
      Context c(a);
      try {
        const Address type_info = decode_address(d, c);
        t.type_infos.push_back(type_info);
        create_and_comment(a, entry, "Type Reference", CommentKind::Eol);
        if (type_info.offset != 0) reference(a, type_info, "DATA");
      } catch (const MemoryAccess&) {
        set_comment(a, CommentKind::Eol, "Unable to resolve pointer");
      } catch (const JavaError& e) {
        // a pc-relative entry landing outside the address space
        if (e.type != kOutOfBounds) throw;
        set_comment(a, CommentKind::Eol, "Unable to resolve pointer");
      }
      a = subtract(a, stride);
    }
    set_comment(aligned, CommentKind::Plate, "(LSDA) Type Table");
  }

  /// LSDATypeTable.align4: a pad of bytes up to a multiple of 4.
  Address align4(Address a) {
    const int increment = 4 - static_cast<int>(a.offset & 0x3);
    if (increment == 4) return a;
    create_and_comment(a, edit::TypeSpec::array(type("byte"), increment), " -- alignment pad", CommentKind::Eol);
    return add(a, increment);
  }

  // The call sites (GccExceptionAnalyzer).

  /// processCallSiteRecord: a call site with a landing pad disassembled, and the landing pad, each
  /// with its comments.
  void call_site(const Region& region, const CallSite& site) {
    if (site.landing_pad_offset == 0) return;
    const Address landing_pad = site.landing_pad;
    const std::vector<std::pair<std::optional<Address>, int>> infos = type_infos(region, site);
    disassemble_if_needed(site.first);
    if (comments_) {
      start_of_try(site, landing_pad);
      end_of_try(site);
    }
    disassemble_if_needed(landing_pad);
    if (comments_) start_of_catch(site.first, landing_pad, infos);
  }

  /// getTypeInfos: along the action records from the call site's, each filter's type info.
  std::vector<std::pair<std::optional<Address>, int>> type_infos(const Region& region, const CallSite& site) {
    std::vector<std::pair<std::optional<Address>, int>> infos;
    if (region.lsda == nullptr || !region.lsda->has_actions || !region.lsda->has_types) return infos;
    const LsdaTable& t = *region.lsda;
    // getActionRecordAtOffset
    const ActionRecord* r = nullptr;
    int offset = 0;
    for (const ActionRecord& record : t.actions) {
      if (site.action_offset >= offset && site.action_offset < offset + record.size) {
        r = &record;
        break;
      }
      offset += record.size;
    }
    std::size_t followed = 0;
    while (r != nullptr) {
      const int filter = r->type_filter;
      std::optional<Address> info;
      if (filter > 0 && static_cast<std::size_t>(filter) <= t.type_infos.size()) info = t.type_infos[static_cast<std::size_t>(filter) - 1];
      infos.emplace_back(info, filter);
      // getNextAction
      if (!r->next_action || *r->next_action == t.action_table) break;
      const auto found = std::ranges::find_if(t.actions, [&](const ActionRecord& a) { return a.address == *r->next_action; });
      if (found == t.actions.end()) throw JavaError("java.lang.IllegalArgumentException", "Invalid action table record address");
      if (++followed > t.actions.size()) throw JavaError("java.lang.IllegalStateException", "the action records at " + str(t.action_table) + " go round in a circle");
      r = &*found;
    }
    return infos;
  }

  /// disassembleIfNeeded: the address kept from being cleared, and disassembled if no instruction starts there.
  void disassemble_if_needed(Address a) {
    program::AddressSet start;
    start.add(a);
    m_.protect(start);
    if (model().is_instruction(a)) return;
    DisassembleCommand command(std::move(start), std::nullopt, true);
    if (auto r = command.apply(m_); !r) {
      if (r.error().code == Errc::Internal || r.error().code == Errc::Io) throw EditFailure(r.error());
    }
  }

  void start_of_try(const CallSite& site, Address landing_pad) {
    const std::string text = "try { // try from " + str(site.first) + " to " + str(site.last) + " has its CatchHandler @ " + str(landing_pad);
    const std::optional<std::string> existing = must(ed().comment(site.first, CommentKind::Pre));
    if (!existing || existing->find(text) == std::string::npos) set_comment(site.first, CommentKind::Pre, merge(existing, text));
  }

  void end_of_try(const CallSite& site) {
    // getCodeUnitContaining(csMaxAddr)
    if (!in_memory(site.last)) return;
    const auto unit = model().defined_unit(site.last);
    const Address at = unit ? unit->first : site.last;
    const std::string text = "} // end try from " + str(site.first) + " to " + str(site.last);
    const std::optional<std::string> existing = must(ed().comment(at, CommentKind::Post));
    if (!existing || existing->find(text) == std::string::npos) set_comment(at, CommentKind::Post, merge(existing, text));
  }

  void start_of_catch(Address call_site, Address landing_pad, const std::vector<std::pair<std::optional<Address>, int>>& infos) {
    std::string types;
    for (std::size_t i = 0; i < infos.size(); ++i) {
      if (i > 0) types += ", ";
      const auto& [info, filter] = infos[i];
      if (filter != 0 && info) types += "type#" + std::to_string(filter) + " @ " + str(*info);
    }
    const std::string text = "catch(" + types + ") { ... } // from try @ " + str(call_site) + " with catch @ " + str(landing_pad);
    const std::optional<std::string> existing = must(ed().comment(landing_pad, CommentKind::Pre));
    if (!existing || existing->find(text) == std::string::npos) set_comment(landing_pad, CommentKind::Pre, merge(existing, text));
  }

  Manager& m_;
  bool comments_ = true;
  std::map<std::string, edit::TypeSpec> types_;
};

class GccExceptions final : public Analyzer {
 public:
  GccExceptions() : Analyzer(std::string(kName), "Locates and annotates exception-handling infrastructure installed by the GCC compiler", AnalyzerType::Byte) {
    set_default_enabled(true);
    set_priority(priority::kFormat + 2);  // FORMAT_ANALYSIS.after().after()
    add_option({"Create Try Catch Comments", true, "Selecting this check box causes the analyzer to create comments in the disassembly listing for the try and catch code.", {}});
  }

  /// A gcc or default compiler spec, and a block for .eh_frame_hdr, .eh_frame or .debug_frame.
  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    std::string id = p.compiler_spec_id();
    std::ranges::transform(id, id.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (id != "gcc" && id != "default") return false;
    return std::ranges::any_of(p.blocks(), [](const program::MemoryBlock& b) { return b.name == kEhFrameHeader || b.name == kEhFrame || b.name.starts_with(kDebugFrame); });
  }

  void analysis_ended(Manager&) override { visited_ = false; }

  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet&) override {
    if (visited_) return true;
    Run run(manager, option_bool("Create Try Catch Comments"));
    try {
      run.analyze();
    } catch (const EditFailure& e) {
      return std::unexpected(e.error);
    } catch (const JavaError& e) {
      return fail(Errc::InvalidArgument, e.type + ": " + e.what());
    }
    visited_ = true;
    return true;
  }

 private:
  bool visited_ = false;  // visitedPrograms, until the analysis ends
};

}  // namespace

void add_gcc_exception_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<GccExceptions>()); }

}  // namespace geryon::analysis
