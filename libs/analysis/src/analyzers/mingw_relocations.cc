// MingwRelocationAnalyzer, with MinGWPseudoRelocList and MinGWPseudoRelocationHandler: the runtime
// pseudo-relocations ld writes into a MinGW (GCC) x86 PE where code or data holds the address of
// a DLL's data it reached through auto-import, applied once, straight after import, as the MinGW
// runtime applies them. Each import table entry they use is pointed at a place of its own in a new
// EXTERNAL block, labeled for its external symbol (or a thunk to it, for a function); each target
// is moved on by as much, with a relocation record and, for an addend, an EXTERNAL Relocation
// bookmark and a component-offset pointer outside code; the list is laid down as structures, and
// externals nothing refers to any more go. The list is found by its labels or else, for ld's v2
// list only, after the last "GCC:" string in .rdata, and labeled. Java's quirks are kept.

#include "mingw_relocations.hh"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/compat/compat.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace mingw {

std::optional<std::pair<std::uint64_t, std::uint64_t>> find_unlabeled_list(std::span<const std::uint8_t> bytes, std::uint64_t length,
                                                                           const std::function<bool(std::uint64_t)>& valid_ibo32) {
  const auto readable = [&](std::uint64_t at, std::uint64_t n) { return at <= bytes.size() && n <= bytes.size() - at; };
  const auto matches = [&](std::uint64_t at, std::span<const std::uint8_t> pattern) {
    return readable(at, pattern.size()) && std::equal(pattern.begin(), pattern.end(), bytes.begin() + static_cast<std::ptrdiff_t>(at));
  };
  // foundZerosAt: a byte that can't be read isn't a zero.
  const auto zeros = [&](std::uint64_t at, std::int32_t n) {
    for (std::int32_t i = 0; i < n; ++i) {
      if (!readable(at + static_cast<std::uint64_t>(i), 1) || bytes[at + static_cast<std::uint64_t>(i)] != 0) return false;
    }
    return true;
  };
  // findBytesBefore(end, "GCC:", start): the last one starting in the block.
  constexpr std::array<std::uint8_t, 4> kGcc{'G', 'C', 'C', ':'};
  std::optional<std::uint64_t> gcc;
  for (std::uint64_t at = length; at-- > 0;) {
    if (matches(at, kGcc)) {
      gcc = at;
      break;
    }
  }
  if (!gcc) return std::nullopt;
  // findEndOfString: its zero, in the block, past nothing but StringUtilities.isAsciiChar's
  // 0x20 to 0x7f (a byte, sign-extended).
  std::optional<std::uint64_t> zero;
  for (std::uint64_t at = *gcc; at < length && readable(at, 1); ++at) {
    const std::uint8_t b = bytes[at];
    if (b == 0) {
      zero = at;
      break;
    }
    if (b < 0x20 || b > 0x7f) break;
  }
  if (!zero) return std::nullopt;
  // findBytesAfter(zero, header, end): the first one starting from the zero on, in the block.
  constexpr std::array<std::uint8_t, 12> kHeader{0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0};
  std::optional<std::uint64_t> table;
  for (std::uint64_t at = *zero; at < length; ++at) {
    if (matches(at, kHeader)) {
      table = at;
      break;
    }
  }
  if (!table) return std::nullopt;
  // findEndOfTable: from the first item on while it starts in the block.
  std::optional<std::uint64_t> end;
  for (std::uint64_t at = *table + 12; at < length; at += 12) {
    if (zeros(at, 4)) {
      end = at;
      break;
    }
    if (!valid_ibo32(at)) return std::nullopt;
  }
  if (!end) return std::nullopt;
  // The zeros counted from past the string's zero, so the header's first byte is the last one.
  if (!zeros(*zero + 1, static_cast<std::int32_t>(*table - *zero))) return std::nullopt;
  return std::pair{*table, *end};
}

std::optional<std::uint64_t> external_block_start(const std::vector<std::pair<std::uint64_t, std::uint64_t>>& ranges, std::int64_t size) {
  constexpr std::uint64_t kDelta = 0x10000000;
  for (std::uint64_t offset = kDelta; offset < 0x100000000ULL; offset += kDelta) {
    // memory.getAddresses(addr, true).next(): the first address of memory at or after it.
    std::optional<std::uint64_t> next;
    for (const auto& [first, last] : ranges) {
      if (last >= offset) {
        next = std::max(first, offset);
        break;
      }
    }
    if (!next || static_cast<std::int64_t>(*next - offset) > size) return offset;
  }
  return std::nullopt;
}

std::string adjustment_text(std::int64_t adjustment) {
  const bool negative = adjustment < 0;
  const std::uint64_t magnitude = negative ? 0 - static_cast<std::uint64_t>(adjustment) : static_cast<std::uint64_t>(adjustment);
  char buffer[24];
  std::snprintf(buffer, sizeof buffer, "%llx", static_cast<unsigned long long>(magnitude));
  return std::string(negative ? "-" : "+") + "0x" + buffer;
}

std::optional<std::uint64_t> relocated_value(int bits, std::uint64_t old, std::int64_t offset) {
  const std::uint64_t sum = old + static_cast<std::uint64_t>(offset);
  switch (bits) {
    case 8: return sum & 0xff;
    case 16: return sum & 0xffff;
    case 32: return sum & 0xffffffff;
    case 64: return sum;
    default: return std::nullopt;
  }
}

std::int64_t v2_addend(int bits, int pointer_size, std::uint64_t old, std::uint64_t entry) {
  if (bits == 32 && pointer_size == 4) return static_cast<std::int32_t>(static_cast<std::uint32_t>(old) - static_cast<std::uint32_t>(entry));
  if (bits == 64 && pointer_size == 8) return static_cast<std::int64_t>(old - entry);
  return 0;
}

}  // namespace mingw

namespace {

using program::Address;

constexpr std::string_view kName = "MinGW Relocations";
constexpr std::string_view kListStart = "__RUNTIME_PSEUDO_RELOC_LIST__";
constexpr std::string_view kListEnd = "__RUNTIME_PSEUDO_RELOC_LIST_END__";
constexpr std::string_view kExternalBlock = "EXTERNAL";  // MemoryBlock.EXTERNAL_BLOCK_NAME
constexpr std::string_view kNoName = "<no name>";        // ElfSymbol.FORMATTED_NO_NAME
constexpr int kVersion1 = 0, kVersion2 = 1;               // RP_VERSION_V1, RP_VERSION_V2
constexpr std::int64_t kOldEntrySize = 8, kNewEntryHeaderSize = 12;
constexpr int kUnsupported = 2, kFailure = 3, kAppliedOther = 6;  // Relocation.Status

/// InvalidDataException: the list isn't there, or isn't where it can be read.
class InvalidData : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// What relocateV2 catches: MemoryAccessException, CodeUnitInsertionException and
/// UnsupportedOperationException, the last with no message (Java's null).
class Caught : public std::runtime_error {
 public:
  explicit Caught(std::optional<std::string> message) : std::runtime_error(message.value_or("null")), text(std::move(message)) {}
  std::optional<std::string> text;
};

/// One of Java's unchecked exceptions, which ends the analyzer.
class JavaError : public std::runtime_error {
 public:
  JavaError(std::string java_class, const std::string& message) : std::runtime_error(message), type(std::move(java_class)) {}
  std::string type;
};

/// CancelledException.
class Canceled : public std::runtime_error {
 public:
  Canceled() : std::runtime_error("canceled") {}
};

/// A database failure: the run stops.
class EditFailure : public std::runtime_error {
 public:
  explicit EditFailure(Error e) : std::runtime_error(e.to_string()), error(std::move(e)) {}
  Error error;
};

std::string str(Address a) { return program::ghidra_address_string(a); }
/// Address.toString(true): the space's name always.
std::string str_with_space(Address a) { return a.space->name + ":" + program::ghidra_address_string(a, {}, false); }

[[noreturn]] void out_of_bounds(const std::string& message) { throw JavaError("ghidra.program.model.address.AddressOutOfBoundsException", message); }

/// Address.add: an AddressOutOfBoundsException past either end of the space.
Address add(Address a, std::int64_t displacement) {
  const std::uint64_t max = a.space->max_offset();
  if (displacement >= 0) {
    const auto d = static_cast<std::uint64_t>(displacement);
    if (d > max - a.offset) out_of_bounds("Address Overflow in add: " + str(a) + " + " + std::to_string(displacement));
    return Address{a.space, a.offset + d};
  }
  const std::uint64_t d = 0 - static_cast<std::uint64_t>(displacement);
  if (d > a.offset) out_of_bounds("Address Overflow in add: " + str(a) + " + " + std::to_string(displacement));
  return Address{a.space, a.offset - d};
}

/// Address.subtract(Address): the difference of the offsets, as a long.
std::int64_t subtract(Address a, Address b) { return static_cast<std::int64_t>(a.offset - b.offset); }

/// MinGWPseudoRelocationHandler.isSupportedProgram: an x86 language of 32 or 64 bits, the windows
/// compiler spec, GCC as the PE loader's compiler opinion, and a .rdata block.
bool supported(const program::Program& p) {
  const int size = p.language().size;
  if (p.language().processor != "x86" || (size != 32 && size != 64)) return false;
  if (p.compiler_spec_id() != "windows") return false;
  if (p.option("Program Information", "Compiler").value_or("") != "gcc:unknown") return false;  // CompilerEnum.GCC.label
  return std::ranges::any_of(p.blocks(), [](const program::MemoryBlock& b) { return b.name == ".rdata"; });
}

/// What an imported entry of the import table was given in the EXTERNAL block (ExternalIATSymbol).
struct IatEntry {
  Address external;
  std::optional<std::string> original_name;  ///< the external location's original imported name
  std::string name;                          ///< its symbol's
};

/// MinGWPseudoRelocList and MinGWPseudoRelocationHandler, for one program.
class Handler {
 public:
  explicit Handler(Manager& manager) : m_(manager), ed_(manager.editor()), model_(manager.model()), p_(manager.program()) {}

  /// MinGWPseudoRelocList's constructor: the list by its labels, else found and labeled.
  void find_list() {
    if (!find_labeled()) {
      // findUnlabeledPseudoRelocList, the same for 64 and 32 bits. (TODO in Java: v1 lists.)
      if (!find_unlabeled_type1()) throw InvalidData("MinGW pseudo-relocation list not found");
      create_primary_label(start_, kListStart);
      create_primary_label(end_, kListEnd);
      labels_found_ = true;
    }
    if (data_block(start_) != data_block(end_)) throw InvalidData("Mismatched MinGW relocation list start/end: " + str(start_) + " / " + str(end_));
  }

  /// Java's quirk: findUnlabeledPseudoRelocList sets it too, so it's true whenever there's a list.
  [[nodiscard]] bool labels_found() const { return labels_found_; }

  /// processRelocations.
  bool process() {
    Address begin = start_;
    if (begin == end_) return true;  // an empty list
    pointer_size_ = p_.pointer_size();
    std::int64_t size = subtract(end_, begin);
    int version = 0;
    try {
      // The first item says which: v1 has no header.
      if (size >= kOldEntrySize && read_value(begin, 8, "long") != 0) {
        version = kVersion1;
      } else if (size >= kNewEntryHeaderSize) {
        apply_header(begin);
        version = static_cast<std::int32_t>(read_value(add(begin, 8), 4, "int"));
        begin = add(begin, kNewEntryHeaderSize);
        size -= kNewEntryHeaderSize;
      } else {
        log("Unsupported MinGW relocation table at " + str(begin));
        return false;
      }
    } catch (const Caught&) {
      log("MinGW relocation table processing failed at " + str(begin));
      return false;
    } catch (const JavaError& e) {
      if (e.type != "ghidra.program.model.address.AddressOutOfBoundsException") throw;
      log("MinGW relocation table processing failed at " + str(begin));
      return false;
    }
    bool success = false;
    switch (version) {
      case kVersion1: success = relocate_v1(begin, static_cast<std::int32_t>(size / kOldEntrySize)); break;
      case kVersion2: success = relocate_v2(begin, static_cast<std::int32_t>(size / kNewEntryHeaderSize)); break;
      default: log("Unsupported MinGW relocation table (Version: " + std::to_string(version) + ") at " + str(begin)); return false;
    }
    remove_unreferenced_externals();
    return success;
  }

 private:
  // --- MinGWPseudoRelocList --------------------------------------------------------------

  /// findLabeledPseudoRelocList: SymbolUtilities.getExpectedLabelOrFunctionSymbol of each, the one
  /// global label or function of the name.
  bool find_labeled() {
    const std::optional<Address> start = global_symbol(model_, kListStart);
    if (!start) return false;
    const std::optional<Address> end = global_symbol(model_, kListEnd);
    if (!end) throw InvalidData("Missing MinGW " + std::string(kListEnd) + " symbol");
    labels_found_ = true;
    start_ = *start;
    end_ = *end;
    return true;
  }

  /// getDataBlock: the initialized block holding it.
  const program::MemoryBlock* data_block(Address a) const {
    const program::MemoryBlock* block = p_.block_at(a);
    if (block == nullptr || !block->initialized()) throw InvalidData("Invalid MinGW relocation list location: " + str(a));
    return block;
  }

  /// findUnlabledType1PseudoRelocList over Memory.getBlock(".rdata"), the first of that name.
  bool find_unlabeled_type1() {
    const program::MemoryBlock* block = nullptr;
    for (const program::MemoryBlock& b : p_.blocks()) {
      if (b.name == ".rdata") {
        block = &b;
        break;
      }
    }
    if (block == nullptr) return false;  // "Cannot find a .rdata block", to the console
    // The block, and as much again as a match or an item can run on past its end.
    const auto want = static_cast<int>(std::min<std::uint64_t>(block->length + 16, 0x7fffffff));
    const std::vector<std::uint8_t> bytes = model_.bytes(block->start, want);
    const auto found = mingw::find_unlabeled_list(bytes, block->length, [&](std::uint64_t offset) {
      check_canceled();
      // isValidIbo32: an IBO32 value, into memory.
      const std::optional<Address> to = ibo32(Address{block->start.space, block->start.offset + offset});
      return to && p_.block_at(*to) != nullptr;
    });
    if (!found) return false;
    start_ = Address{block->start.space, block->start.offset + found->first};
    end_ = Address{block->start.space, block->start.offset + found->second};
    return true;
  }

  // --- MinGWPseudoRelocationHandler -------------------------------------------------------

  /// createPrimaryLabel: an InvalidInputException is an AssertException.
  void create_primary_label(Address at, std::string_view name) {
    std::optional<std::int64_t> id;
    if (const auto refused = edit([&]() -> Result<void> {
          auto made = ed_.create_label(at, name, 0, ed_.analysis_source());
          if (!made) return std::unexpected(made.error());
          id = *made;
          return {};
        })) {
      throw JavaError("ghidra.util.exception.AssertException", "unexpected");
    }
    // if (!symbol.isPrimary()) symbol.setPrimary()
    edit([&]() -> Result<void> {
      auto r = ed_.set_primary(*id);
      if (!r) return std::unexpected(r.error());
      return {};
    });
  }

  /// relocateV2: ld's list after its header, 12 bytes an item: the import table entry's and the
  /// target's image base offsets, and flags, the low byte of which is taken as the bit length.
  bool relocate_v2(Address begin, std::int32_t count) {
    if (array_or_structure_at(begin)) return false;  // silent: done before
    // The number of import table entries the items name.
    std::set<Address> entries;
    Address addr = begin;
    for (std::int32_t i = 0; i < count; ++i) {
      check_canceled();
      const std::optional<Address> entry = ibo32(addr);
      if (!entry) {
        log("Failed to read Mingw pseudo-relocation symbol RVA at: " + str(addr));
        return false;
      }
      entries.insert(*entry);
      addr = add(addr, kNewEntryHeaderSize);
    }
    const std::optional<Address> ext_start = allocate_block(static_cast<std::int32_t>(entries.size()) * pointer_size_);
    if (!ext_start) {
      log("Failed to allocate EXTERNAL block for MinGW relocation processing");
      return false;
    }
    next_ext_ = *ext_start;

    int applied = 0, failed = 0, unsupported = 0;
    const program::AddressSpace* space = p_.addresses().default_space();
    addr = begin;
    for (std::int32_t i = 0; i < count; ++i) {
      check_canceled();
      const std::optional<Address> entry = ibo32(addr);
      addr = add(addr, 4);  // the target
      const std::optional<Address> target = ibo32(addr);
      if (!target) {
        log("Failed to read Mingw pseudo-relocation target RVA at: " + str(addr));
        return false;
      }
      addr = add(addr, 4);  // the flags, taken as the bit length
      std::optional<std::string> symbol;
      int status = kAppliedOther, length = 0;
      try {
        const int bits = static_cast<int>(read_value(addr, 4, "int") & 0xff);
        // The first item's entry was read in the first loop; a target written since over a
        // later item's could leave none (null, a NullPointerException in Java).
        if (!entry) throw JavaError("java.lang.NullPointerException", "the import table entry");
        const IatEntry* ext = allocate_iat_entry(*entry);
        if (ext == nullptr) throw Caught(std::nullopt);  // UnsupportedOperationException()
        symbol = ext->original_name ? *ext->original_name : ext->name;
        // The entry's value now, its EXTERNAL address: the offset from the entry to it.
        const std::uint64_t value = read_value(*entry, pointer_size_, pointer_size_ == 8 ? "long" : "int");
        if (space->bits < 64 && value > space->max_offset()) out_of_bounds("Offset must be between 0x0 and 0x" + hex(space->max_offset()) + ", got 0x" + hex(value) + " instead!");
        const Address pointer_value{space, value};
        const std::int64_t offset = subtract(pointer_value, *entry);
        std::int64_t addend = 0;
        status = kAppliedOther;
        length = bits / 8;
        const int size = bits / 8;
        if (bits == 8 || bits == 16 || bits == 32 || bits == 64) {
          const std::uint64_t old = read_value(*target, size, bits == 8 ? "byte" : bits == 16 ? "short" : bits == 32 ? "int" : "long");
          addend = mingw::v2_addend(bits, pointer_size_, old, entry->offset);
          write_value(*target, *mingw::relocated_value(bits, old, offset), size);
          ++applied;
        } else {
          status = kUnsupported;
          length = 0;
          ++unsupported;
        }
        if (addend != 0) {
          warn_external_offset(*target, pointer_value, symbol, addend);
          // Assumed a pointer outside an executable block.
          if ((p_.block_at(*target)->flags & program::MemoryBlock::Execute) == 0) apply_component_offset_pointer(*target, addend);
        }
      } catch (const Caught& e) {
        mark_as_error(*target, symbol, e.text);
        status = kFailure;
        length = 0;
        ++failed;
      }
      edit([&]() -> Result<void> { return ed_.add_relocation(*target, status, 0, std::nullopt, length, symbol); });
      addr = add(addr, 4);  // the next item
    }
    if (failed != 0 || unsupported != 0) {
      log("MinGW pseudo-relocations - applied:" + std::to_string(applied) + " failed:" + std::to_string(failed) + " unsupported:" + std::to_string(unsupported));
    }
    // pseudoRelocItemV2, packed: sym (an IBO32), target (a DWORD, which may be offcut) and flags.
    const std::int64_t item = define_struct("pseudoRelocItemV2", {{"ImageBaseOffset32", "sym"}, {"dword", "target"}, {"dword", "flags"}});
    if (create_data(begin, edit::TypeSpec::array(edit::TypeSpec::stored(item), count), edit::ClearData::All)) {
      log("Failed to markup Mingw pseudo-relocation List at: " + str(begin));
    }
    return true;
  }

  /// relocateV1: ld's v1 list, 8 bytes an item, an addend and the target's image base offset.
  bool relocate_v1(Address payload, std::int32_t count) {
    if (array_or_structure_at(payload)) return false;  // silent: done before
    Address addr = payload;
    int applied = 0, failed = 0;
    for (std::int32_t i = 0; i < count; ++i) {
      check_canceled();
      int status = kAppliedOther, length = 4;
      std::int32_t addend = 0;
      try {
        addend = static_cast<std::int32_t>(read_value(addr, 4, "int"));
      } catch (const Caught&) {
        log("Failed to read Mingw pseudo-relocation offset at: " + str(addr));
        return false;
      }
      addr = add(addr, 4);
      const std::optional<Address> target = ibo32(addr);
      if (!target) {
        log("Failed to read Mingw pseudo-relocation target RVA at: " + str(addr));
        return false;
      }
      // Any Exception is the item's failure.
      try {
        const auto old = static_cast<std::uint32_t>(read_value(*target, 4, "int"));
        write_value(*target, old + static_cast<std::uint32_t>(addend), 4);
        ++applied;
      } catch (const Caught& e) {
        mark_as_error(*target, e.text);
        status = kFailure;
        length = 0;
        ++failed;
      } catch (const JavaError& e) {
        mark_as_error(*target, std::string(e.what()));
        status = kFailure;
        length = 0;
        ++failed;
      }
      edit([&]() -> Result<void> { return ed_.add_relocation(*target, status, 0, std::nullopt, length, std::nullopt); });
      addr = add(addr, 4);
    }
    if (failed != 0) log("MinGW pseudo-relocations - applied:" + std::to_string(applied) + " failed:" + std::to_string(failed));
    // pseudoRelocItemV1, packed: addend and target (which may be offcut). A failure goes only to
    // the console.
    const std::int64_t item = define_struct("pseudoRelocItemV1", {{"dword", "addend"}, {"dword", "target"}});
    (void)create_data(payload, edit::TypeSpec::array(edit::TypeSpec::stored(item), count), edit::ClearData::All);
    return true;
  }

  /// applyPseudoRelocHeader: pseudoRelocListHeader, packed, of three DWORDs.
  void apply_header(Address at) {
    const std::int64_t header = define_struct("pseudoRelocListHeader", {{"dword", "zero1"}, {"dword", "zero2"}, {"dword", "version"}});
    if (create_data(at, edit::TypeSpec::stored(header), edit::ClearData::All)) log("Failed to markup Mingw pseudo-relocation List header at: " + str(at));
  }

  /// ExternalIATSymbolMap.allocateIATEntry: the entry's external, if it's an import, given the
  /// next place in the EXTERNAL block (once for each entry). The entry is cleared and made a
  /// pointer there, with a relocation record; the place gets a thunk to the external's function,
  /// or else a plate comment and a label of the external's (original) name.
  const IatEntry* allocate_iat_entry(Address entry) {
    if (const auto it = iat_.find(entry); it != iat_.end()) return &it->second;
    // getPrimaryReferenceFrom(entry, 0): none is a NullPointerException.
    const program::Reference* ref = nullptr;
    if (const auto it = model_.references().from().find(entry); it != model_.references().from().end()) {
      for (const program::Reference& r : it->second) {
        if (r.op == 0 && r.primary) ref = &r;
      }
    }
    if (ref == nullptr) throw JavaError("java.lang.NullPointerException", "no reference from " + str(entry));
    if (ref->to.space->type != program::SpaceType::External) return nullptr;
    // SymbolTable.getSymbol(ref): an external reference's is the primary symbol where it goes.
    const program::SymbolTable& symbols = model_.symbols();
    const program::Symbol* ext = model_.primary_symbol(ref->to);
    if (ext == nullptr) return nullptr;
    // getExternalLocation: an external label's or function's.
    if (ext->type != symbols.label_type && ext->type != symbols.function_type) return nullptr;
    const std::int64_t ext_id = ext->id;
    const bool is_function = ext->type == symbols.function_type;
    const std::string ext_name = symbols.name(*ext), ext_path = symbols.path(*ext);
    const std::optional<std::string> original = ext->ext_original_name;
    const Address place = next_ext_;

    // The entry: cleared (its reference to the external goes too), then the place's address in
    // it, as a pointer.
    must(edit([&]() -> Result<void> { return ed_.clear_code_units(entry, entry, false, model_); }));
    write_value(entry, place.offset, pointer_size_);
    edit::TypeSpec pointer;  // PointerDataType.dataType
    pointer.kind = edit::TypeSpec::Kind::Pointer;
    if (const auto refused = edit([&]() -> Result<void> { return ed_.create_data(entry, pointer, model_); })) throw Caught(*refused);
    edit([&]() -> Result<void> { return ed_.add_relocation(entry, kAppliedOther, 0, std::nullopt, pointer_size_, ext_name); });

    // Whatever fails here goes only to the console ("Failed to create EXTERNAL block symbol at").
    if (is_function) {
      // createFunction(null, place, {place}, DEFAULT), then setThunkedFunction.
      std::optional<std::int64_t> id;
      const auto refused = edit([&]() -> Result<void> {
        auto made = ed_.create_function(place, {{place, place}}, "", 0, ed_.default_source());
        if (!made) return std::unexpected(made.error());
        id = *made;
        return {};
      });
      if (!refused) edit([&]() -> Result<void> { return ed_.set_thunked_function(*id, ext_id); });
    } else {
      // Java's TODO: how to keep what ties it to the external's library.
      edit([&]() -> Result<void> { return ed_.set_comment(place, edit::CommentKind::Plate, "External Location: " + ext_path); });
      const std::string name = original ? *original : ext_name;
      try {
        create_primary_label(place, name);
      } catch (const JavaError&) {
        // AssertException, caught with the rest.
      }
      if (original) {
        // new DemanglerCmd(place, name).applyTo(program), what it says ignored. A demangled
        // external's original name is set only by a demangler, which runs long after this does
        // on an import: this is a later run's.
        auto demangled = demangle_at(m_, place, name);
        if (!demangled) throw EditFailure(demangled.error());
      }
    }
    const IatEntry& made = iat_[entry] = IatEntry{place, original, ext_name};
    next_ext_ = add(next_ext_, pointer_size_);
    return &made;
  }

  /// allocateBlock: an uninitialized EXTERNAL block of `size` bytes where allocate_block's place
  /// is. None for what Java catches as any Exception: no place, or a block that can't be made.
  std::optional<Address> allocate_block(std::int32_t size) {
    const program::AddressSpace* space = p_.addresses().default_space();
    std::vector<std::pair<std::uint64_t, std::uint64_t>> ranges;
    for (const program::MemoryBlock& b : p_.blocks()) {
      if (b.start.space == space) ranges.emplace_back(b.start.offset, b.end().offset);
    }
    std::ranges::sort(ranges);
    const std::optional<std::uint64_t> start = mingw::external_block_start(ranges, size);
    if (!start || *start > space->max_offset() || size <= 0) return std::nullopt;  // MemoryAccessException; a size of 0 or less the block's own refusal
    const Address at{space, *start};
    if (edit([&]() -> Result<void> { return ed_.create_block(kExternalBlock, at, static_cast<std::uint64_t>(size), std::nullopt); })) return std::nullopt;
    return at;
  }

  /// ElfRelocationHandler.warnExternalOffsetRelocation: a Warning bookmark where the symbol's in
  /// the EXTERNAL block (and an error or a warning to the console, by whether the block executes).
  void warn_external_offset(Address at, Address symbol_address, const std::optional<std::string>& symbol, std::int64_t adjustment) {
    if (adjustment == 0) return;
    const program::MemoryBlock* holder = p_.block_at(symbol_address);
    if (holder == nullptr || holder->name != kExternalBlock) return;  // isExternalBlockAddress
    if (p_.block_at(at) == nullptr) return;
    const std::string name = symbol && !symbol->empty() ? *symbol : std::string(kNoName);
    edit([&]() -> Result<void> {
      return ed_.set_bookmark(at, "Warning", "EXTERNAL Relocation", "EXTERNAL Data ELF Relocation with offset: External Location = " + name + mingw::adjustment_text(adjustment));
    });
  }

  /// ElfRelocationHandler.applyComponentOffsetPointer: outside an executable block, a
  /// PointerTypedef of the default pointer with the component offset, auto-named
  /// ("pointer __((offset(0x8)))"), made data if nothing but undefined data's in the way (a
  /// failure goes only to the console). The typedef's resolved first: Java resolves it only once
  /// the data's being made, so where it can't be, the typedef stays here and not there.
  void apply_component_offset_pointer(Address at, std::int64_t offset) {
    const program::MemoryBlock* block = p_.block_at(at);
    if (block == nullptr || (block->flags & program::MemoryBlock::Execute) != 0) return;
    edit::TypeDefinition def;
    def.what = edit::DefinedType::What::Typedef;
    def.name = "pointer __((offset(" + std::string(offset < 0 ? "-" : "") + mingw::adjustment_text(offset).substr(1) + ")))";
    edit::TypeSpec pointer;
    pointer.kind = edit::TypeSpec::Kind::Pointer;
    def.target = pointer;
    def.auto_named = true;
    def.component_offset = offset;
    std::int64_t id = 0;
    must(edit([&]() -> Result<void> {
      auto made = ed_.define_type(def);
      if (!made) return std::unexpected(made.error());
      id = *made;
      return {};
    }));
    (void)create_data(at, edit::TypeSpec::stored(id), edit::ClearData::Undefined);
  }

  /// markAsError, with a symbol: to the log and an Error bookmark.
  void mark_as_error(Address at, const std::optional<std::string>& symbol, const std::optional<std::string>& message) {
    const std::string name = symbol && !symbol->empty() ? *symbol : "<noname>";
    const std::string msg = message.value_or("null");
    log("MinGW Relocation Error: at " + str(at) + ", Symbol = " + name + ": " + msg);
    edit([&]() -> Result<void> { return ed_.set_bookmark(at, "Error", "MinGW Relocation", "MinGW Relocation Error: Symbol = " + name + ": " + msg); });
  }

  /// markAsError, without one.
  void mark_as_error(Address at, const std::optional<std::string>& message) {
    const std::string msg = message.value_or("null");
    log("MinGW Relocation Error: at " + str(at) + ": " + msg);
    edit([&]() -> Result<void> { return ed_.set_bookmark(at, "Error", "MinGW Relocation", "MinGW Relocation Error: " + msg); });
  }

  /// processRelocations' cleanup of duplicate external imports: each external that isn't a
  /// demangled one, that nothing refers to, and whose name only one global symbol has, that
  /// symbol in the EXTERNAL block, is deleted (getExternalSymbols' order: by address).
  void remove_unreferenced_externals() {
    const program::SymbolTable& symbols = model_.symbols();
    std::vector<std::int64_t> externals;
    for (const auto& [a, list] : model_.symbols_by_address()) {
      if (a.space == nullptr || a.space->type != program::SpaceType::External) continue;
      for (const program::Symbol* s : list) {
        if (s->type == symbols.label_type || s->type == symbols.function_type) externals.push_back(s->id);
      }
    }
    for (const std::int64_t id : externals) {
      check_canceled();
      const program::Symbol* ext = symbols.find(id);
      if (ext == nullptr || ext->ext_original_name) continue;  // demangled
      if (model_.references().levels().contains(ext->address)) continue;  // referred to
      const std::string name = symbols.name(*ext);
      // getGlobalSymbols(name): every kind of symbol in the global namespace.
      const program::Symbol* only = nullptr;
      int count = 0;
      for (const program::Symbol& s : symbols.all()) {
        if (s.parent == 0 && s.stored_name == name) {
          only = &s;
          ++count;
        }
      }
      if (count != 1 || !only->address.valid()) continue;
      const program::MemoryBlock* block = p_.block_at(only->address);
      if (block == nullptr || block->name != kExternalBlock) continue;
      // Symbol.delete: an external function leaves its label behind.
      const bool function = ext->type == symbols.function_type;
      const Address at = ext->address;
      must(edit([&]() -> Result<void> {
        if (function) {
          auto r = ed_.remove_function(at);
          if (!r) return std::unexpected(r.error());
          return {};
        }
        auto r = ed_.remove_symbol(id);
        if (!r) return std::unexpected(r.error());
        return {};
      }));
    }
  }

  // --- helpers ----------------------------------------------------------------------------

  /// A structure with packing on, of built-ins in order, resolved (StructureDataType(name, 0) in
  /// the root category). It's resolved in a step before the data's made, so that the data refers
  /// to what its IBO32s point at (CodeManager.addDataReferences); Java resolves it only once the
  /// data's being made, so where it can't be (an instruction in the way), it stays here and not
  /// there.
  std::int64_t define_struct(const std::string& name, const std::vector<std::pair<const char*, const char*>>& members) {
    edit::TypeDefinition def;
    def.what = edit::DefinedType::What::Structure;
    def.name = name;
    def.packing = 0;  // setPackingEnabled(true)
    for (const auto& [type, field] : members) {
      auto builtin = ed_.builtin_type(type);
      if (!builtin) throw EditFailure(builtin.error());
      edit::TypeMember m;
      m.type = *builtin;
      m.name = field;
      def.members.push_back(std::move(m));
    }
    std::int64_t id = 0;
    must(edit([&]() -> Result<void> {
      auto made = ed_.define_type(def);
      if (!made) return std::unexpected(made.error());
      id = *made;
      return {};
    }));
    return id;
  }

  /// DataUtilities.createData(program, at, type, -1, false, clear): the CodeUnitInsertionException's
  /// message where it can't be made.
  std::optional<std::string> create_data(Address at, const edit::TypeSpec& type, edit::ClearData clear) {
    return edit([&]() -> Result<void> { return ed_.apply_data(at, type, model_, clear); });
  }

  /// Listing.getDefinedDataAt: data starting there that's an array or a structure, under typedefs.
  bool array_or_structure_at(Address at) const {
    const auto it = model_.defined_data().find(at);
    if (it == model_.defined_data().end()) return false;
    const std::int64_t base = model_.types().typedef_base(it->second.type);
    const program::TypeKind kind = program::type_kind(base);
    if (kind == program::TypeKind::Array) return true;
    if (kind != program::TypeKind::Composite) return false;
    const program::DataTypeRecord* r = model_.types().find(base);
    return r != nullptr && !r->is_union;
  }

  /// IBO32DataType's value: the image base and the unsigned dword there, wrapping in the image
  /// base's space; none for 0 (not a pointer) or bytes that can't be read.
  std::optional<Address> ibo32(Address at) const {
    const std::vector<std::uint8_t> b = model_.bytes(at, 4);
    if (b.size() != 4) return std::nullopt;
    const std::uint64_t value = std::uint64_t{b[0]} | std::uint64_t{b[1]} << 8 | std::uint64_t{b[2]} << 16 | std::uint64_t{b[3]} << 24;
    if (value == 0) return std::nullopt;
    const Address base = p_.image_base();
    return Address{base.space, (base.offset + value) & base.space->max_offset()};
  }

  /// Memory.getByte, getShort, getInt or getLong (little-endian, as x86 is): a MemoryAccessException
  /// where they can't all be read.
  std::uint64_t read_value(Address at, int size, std::string_view what) const {
    const std::vector<std::uint8_t> b = model_.bytes(at, size);
    if (static_cast<int>(b.size()) != size) {
      if (size == 1) {
        const program::MemoryBlock* block = p_.block_at(at);
        if (block == nullptr) throw Caught("Address " + str_with_space(at) + " does not exist in memory");
        throw Caught(std::string("Attempted to read from uninitialized block"));
      }
      throw Caught("Could not get " + std::string(what) + " at " + str_with_space(at));
    }
    std::uint64_t v = 0;
    for (int i = size - 1; i >= 0; --i) v = (v << 8) | b[static_cast<std::size_t>(i)];
    return v;
  }

  /// Memory.setByte, setShort, setInt or setLong: the editor's refusal is the
  /// MemoryAccessException.
  void write_value(Address at, std::uint64_t value, int size) {
    std::vector<std::byte> bytes(static_cast<std::size_t>(size));
    for (int i = 0; i < size; ++i) bytes[static_cast<std::size_t>(i)] = static_cast<std::byte>((value >> (8 * i)) & 0xff);
    if (const auto refused = edit([&]() -> Result<void> { return ed_.write_bytes(at, bytes, model_); })) throw Caught(*refused);
  }

  /// One step of the analyzer's: the message of what Java throws as a checked exception (the
  /// editor's refusals); a database failure ends the run.
  std::optional<std::string> edit(const std::function<Result<void>()>& body) {
    std::optional<Error> refused;
    auto r = m_.step(std::string(kName), [&]() -> Result<void> {
      auto done = body();
      if (!done && done.error().code != Errc::Io && done.error().code != Errc::Internal) refused = done.error();
      return done;
    });
    if (refused) return refused->message;
    if (!r) throw EditFailure(r.error());
    return std::nullopt;
  }

  /// An edit that only a database failure stops.
  static void must(const std::optional<std::string>& refused) {
    if (refused) throw EditFailure(Error{Errc::Internal, *refused});
  }

  void check_canceled() {
    if (m_.monitor().canceled()) throw Canceled();
  }

  /// MessageLog.appendMsg(message), with no originator.
  void log(std::string message) { m_.log(std::move(message)); }

  static std::string hex(std::uint64_t v) {
    char buffer[24];
    std::snprintf(buffer, sizeof buffer, "%llx", static_cast<unsigned long long>(v));
    return buffer;
  }

  Manager& m_;
  edit::Editor& ed_;
  listing::ListingModel& model_;
  const program::Program& p_;
  Address start_, end_;
  bool labels_found_ = false;
  int pointer_size_ = 4;
  Address next_ext_;
  std::map<Address, IatEntry> iat_;  // ExternalIATSymbolMap
};

class MingwRelocationAnalyzer final : public Analyzer {
 public:
  MingwRelocationAnalyzer()
      : Analyzer(std::string(kName), "Identify, markup and apply MinGW pseudo-relocations (must be done immediately after import).", AnalyzerType::Byte) {
    // Right before any other analyzer, straight after import.
    set_priority(priority::kFormat - 5);  // FORMAT_ANALYSIS.before().before().before().before().before()
    set_default_enabled(true);
  }

  /// isSupportedProgram. Java also wants exclusive access, as the relocation table can't be
  /// merged, and logs that it's disabled where it hasn't run; a Geryon program is never shared.
  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return supported(p); }

  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet&) override {
    if (already_processed(manager.program())) return true;
    Handler handler(manager);
    try {
      try {
        handler.find_list();
        const bool success = handler.process();
        mark(manager, std::string(success ? "Applied" : "Failed") + (handler.labels_found() ? " using labels" : ""));
      } catch (const InvalidData& e) {
        mark(manager, "Unsupported");
        manager.log(std::string(kName) + ": " + e.what());
        return false;
      }
    } catch (const EditFailure& e) {
      return std::unexpected(e.error);
    } catch (const JavaError& e) {
      return fail(Errc::InvalidArgument, e.type + ": " + e.what());
    } catch (const Canceled&) {
      return false;
    }
    return true;
  }

 private:
  /// alreadyProcessed: the program information's entry for it, not blank.
  static bool already_processed(const program::Program& p) {
    const std::string status = p.option("Program Information", kName).value_or("");
    return std::ranges::any_of(status, [](char c) { return c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\f' && c != '\v'; });
  }

  /// markAsProcessed and markAsNotFound: a string in the program information.
  static void mark(Manager& manager, const std::string& text) {
    const auto type = compat::Profile::lookup(manager.program().profile().option_types, "STRING_TYPE");
    if (!type) throw EditFailure(Error{Errc::Unsupported, "the profile has no option types"});
    if (auto r = manager.step(std::string(kName), [&]() -> Result<void> { return manager.editor().set_option("Program Information", kName, *type, text); }); !r) {
      throw EditFailure(r.error());
    }
  }
};

}  // namespace

void add_mingw_relocation_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<MingwRelocationAnalyzer>()); }

}  // namespace geryon::analysis
