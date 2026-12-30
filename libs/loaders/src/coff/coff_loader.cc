// CoffLoader and MSCoffLoader: the load specs the .opinion files give a COFF file, the
// option to link sections at 0, and the program built from its sections, symbols and relocations
// with the processors' CoffRelocationHandlers.

#include <algorithm>
#include <map>
#include <tuple>

#include "../items.hh"
#include "../java_hash.hh"
#include "../registry.hh"
#include "../types.hh"
#include "geryon/formats/coff/coff_header.hh"
#include "geryon/loaders/loader.hh"

namespace geryon::loaders {

namespace coff = formats::coff;

namespace {

using changeset::Value;
using coff::FileHeader;
using coff::Relocation;
using coff::SectionHeader;
using coff::Symbol;
using detail::StructType;

constexpr std::string_view kCoffName = "Common Object File Format (COFF)";
constexpr std::string_view kMsCoffName = "MS Common Object File Format (COFF)";
constexpr std::string_view kFakeLinkOption = "Attempt to link sections located at 0x0";
constexpr std::int32_t kEmptyStartOffset = 0x2000;  // where sections all at 0 go, past the scalar operand analyzer's low range
constexpr std::int32_t kDefaultAlignment = 0x100;   // each group of same-named sections at 0
constexpr std::int32_t kAlignMask = 0x00f00000;     // SectionHeader.IMAGE_SCN_ALIGN_MASK

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}
/// Integer.toHexString.
std::string int_hex(std::int32_t v) { return hex(static_cast<std::uint32_t>(v)); }
/// %x of a Short.
std::string short_hex(std::int16_t v) { return hex(static_cast<std::uint16_t>(v)); }

std::int32_t wrap_add(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)); }
std::int32_t wrap_sub(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) - static_cast<std::uint32_t>(b)); }
std::int32_t wrap_mul(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) * static_cast<std::uint32_t>(b)); }

int flags_of(bool r, bool w, bool x) { return (r ? detail::kRead : 0) | (w ? detail::kWrite : 0) | (x ? detail::kExecute : 0); }

/// isVisualStudio: a section only Visual Studio's tools make, the linker's options or its debug
/// symbols.
bool visual_studio(const FileHeader& h) {
  return std::ranges::any_of(h.sections, [](const SectionHeader& s) { return s.name.starts_with(".drectve") || s.name.starts_with(".debug$S"); });
}
/// isCLI.
bool cli(const FileHeader& h) {
  return std::ranges::any_of(h.sections, [](const SectionHeader& s) { return s.name.starts_with(".cormeta"); });
}

/// AddressOutOfBoundsException and the like, where Java's would throw a RuntimeException.
class OutOfBounds : public IoError {
 public:
  using IoError::IoError;
};

/// An address as the loader holds one: the space it's in (an overlay's own name), its physical
/// space, and the byte offset.
struct At {
  std::string space;
  std::uint64_t offset = 0;
  const program::AddressSpace* base = nullptr;

  [[nodiscard]] std::string text() const { return space + ":" + hex(offset); }
  [[nodiscard]] bool overlay() const { return space != base->name; }
  [[nodiscard]] AddressValue value() const { return {space, offset}; }
  /// Address.toString.
  [[nodiscard]] std::string shown() const {
    const int digits = std::min(8, (base->bits + 3) / 4);
    char buf[32];
    std::snprintf(buf, sizeof buf, "%0*llx", digits, static_cast<unsigned long long>(offset / base->word_size));
    std::string out = buf;
    if (base->word_size > 1 && offset % base->word_size != 0) out += "." + std::to_string(offset % base->word_size);
    if (overlay() || base->show_name) out = space + (overlay() ? "::" : ":") + out;
    return out;
  }
  friend bool operator==(const At& a, const At& b) { return a.space == b.space && a.offset == b.offset; }
};

/// AbstractAddressSpace.makeValidOffset: what an offset becomes in the space, a sign-extended one
/// put back; OutOfBounds for what doesn't fit.
std::uint64_t valid_offset(const program::AddressSpace& s, std::int64_t offset) {
  const std::uint64_t max = s.max_offset();
  if (s.bits >= 64 || max == ~std::uint64_t{0}) return static_cast<std::uint64_t>(offset);
  if (offset >= 0 && static_cast<std::uint64_t>(offset) <= max) return static_cast<std::uint64_t>(offset);
  if (offset < 0 && static_cast<std::uint64_t>(-(offset + 1)) <= max) return static_cast<std::uint64_t>(offset) + max + 1;
  throw OutOfBounds("Offset must be between 0x0 and 0x" + hex(max) + ", got 0x" + hex(static_cast<std::uint64_t>(offset)) + " instead!");
}

/// getMaxAddress().getAddressableWordOffset(): -1 for a 64-bit space, as Java's long holds it.
std::int64_t max_word(const program::AddressSpace& s) { return static_cast<std::int64_t>(s.max_offset() / s.word_size); }

/// getPointerSizeAligned.
int pointer_size_aligned(const program::AddressSpace& s) {
  const int size = s.pointer_size();
  for (const int aligned : {8, 16, 32, 64}) {
    if (size <= aligned) return aligned;
  }
  return size;
}

// What CoffRelocationHandler.relocate throws.
struct MemoryError {};  ///< MemoryAccessException
struct RelocationError {
  std::string message;
};

enum class Status { Skipped, Applied, Unsupported, Failure };
struct Outcome {
  Status status = Status::Failure;
  int length = 0;
};

/// The processor's handler (CoffRelocationHandlerFactory.getHandler).
enum class Handler { None, X86_32, X86_64, Arm, Aarch64, PowerPc };

/// A memory block made, as findFreeAddress looks over them.
struct Made {
  At start;
  std::uint64_t length = 0;
};

/// Builds the program from a CoffFileHeader, as CoffLoader.load does.
class Builder {
 public:
  Builder(FileHeader& header, const ByteProvider& provider, ProgramSink& sink, const Language& language, MessageLog& log, bool microsoft, bool fake_link,
          std::uint64_t image_base)
      : h_(header), provider_(provider), sink_(sink), language_(language), log_(log), microsoft_(microsoft), fake_link_(fake_link),
        code_(&language.default_space()), image_base_(image_base) {
    const std::string& data = language.processor_spec().data_space;
    data_ = code_;
    if (!data.empty()) {
      if (const program::AddressSpace* s = language.addresses().find(data)) data_ = s;
    }
  }

  void load() {
    sink_.attach("file", Attachment{provider_.owner(), provider_.bytes()});
    apply("file_bytes", {{"name", Value::text(provider_.name())},
                         {"attachment", Value::text("file")},
                         {"offset", Value::integer(0)},
                         {"size", Value::integer(static_cast<std::int64_t>(provider_.length()))}});
    process_section_headers();
    process_symbols();
    process_entry_point();
    process_relocations();
    markup_headers();
  }

 private:
  void log(const std::string& m) { log_.append(m); }
  std::optional<Value> apply(std::string op, Value::Object fields) {
    auto made = sink_.apply(detail::item(std::move(op), std::move(fields)));
    if (!made) return std::nullopt;
    return *made;
  }
  Result<Value> try_apply(std::string op, Value::Object fields) { return sink_.apply(detail::item(std::move(op), std::move(fields))); }

  [[nodiscard]] At in(const program::AddressSpace& space, std::uint64_t offset) const { return {space.name, offset, &space}; }
  /// An address the sink gave back, in a space of the language or an overlay of `base`.
  [[nodiscard]] At parse(const std::string& text, const program::AddressSpace& base) const {
    const std::size_t colon = text.find(':');
    return {text.substr(0, colon), std::stoull(text.substr(colon + 1), nullptr, 16), &base};
  }

  // --- addresses ----------------------------------------------------------------------------------

  /// CoffSectionHeader.getAddress(language, offset, section): the data space for data (or with no
  /// section), else the code space, the other where the offset is past its end; scaled by the code
  /// space's unit unless the section is explicitly byte aligned.
  [[nodiscard]] At address_of(std::int64_t offset, const SectionHeader* section) const {
    const bool data = section == nullptr || section->data();
    const program::AddressSpace* space = data ? data_ : code_;
    if (offset > max_word(*space)) space = data ? code_ : data_;
    const std::int64_t unit = section == nullptr || !section->explicitly_byte_aligned() ? code_->word_size : 1;
    return in(*space, valid_offset(*space, static_cast<std::int64_t>(static_cast<std::uint64_t>(offset) * static_cast<std::uint64_t>(unit))));
  }
  /// CoffSectionHeader.getAddress(language, offset, space).
  [[nodiscard]] At address_in(std::int64_t offset, const program::AddressSpace& space) const {
    return in(space, valid_offset(space, static_cast<std::int64_t>(static_cast<std::uint64_t>(offset) * code_->word_size)));
  }
  /// getSize(language): the size in bytes.
  [[nodiscard]] std::int32_t size_of(const SectionHeader& s) const {
    if (s.explicitly_byte_aligned()) return s.size;
    return wrap_mul(s.size, static_cast<std::int32_t>(address_of(s.paddr, &s).base->word_size));
  }
  /// Address.add, past the space an OutOfBounds.
  [[nodiscard]] At add(const At& a, std::int64_t n) const {
    if (auto r = add_checked(a, n)) return *r;
    throw OutOfBounds(add_failure_);
  }
  /// addNoWrap and subtractNoWrap, with the message AddressOverflowException would carry.
  [[nodiscard]] std::optional<At> add_checked(const At& a, std::int64_t n) const {
    if (n == 0) return a;
    const std::uint64_t max = a.base->max_offset();
    const std::uint64_t space_size = a.base->bits >= 64 || max == ~std::uint64_t{0} ? 0 : max + 1;
    const auto magnitude = [](std::int64_t v) { return v < 0 ? static_cast<std::uint64_t>(0) - static_cast<std::uint64_t>(v) : static_cast<std::uint64_t>(v); };
    if (n < 0 && n != INT64_MIN) {
      const std::uint64_t d = magnitude(n);
      if (space_size != 0 && d > space_size) return fail_add("Address Overflow in subtract: " + a.shown() + " - 0x" + hex(d));
      if (a.offset < d) return fail_add("Address Overflow in subtract: " + a.shown() + " - 0x" + hex(d));
      return At{a.space, a.offset - d, a.base};
    }
    if (n == INT64_MIN) return fail_add("Address Overflow in subtract: " + a.shown() + " - 0x" + hex(static_cast<std::uint64_t>(n)));
    const auto d = static_cast<std::uint64_t>(n);
    if (space_size != 0 && d > space_size) return fail_add("Address Overflow in add: " + a.shown() + " + 0x" + hex(d));
    const std::uint64_t result = a.offset + d;
    if (result > max || result < a.offset) return fail_add("Address Overflow in add: " + a.shown() + " 0x" + hex(d));
    return At{a.space, result, a.base};
  }
  std::optional<At> fail_add(std::string message) const {
    add_failure_ = std::move(message);
    return std::nullopt;
  }
  /// Address.subtract(Address): the distance, for addresses over the same physical space.
  [[nodiscard]] static std::int64_t subtract(const At& a, const At& b) {
    if (a.base != b.base) throw OutOfBounds("Address are in different spaces " + a.space + " != " + b.space);
    return static_cast<std::int64_t>(a.offset - b.offset);
  }

  // --- sections ------------------------------------------------------------------------------------

  /// getSectionAlignment: MSCoffLoader's from the flags, 1 for CoffLoader.
  [[nodiscard]] std::int32_t alignment(const SectionHeader& s) const {
    if (!microsoft_) return 1;
    const int bits = (s.flags & kAlignMask) >> 20;
    if (bits == 0 || bits >= 0xf) return 1;
    return 1 << (bits - 1);
  }

  /// possiblyRelocateSections: the sections at 0 laid out past the others (or at 0x2000), each
  /// name's group at a multiple of 0x100, each section at its alignment, and their symbols moved
  /// with them.
  void possibly_relocate_sections() {
    std::int32_t total = 0;
    std::map<std::string, std::int32_t> sizes, offsets;  // TreeMaps, by name
    std::optional<std::uint64_t> highest;
    for (const SectionHeader& s : h_.sections) {
      const std::int32_t size = size_of(s);
      if (s.paddr == 0) {
        // The worst-case alignment penalty: the offset isn't known yet.
        const std::int32_t aligned = wrap_sub(wrap_add(size, alignment(s)), 1);
        auto [it, fresh] = sizes.try_emplace(s.name, aligned);
        if (!fresh) it->second = wrap_add(it->second, aligned);
        total = wrap_add(total, aligned);
      } else if (size > 0) {
        const std::uint64_t start = valid_offset(*code_, s.paddr);
        const std::uint64_t end = valid_offset(*code_, wrap_sub(wrap_add(s.paddr, size), 1));
        if (end < start) throw OutOfBounds("Start address must be less than or equal to end address");  // AddressRange.checkValidRange
        highest = std::max(highest.value_or(end), end);
      }
    }
    std::int32_t offset = highest ? static_cast<std::int32_t>(*highest) : kEmptyStartOffset - 1;
    if (static_cast<std::int64_t>(offset) + total > 0x100000000LL) return;
    offset = wrap_add(offset, 1);
    for (const auto& [name, size] : sizes) {
      offset = wrap_add(offset, kDefaultAlignment - 1) / kDefaultAlignment * kDefaultAlignment;
      offsets[name] = offset;
      offset = wrap_add(offset, size);
    }
    int number = 1;
    for (SectionHeader& s : h_.sections) {
      if (s.paddr == 0) {
        const std::int32_t align = alignment(s);
        offset = wrap_sub(wrap_add(offsets[s.name], align), 1) / align * align;
        // relocateSection: the section, and the symbols of it that aren't its section symbol.
        s.paddr = wrap_add(s.paddr, offset);
        for (Symbol& symbol : h_.symbols) {
          if (!symbol.is_section() && symbol.scnum == number) symbol.value = wrap_add(symbol.value, offset);
        }
        offsets[s.name] = wrap_add(offset, size_of(s));
      }
      ++number;
    }
  }

  /// processSectionHeaders: a block for each section with a size and flags (an overlay for one
  /// not allocated), else a label; where each section ended up.
  void process_section_headers() {
    if (fake_link_) possibly_relocate_sections();
    int number = 0;
    for (const SectionHeader& s : h_.sections) {
      ++number;
      const std::int32_t size = size_of(s);
      At address = address_of(s.paddr, &s);
      std::optional<At> block;
      if (size == 0 || s.flags == 0) {
        log("Empty Section, Created Symbol: " + s.name);
        // No block, but the section's address is kept: the block there, if any, gives it.
        block = block_holding(address);
        (void)try_apply("create_label", {{"address", Value::text(address.text())}, {"name", Value::text(s.name)}});
      } else if (!s.allocated()) {
        block = initialized_block(s, number, size, address, true);
        if (block) log("Created Overlay Block: " + s.shown() + " @ " + address.shown());
      } else if (s.uninitialized_data()) {
        // MemoryBlockUtils logs what goes wrong, a negative size too, and makes nothing.
        Result<Value> made = fail(Errc::InvalidArgument, "Block must have a non-zero length");
        if (size > 0) {
          made = try_apply("block_uninitialized", {{"name", Value::text(s.name)},
                                                   {"address", Value::text(address.text())},
                                                   {"length", Value::integer(size)},
                                                   {"flags", Value::integer(flags_of(true, s.writable(), s.executable()))},
                                                   {"comment", Value::text(comment(s, size))}});
        } else {
          log("Failed to create '" + s.name + "' memory block: " + made.error().message);
        }
        if (made && made->as_text() != nullptr) {
          block = parse(*made->as_text(), *address.base);
          made_.push_back({*block, static_cast<std::uint32_t>(size)});
          log("Created Uninitialized Block: " + s.shown() + " @ " + address.shown());
        }
      } else {
        block = initialized_block(s, number, size, address, false);
        if (block) log("Created Initialized Block: " + s.shown() + " @ " + address.shown());
      }
      starts_.push_back(block ? *block : address);
    }
  }

  static std::string comment(const SectionHeader& s, std::int32_t size) {
    return "PhysAddr:0x" + int_hex(s.paddr) + " Size:0x" + int_hex(size) + " Flags:0x" + int_hex(s.flags);
  }

  /// Memory.getBlock: the start of the block holding the address.
  [[nodiscard]] std::optional<At> block_holding(const At& a) const {
    for (const Made& m : made_) {
      if (m.start.space == a.space && a.offset >= m.start.offset && a.offset - m.start.offset < m.length) return m.start;
    }
    return std::nullopt;
  }

  /// createInitializedBlock: from the file, or for a big-endian language with units wider than a
  /// byte, from the bytes each unit reversed. What MemoryBlockUtils throws past the space's end
  /// fails the load; other failures leave no block.
  std::optional<At> initialized_block(const SectionHeader& s, int number, std::int32_t size, const At& address, bool overlay) {
    std::string name = s.name;
    if (overlay) name += "-" + std::to_string(number);
    const auto file_offset = static_cast<std::int64_t>(s.scnptr);
    const auto file_size = static_cast<std::int64_t>(provider_.length());
    const bool processed = code_->word_size > 1 && language_.big_endian();
    if (size <= 0 || (!processed && (file_offset < 0 || file_offset >= file_size || file_offset + size > file_size))) {
      log("Unable to create non-loaded block " + s.shown() + ". No memory block was created.");
      return std::nullopt;
    }
    if (!add_checked(address, size - 1)) throw IoError(add_failure_);  // AddressOverflowException
    Value::Object fields{{"name", Value::text(name)},
                         {"address", Value::text(address.text())},
                         {"length", Value::integer(size)},
                         {"overlay", Value::boolean(overlay)},
                         {"flags", Value::integer(flags_of(true, s.writable(), s.executable()))},
                         {"comment", Value::text(comment(s, size))}};
    std::string op = "block_from_file";
    if (processed) {
      // BigEndianUnitSizeByteSwapperInputStream: each unit's bytes the other way round.
      const std::uint64_t unit = code_->word_size;
      const std::uint64_t units = (static_cast<std::uint64_t>(size) + unit - 1) / unit;
      if (file_offset < 0 || static_cast<std::uint64_t>(file_offset) + units * unit > provider_.length()) throw IoError("Unexpected end of stream");
      auto bytes = std::make_shared<std::vector<std::byte>>(units * unit);
      const auto source = provider_.read(static_cast<std::uint64_t>(file_offset), units * unit);
      for (std::uint64_t u = 0; u < units; ++u) {
        for (std::uint64_t b = 0; b < unit; ++b) (*bytes)[u * unit + b] = source[u * unit + unit - 1 - b];
      }
      const std::string attachment = "section-" + std::to_string(number);
      sink_.attach(attachment, Attachment{bytes, std::span<const std::byte>(bytes->data(), static_cast<std::size_t>(size))});
      fields.emplace_back("attachment", Value::text(attachment));
      fields.emplace_back("offset", Value::integer(0));
      op = "block_from_bytes";
    } else {
      fields.emplace_back("file_bytes", Value::integer(0));
      fields.emplace_back("offset", Value::integer(file_offset));
    }
    auto made = try_apply(op, std::move(fields));
    if (!made || made->as_text() == nullptr) {
      log("Unable to create non-loaded block " + s.shown() + ". No memory block was created.");
      if (!made) log(made.error().message);
      return std::nullopt;
    }
    const At start = parse(*made->as_text(), *address.base);
    made_.push_back({start, static_cast<std::uint32_t>(size)});
    return start;
  }

  // --- symbols -------------------------------------------------------------------------------------

  /// findFreeAddress: past the highest block end (physical, overlays too), pointer aligned, plus
  /// a page.
  [[nodiscard]] std::optional<At> find_free_address() const {
    if (made_.empty()) return std::nullopt;
    // Address.compareTo: spaces first (overlays after the rest), then offsets.
    const auto key = [](const At& a) { return std::make_tuple(a.overlay() ? 1 : 0, a.base->space_id(), a.overlay() ? a.space : std::string(), a.offset); };
    At highest = std::ranges::min(made_, {}, [&](const Made& m) { return key(m.start); }).start;  // Memory.getMinAddress
    for (const Made& m : made_) {
      const At end{m.start.base->name, m.start.offset + m.length - 1, m.start.base};
      if (key(end) > key(highest)) highest = end;
    }
    const std::int64_t aligned = pointer_size_aligned(*code_);
    std::int64_t extra = static_cast<std::int64_t>(highest.offset) % aligned;
    extra = aligned - extra + 0x1000;
    return add(At{highest.base->name, highest.offset, highest.base}, extra);
  }

  /// A label as the loaders make them; false where createLabel throws.
  bool label(const At& at, const std::string& name) {
    return try_apply("create_label", {{"address", Value::text(at.text())}, {"name", Value::text(name)}}).has_value();
  }

  /// processSymbols: undefined symbols at their own pointer-sized slots past the blocks, absolute
  /// ones in the data space, the rest in their sections (their functions as one-byte functions
  /// and entry points); an EXTERNAL block over the undefined ones.
  void process_symbols() {
    const auto free = find_free_address();
    if (!free) {
      log("Serious problem, there is no memory at all for symbols!");
      return;
    }
    At external = *free;
    const At start = external;
    for (std::size_t i = 0; i < h_.symbols.size(); ++i) {
      const Symbol& symbol = h_.symbols[i];
      if (symbol.is_section()) continue;
      try {
        if (symbol.scnum == coff::N_UNDEF) {
          if (!label(external, symbol.name)) throw IoError("createLabel");
          symbols_[i] = {symbol.name, external};
          external = add(external, pointer_size_aligned(*external.base));
        } else if (symbol.scnum < coff::N_DEBUG) {
          log("Strange symbol " + shown(symbol) + " : " + std::to_string(symbol.basic_type()) + " - from section " + std::to_string(symbol.scnum));
        } else if (symbol.scnum != coff::N_DEBUG) {
          At address;
          if (symbol.scnum == coff::N_ABS) {
            // Usually IO or memory registers.
            address = address_in(symbol.unsigned_value(), *data_);
          } else {
            const auto index = static_cast<std::size_t>(symbol.scnum - 1);
            if (index >= h_.sections.size()) throw OutOfBounds("Index " + std::to_string(index) + " out of bounds");
            const SectionHeader& section = h_.sections[index];
            if (index >= starts_.size()) {
              log("Unable to process symbol " + symbol.name + " : " + std::to_string(symbol.basic_type()) + " - could not locate related section.");
              continue;
            }
            address = address_of(symbol.unsigned_value(), &section);
          }
          // .bf, .lf and .ef mean nothing here. (The prefixes the other dummy classes would take
          // are worked out and never used.)
          if (symbol.sclass == coff::C_FCN) continue;
          const auto existing = sink_.primary_symbol(address.value());
          if (!label(address, symbol.name)) throw IoError("createLabel");
          if (existing && symbol.sclass == coff::C_EXT) {
            (void)try_apply("set_primary", {{"address", Value::text(address.text())}, {"name", Value::text(symbol.name)}});
          }
          if (symbol.derived_type(1) == coff::DT_FCN && symbol.sclass != coff::C_STAT) {
            apply("entry_point", {{"address", Value::text(address.text())}});
            // markAsFunction: a one-byte function, unless there's one there.
            if (!sink_.function_at(address.value())) {
              (void)try_apply("function_create", {{"entry", Value::text(address.text())}, {"last", Value::text(address.text())}, {"name", Value::text(symbol.name)}});
            }
          }
          symbols_[i] = {symbol.name, address};
        }
      } catch (const IoError&) {
        log("Unable to create symbol " + symbol.name + " at 0x" + hex(static_cast<std::uint64_t>(symbol.unsigned_value())));
      }
    }
    // createExternalBlock: uninitialized, writable and artificial. (createUndefined lays nothing
    // in it: the block isn't initialized.)
    if (!(start == external)) {
      auto made = try_apply("block_uninitialized", {{"name", Value::text("EXTERNAL")},
                                                    {"address", Value::text(start.text())},
                                                    {"length", Value::integer(static_cast<std::int64_t>(external.offset - start.offset))},
                                                    {"flags", Value::integer(detail::kRead | detail::kWrite | detail::kArtificial)}});
      if (!made || made->as_text() == nullptr) log("Error creating external memory block:  - " + (made ? std::string("not made") : made.error().message));
    }
  }

  /// CoffSymbol.toString.
  static std::string shown(const Symbol& s) {
    return s.name + " Value=0x" + hex(static_cast<std::uint64_t>(s.unsigned_value())) + " " + std::to_string(s.scnum) + " " + std::to_string(s.type) + " " +
           std::to_string(s.sclass);
  }

  /// processEntryPoint: the optional header's entry, an entry point labeled "entry".
  void process_entry_point() {
    if (!h_.aout) return;
    const std::int32_t entry = h_.aout->entry;
    try {
      const At at = address_in(entry, *code_);
      apply("entry_point", {{"address", Value::text(at.text())}});
      if (auto r = try_apply("create_label", {{"address", Value::text(at.text())}, {"name", Value::text("entry")}}); !r) throw IoError(r.error().message);
    } catch (const IoError& e) {
      log("Unable to create entry point symbol at " + int_hex(entry));
      log(std::string("\t") + e.what());
    }
  }

  // --- relocations ---------------------------------------------------------------------------------

  [[nodiscard]] Handler handler() const {
    switch (h_.machine()) {
      case coff::kI386: return Handler::X86_32;
      case coff::kAmd64: return Handler::X86_64;
      case coff::kArm:
      case coff::kArmNt: return Handler::Arm;
      case coff::kArm64: return Handler::Aarch64;
      case coff::kPowerPc: return Handler::PowerPc;
      default: return Handler::None;
    }
  }

  /// The name CoffRelocationContext.getSymbol finds for a relocation, if any.
  [[nodiscard]] const std::pair<std::string, At>* symbol_of(const Relocation& r) const {
    const auto index = h_.symbol_at(r.symndx);
    if (!index) return nullptr;
    const auto it = symbols_.find(*index);
    return it == symbols_.end() ? nullptr : &it->second;
  }
  /// getSymbolAddress: "missing required symbol" without one.
  [[nodiscard]] At symbol_address(const Relocation& r) const {
    const auto* s = symbol_of(r);
    if (s == nullptr) throw RelocationError{"missing required symbol"};
    return s->second;
  }

  /// Memory.getInt and getLong, in the language's byte order.
  [[nodiscard]] std::int64_t get(const At& at, int size) const {
    const auto bytes = sink_.read(at.value(), static_cast<std::size_t>(size));
    if (!bytes) throw MemoryError{};
    std::uint64_t v = 0;
    for (int i = 0; i < size; ++i) {
      const auto b = static_cast<std::uint64_t>((*bytes)[static_cast<std::size_t>(language_.big_endian() ? i : size - 1 - i)]);
      v = (v << 8) | b;
    }
    if (size == 4) return static_cast<std::int32_t>(static_cast<std::uint32_t>(v));
    return static_cast<std::int64_t>(v);
  }
  void set(const At& at, std::uint64_t value, int size) {
    Value::Bytes bytes;
    for (int i = 0; i < size; ++i) {
      const int shift = 8 * (language_.big_endian() ? size - 1 - i : i);
      bytes.push_back(static_cast<std::uint8_t>(value >> shift));
    }
    if (!try_apply("write_bytes", {{"address", Value::text(at.text())}, {"hex", Value::bytes(std::move(bytes))}})) throw MemoryError{};
  }
  void set_int(const At& at, std::int32_t v) { set(at, static_cast<std::uint32_t>(v), 4); }
  void set_long(const At& at, std::int64_t v) { set(at, static_cast<std::uint64_t>(v), 8); }

  [[nodiscard]] At image_base() const { return in(*code_, image_base_); }

  /// X86_32_CoffRelocationHandler.
  Outcome relocate_x86_32(const At& address, const Relocation& r) {
    const auto addend = static_cast<std::int32_t>(get(address, 4));
    switch (r.type) {
      case 0x0006:  // IMAGE_REL_I386_DIR32
        set_int(address, static_cast<std::int32_t>(add(symbol_address(r), addend).offset));
        break;
      case 0x0007:  // IMAGE_REL_I386_DIR32NB
        set_int(address, static_cast<std::int32_t>(subtract(add(symbol_address(r), addend), image_base())));
        break;
      case 0x0014:  // IMAGE_REL_I386_REL32
        set_int(address, wrap_sub(static_cast<std::int32_t>(subtract(add(symbol_address(r), addend), address)), 4));
        break;
      case 0x0000:  // ABSOLUTE
      case 0x000a:  // SECTION
      case 0x000b:  // SECREL
      case 0x000c:  // TOKEN
        return {Status::Skipped, 0};
      default: return {Status::Unsupported, 0};  // DIR16, REL16, SEG12, SECREL7 and the rest
    }
    return {Status::Applied, 4};
  }

  /// X86_64_CoffRelocationHandler.
  Outcome relocate_x86_64(const At& address, const Relocation& r) {
    std::int64_t addend = get(address, 4);
    switch (r.type) {
      case 0x0001:  // IMAGE_REL_AMD64_ADDR64
        addend = get(address, 8);
        set_long(address, static_cast<std::int64_t>(add(symbol_address(r), addend).offset));
        return {Status::Applied, 8};
      case 0x0002:  // ADDR32
        set_int(address, static_cast<std::int32_t>(add(symbol_address(r), addend).offset));
        break;
      case 0x0003:  // ADDR32NB
        set_int(address, static_cast<std::int32_t>(subtract(add(symbol_address(r), addend), image_base())));
        break;
      case 0x0004:  // REL32, and REL32_1 .. REL32_5 a byte further each
      case 0x0005:
      case 0x0006:
      case 0x0007:
      case 0x0008:
      case 0x0009: {
        const std::int32_t distance = r.type - 0x0004;
        const auto value = static_cast<std::int32_t>(subtract(add(symbol_address(r), addend), address));
        set_int(address, wrap_sub(value, distance + 4));
        break;
      }
      case 0x0000:  // ABSOLUTE
      case 0x000a:  // SECTION
      case 0x000b:  // SECREL
      case 0x000d:  // TOKEN
        return {Status::Skipped, 0};
      default: return {Status::Unsupported, 0};  // SECREL7, SREL32, PAIR, SSPAN32 and the rest
    }
    return {Status::Applied, 4};
  }

  /// ARM_CoffRelocationHandler's Immed16 and ThAddr24 encodings.
  static std::int32_t immed16(std::int32_t value) {
    const std::int32_t imm8 = value & 0xff, imm3 = (value >> 8) & 0x7, i = (value >> 11) & 1, sop003 = (value >> 12) & 0xf;
    return (imm3 << 28) | (imm8 << 16) | (i << 10) | sop003;
  }
  static std::int32_t thumb_address24(std::int32_t displacement) {
    std::int32_t j1 = (displacement & (1 << 23)) >> 23, j2 = (displacement & (1 << 22)) >> 22;
    const std::int32_t part2off = (displacement & (0x7ff << 1)) >> 1, offset10 = (displacement & (0x3ff << 12)) >> 12;
    const std::int32_t offset10s = displacement < 0 ? 1 : 0;
    if (displacement >= 0) {
      j1 ^= 1;
      j2 ^= 1;
    }
    return (j1 << (16 + 13)) | (j2 << (16 + 11)) | (part2off << 16) | (offset10s << 10) | offset10;
  }

  /// ARM_CoffRelocationHandler: the symbol's needed by every type.
  Outcome relocate_arm(const At& address, const Relocation& r) {
    auto bytes = static_cast<std::int32_t>(get(address, 4));
    const At symbol = symbol_address(r);
    switch (r.type) {
      case 0x0000: return {Status::Skipped, 0};  // IMAGE_REL_ARM_ABSOLUTE
      case 0x0001:                                 // ADDR32
      case 0x0002:                                 // ADDR32NB
        set_int(address, static_cast<std::int32_t>(symbol.offset));
        break;
      case 0x0011: {  // IMAGE_REL_THUMB_MOV32: the movw/movt pair's immediates or'd in
        const auto value = static_cast<std::int32_t>(symbol.offset);
        const std::int64_t high = immed16(value >> 16), low = immed16(value & 0xffff);
        const std::int64_t pair = get(address, 8) | (high << 32) | low;
        set_long(address, pair);
        return {Status::Applied, 8};
      }
      case 0x0014:    // IMAGE_REL_THUMB_BRANCH24
      case 0x0015: {  // IMAGE_REL_THUMB_BLX23
        const std::int32_t displacement = wrap_sub(static_cast<std::int32_t>(subtract(symbol, address)), 4);
        bytes &= static_cast<std::int32_t>(0xd000f800);
        set_int(address, bytes | thumb_address24(displacement));
        break;
      }
      default: return {Status::Unsupported, 0};
    }
    return {Status::Applied, 4};
  }

  /// AARCH64_CoffRelocationHandler: the symbol's needed by every type.
  Outcome relocate_aarch64(const At& address, const Relocation& r) {
    auto bytes = static_cast<std::int32_t>(get(address, 4));
    const At symbol = symbol_address(r);
    switch (r.type) {
      case 0x0000: return {Status::Skipped, 0};  // IMAGE_REL_ARM64_ABSOLUTE
      case 0x0002:                                 // ADDR32NB
        set_int(address, static_cast<std::int32_t>(symbol.offset));
        break;
      case 0x0003: {  // BRANCH26
        constexpr auto kMask = static_cast<std::int32_t>(0xfc000000);
        bytes &= kMask;
        std::int32_t displacement = static_cast<std::int32_t>(subtract(symbol, address));
        displacement >>= 2;
        displacement &= ~kMask;
        set_int(address, bytes | displacement);
        break;
      }
      case 0x0004: {  // PAGEBASE_REL21
        const std::int64_t base = static_cast<std::int64_t>(address.offset) & ~std::int64_t{0xfff};
        std::int64_t offset = static_cast<std::int64_t>(symbol.offset) - base;
        offset >>= 12;
        const std::int32_t immlo = static_cast<std::int32_t>(offset) & 0x3;
        offset >>= 2;
        const std::int32_t immhi = static_cast<std::int32_t>(offset) & 0x7ffff;
        bytes &= ~((0x3 << 29) | (0x7ffff << 5));
        set_int(address, bytes | (immhi << 5) | static_cast<std::int32_t>(static_cast<std::uint32_t>(immlo) << 29));
        break;
      }
      case 0x0006:    // PAGEOFFSET_12A
      case 0x0007: {  // PAGEOFFSET_12L: scaled by the size its top bits give
        std::int64_t offset = static_cast<std::int64_t>(symbol.offset & 0xfff);
        if (r.type == 0x0007) offset >>= static_cast<std::uint32_t>(bytes) >> 30;
        bytes &= ~(0xfff << 10);
        set_int(address, static_cast<std::int32_t>(bytes | (offset << 10)));
        break;
      }
      case 0x000e:  // ADDR64
        set_long(address, static_cast<std::int64_t>(symbol.offset));
        return {Status::Applied, 8};
      default: return {Status::Unsupported, 0};
    }
    return {Status::Applied, 4};
  }

  /// PowerPC_CoffRelocationHandler: it skips what it ignores, and does nothing else.
  static Outcome relocate_powerpc(const Relocation& r) {
    switch (r.type) {
      case 0x0000:  // IMAGE_REL_PPC_ABSOLUTE
      case 0x000c:  // SECTION
      case 0x000b:  // SECREL
      case 0x0016:  // TOKEN
        return {Status::Skipped, 0};
      default: return {Status::Unsupported, 0};
    }
  }

  /// handleRelocationError: an error bookmark.
  void relocation_error(const At& address, std::int16_t type, const std::string& message) {
    apply("bookmark", {{"address", Value::text(address.text())},
                       {"type", Value::text("Error")},
                       {"category", Value::text("Relocations")},
                       {"comment", Value::text("Failed to apply COFF Relocation type 0x" + short_hex(type) + ": " + message)}});
  }

  /// processRelocations: each section's relocations through the handler, at its block, one after
  /// a failure at the same address skipped; each recorded with its symbol index and name.
  void process_relocations() {
    const Handler kind = handler();
    if (kind == Handler::None) log("No COFF relocation handler for machine type 0x" + short_hex(h_.machine()));
    std::int64_t failures = 0;
    for (std::size_t si = 0; si < h_.sections.size(); ++si) {
      const SectionHeader& s = h_.sections[si];
      if (si >= starts_.size()) {
        if (s.nreloc > 0) {
          failures += s.nreloc;
          log("Unable to process " + std::to_string(s.nreloc) + " relocations for section " + s.name + ". No memory block was created.");
        }
        continue;
      }
      std::optional<At> failed;
      for (const Relocation& r : s.relocations) {
        // Sections are at their physical addresses, relocations at virtual ones; the offset counts
        // bytes.
        const At address = add(starts_[si], wrap_sub(r.vaddr, s.vaddr));
        Outcome outcome;
        if (kind == Handler::None) {
          ++failures;
          relocation_error(address, r.type, "No COFF relocation handler");
        } else if (failed && *failed == address) {
          // Skipped: it likely depends on the one that failed there.
          ++failures;
          outcome.status = Status::Skipped;
        } else {
          try {
            switch (kind) {
              case Handler::X86_32: outcome = relocate_x86_32(address, r); break;
              case Handler::X86_64: outcome = relocate_x86_64(address, r); break;
              case Handler::Arm: outcome = relocate_arm(address, r); break;
              case Handler::Aarch64: outcome = relocate_aarch64(address, r); break;
              case Handler::PowerPc: outcome = relocate_powerpc(r); break;
              case Handler::None: break;
            }
            if (outcome.status == Status::Unsupported || outcome.status == Status::Failure) {
              ++failures;
              failed = address;
              relocation_error(address, r.type, outcome.status == Status::Unsupported ? "unsupported type" : "unknown reason");
            }
          } catch (const MemoryError&) {
            outcome = {};
            ++failures;
            failed = address;
            relocation_error(address, r.type, "error accessing memory");
          } catch (const RelocationError& e) {
            outcome = {};
            ++failures;
            failed = address;
            relocation_error(address, r.type, e.message);
          } catch (const IoError& e) {
            outcome = {};
            ++failures;
            failed = address;
            relocation_error(address, r.type, e.what());
          }
        }
        static constexpr const char* kStatus[] = {"skipped", "applied", "unsupported", "failure"};
        const auto* symbol = symbol_of(r);
        apply("relocation", {{"address", Value::text(address.text())},
                             {"status", Value::text(kStatus[static_cast<int>(outcome.status)])},
                             {"type", Value::integer(r.type)},
                             {"values", Value::list({Value::integer(r.symndx)})},
                             {"length", Value::integer(outcome.length)},
                             {"symbol", Value::text(symbol != nullptr ? symbol->first : "<null>")}});
      }
    }
    if (failures != 0) log("Failed to process a total of " + std::to_string(failures) + " relocations.  See log and error bookmarks for details.");
  }

  // --- the headers ---------------------------------------------------------------------------------

  /// A header's toDataType.
  [[nodiscard]] Value::Object file_header_type() const {
    StructType t("/CoffFileHeader");
    t.add("word", "f_magic").add("word", "f_nscns").add("dword", "f_timdat").add("dword", "f_symptr").add("dword", "f_nsyms").add("word", "f_opthdr").add("word", "f_flags");
    if (h_.ti()) t.add("word", "f_target_id");
    return t.fields();
  }
  [[nodiscard]] static Value::Object aout_type() {
    StructType t("/AoutHeader");
    t.add("word", "magic").add("word", "vstamp");
    for (const char* n : {"tsize", "dsize", "bsize", "entry", "text_start", "data_start"}) t.add("dword", n);
    return t.fields();
  }
  [[nodiscard]] static Value::Object section_type(const SectionHeader& s) {
    using Layout = SectionHeader::Layout;
    static constexpr const char* kNames[] = {"/CoffSectionHeader", "/CoffSectionHeader1", "/CoffSectionHeader2", "/CoffSectionHeader3"};
    StructType t(kNames[static_cast<int>(s.layout)]);
    t.add("char[8]", "s_name");
    for (const char* n : {"s_paddr", "s_vaddr", "s_size", "s_scnptr", "s_relptr", "s_lnnoptr"}) t.add("dword", n);
    switch (s.layout) {
      case Layout::Base: t.add("word", "s_nreloc").add("word", "s_nlnno").add("dword", "s_flags"); break;
      case Layout::Ti1: t.add("word", "s_nreloc").add("word", "s_nlnno").add("word", "s_flags").add("byte", "s_reserved").add("byte", "s_page"); break;
      case Layout::Ti2: t.add("dword", "s_nreloc").add("dword", "s_nlnno").add("dword", "s_flags").add("word", "s_reserved").add("word", "s_page"); break;
      case Layout::I960: t.add("word", "s_nreloc").add("word", "s_nlnno").add("dword", "s_flags").add("dword", "s_align"); break;
    }
    return t.fields();
  }

  /// markupHeaders: the file header, the optional header and the section headers in a HEADER
  /// overlay of OTHER, laid down in the order their HashMap<Long> gives the offsets; the first
  /// that fails ends it.
  void markup_headers() {
    // Which type each offset takes: -1 the file header, -2 the optional header, else a section.
    detail::JavaHashMap<std::int64_t, std::int64_t> types;
    const auto put = [&](std::int64_t offset, std::int64_t what) {
      types.put(offset, what, static_cast<std::int32_t>(offset ^ static_cast<std::int64_t>(static_cast<std::uint64_t>(offset) >> 32)));
    };
    std::int64_t size = 0;
    put(size, -1);
    size += h_.size();
    if (h_.aout) {
      put(size, -2);
      size += h_.opthdr;
    }
    for (std::size_t i = 0; i < h_.sections.size(); ++i) {
      put(size, static_cast<std::int64_t>(i));
      size += h_.sections[i].type_length();
    }
    try {
      if (size <= 0 || size > static_cast<std::int64_t>(provider_.length())) throw IoError("Specified length extends beyond file bytes length");
      auto made = try_apply("block_from_file", {{"name", Value::text("HEADER")},
                                                {"address", Value::text("OTHER:0")},
                                                {"file_bytes", Value::integer(0)},
                                                {"offset", Value::integer(0)},
                                                {"length", Value::integer(size)},
                                                {"overlay", Value::boolean(true)},
                                                {"flags", Value::integer(0)},
                                                {"comment", Value::text("")},
                                                {"source", Value::text("")}});
      if (!made || made->as_text() == nullptr) throw IoError(made ? "no block" : made.error().message);
      const std::string start = *made->as_text();
      const std::string space = start.substr(0, start.find(':'));
      for (const auto& [offset, what] : types.ordered()) {
        if (offset < 0) throw IoError("Address Overflow");
        const auto type = try_apply("type_define", what == -1 ? file_header_type() : what == -2 ? aout_type() : section_type(h_.sections[static_cast<std::size_t>(what)]));
        if (!type || type->as_text() == nullptr) throw IoError("no type");
        if (!try_apply("create_data", {{"address", Value::text(space + ":" + hex(static_cast<std::uint64_t>(offset)))}, {"type", Value::text(*type->as_text())}, {"clear", Value::text("space")}})) {
          throw IoError("create_data");
        }
      }
    } catch (const IoError&) {
      log("Failed to markup headers");
    }
  }

  FileHeader& h_;
  const ByteProvider& provider_;
  ProgramSink& sink_;
  const Language& language_;
  MessageLog& log_;
  const bool microsoft_, fake_link_;
  const program::AddressSpace* code_;
  const program::AddressSpace* data_ = nullptr;
  std::uint64_t image_base_;
  std::vector<At> starts_;                                    ///< sectionsMap: each section's block, or its address
  std::map<std::size_t, std::pair<std::string, At>> symbols_;  ///< symbolsMap: by the symbol's place in the list
  std::vector<Made> made_;
  mutable std::string add_failure_;
};

class CoffLoader final : public Loader {
 public:
  explicit CoffLoader(bool microsoft) : microsoft_(microsoft) {}

  std::string_view name() const override { return microsoft_ ? kMsCoffName : kCoffName; }
  Tier tier() const override { return Tier::GenericTarget; }
  int tier_priority() const override { return 50; }
  bool supports_libraries() const override { return true; }
  /// MSCoffLoader's: the whole names, ignoring case.
  int compare_library_names(std::string_view a, std::string_view b) const override {
    return microsoft_ ? java_compare_ignore_case(a, b) : Loader::compare_library_names(a, b);
  }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    std::vector<LoadSpec> specs;
    try {
      FileHeader h(provider);
      h.parse_section_headers();
      // Only one of CoffLoader and MSCoffLoader takes a file.
      if (visual_studio(h) != microsoft_) return specs;
      const std::string secondary = cli(h) ? "cli" : std::to_string(static_cast<std::uint16_t>(h.flags));
      for (const lang::OpinionResult& r : environment.opinions.query(name(), h.machine_name(), secondary)) {
        if (environment.languages.find(r.language) == nullptr) continue;
        specs.push_back(LoadSpec{std::string(name()), h.image_base(microsoft_), r.language, r.compiler_spec, r.preferred, true});
      }
      if (specs.empty()) specs.push_back(LoadSpec{std::string(name()), h.image_base(false), "", "", false, true});
    } catch (const coff::CoffError&) {
      specs.clear();  // probably not a COFF
    } catch (const IoError&) {
      specs.clear();
    }
    return specs;
  }

  std::vector<Option> default_options(const ByteProvider& provider, const LoadSpec& spec, const Language* language, const ExistingProgram* into) const override {
    std::vector<Option> options = Loader::default_options(provider, spec, language, into);
    for (Option& o : library_options()) options.push_back(std::move(o));
    if (into == nullptr) options.push_back(Option::boolean(std::string(kFakeLinkOption), true));
    return options;
  }

  std::optional<std::string> validate_options(const ByteProvider& provider, const LoadSpec& spec, const std::vector<Option>& options, const Language& language,
                                              const ExistingProgram* into) const override {
    for (const Option& o : options) {
      if (o.name == kFakeLinkOption && o.kind != Option::Kind::Boolean) return "Invalid type for option: " + o.name;
    }
    return Loader::validate_options(provider, spec, options, language, into);
  }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    FileHeader h(request.provider);
    h.parse();
    ProgramIdentity identity;
    identity.name = request.program_name;
    identity.language = request.spec.language;
    identity.compiler_spec = request.spec.compiler_spec;
    identity.image_base = request.spec.image_base;
    identity.format = std::string(name());
    auto sink = programs.create(identity);
    if (!sink) return std::unexpected(sink.error());
    Builder builder(h, request.provider, **sink, request.language, request.log, microsoft_, option_bool(request.options, kFakeLinkOption, true),
                    request.spec.image_base);
    builder.load();
    if (auto r = (*sink)->apply(detail::item("language_blocks", {})); !r) return std::unexpected(r.error());
    return {};
  }

 private:
  bool microsoft_;
};

}  // namespace

const Loader& detail::coff_loader() {
  static const CoffLoader loader(false);
  return loader;
}

const Loader& detail::ms_coff_loader() {
  static const CoffLoader loader(true);
  return loader;
}

}  // namespace geryon::loaders
