// The dynamic value relocation table (dvrt.hh): ImageDynamicRelocationTable and the classes it
// reads, each loop following the reader as Java's do (a header that reads past its declared size
// moves the next one), every count and sum in Java's int or long.

#include "dvrt.hh"

#include <string>

namespace geryon::loaders::pe::dvrt {

namespace {

std::int32_t isub(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) - static_cast<std::uint32_t>(b)); }

/// A clone of the PE's reader at the table, and the items its constructors' markup will make.
class Parser {
 public:
  Parser(const ByteProvider& provider, std::int64_t file_offset, std::int64_t rva, bool wide)
      : r_(provider, true), pos_(file_offset), origin_(file_offset), rva_(rva), wide_(wide) {}

  std::vector<Item> table() {
    emit(Kind::Table, pos_);
    const std::int32_t version = next_s32();
    const std::int32_t size = next_s32();
    if (version != 1) return std::move(items_);  // "TODO: support version 2"
    const std::int64_t start = pos_;
    while (pos_ < start + size) relocation();
    return std::move(items_);
  }

 private:
  void emit(Kind kind, std::int64_t at, std::int32_t n = 0) { items_.push_back({rva_ + (at - origin_), n, kind}); }

  [[nodiscard]] static std::uint64_t index(std::int64_t at) { return static_cast<std::uint64_t>(at); }
  std::int32_t next_s32() {
    const std::int32_t v = r_.s32(index(pos_));
    pos_ += 4;
    return v;
  }
  std::int64_t next_s64() {
    const std::int64_t v = r_.s64(index(pos_));
    pos_ += 8;
    return v;
  }
  std::uint16_t next_u16() {
    const std::uint16_t v = r_.u16(index(pos_));
    pos_ += 2;
    return v;
  }
  /// readNextByteArray: the whole run there or its IOException, nothing copied.
  void next_bytes(std::int32_t n) {
    if (n < 0) throw IoError("Invalid number of elements specified: " + std::to_string(n));
    (void)r_.provider().read(index(pos_), static_cast<std::uint64_t>(n));
    pos_ += n;
  }

  /// Before `count` records of `width` bytes from here: where one can't all be read, straight to
  /// it, as what its read throws discards everything before it. How many were skipped.
  std::int64_t skip_doomed(std::int64_t count, int width) {
    const auto length = static_cast<std::int64_t>(r_.length());
    if (count <= 0 || pos_ < 0 || pos_ > length) return 0;
    const std::int64_t fit = (length - pos_) / width;
    if (count <= fit) return 0;
    pos_ += fit * width;
    return fit;
  }
  /// The records a loop to `end` reads, `width` bytes each.
  [[nodiscard]] std::int64_t records_to(std::int64_t end, int width) const { return pos_ >= end ? 0 : (end - pos_ + width - 1) / width; }

  /// ImageDynamicRelocation: its symbol (a DvrtType by value, UNKNOWN for any other), its headers,
  /// then the plate markup puts after them.
  void relocation() {
    const std::int64_t at = pos_;
    const std::int64_t symbol = wide_ ? next_s64() : next_s32();
    int type = kUnknown;
    for (std::size_t i = 0; i < kTypes.size(); ++i) {
      if (kTypes[i].second == symbol) {
        type = static_cast<int>(i);
        break;
      }
    }
    emit(type == kUnknown ? Kind::UnknownRelocation : Kind::Relocation, at);
    const std::int32_t size = next_s32();
    const std::int64_t start = pos_;
    while (pos_ < start + size) {
      switch (kTypes[static_cast<std::size_t>(type)].second) {
        case 3: block(Kind::ImportBlock, Kind::ImportEntry, 4); break;
        case 4: block(Kind::IndirBlock, Kind::IndirEntry, 2); break;
        case 5: block(Kind::SwitchBlock, Kind::SwitchEntry, 2); break;
        case 6: arm64x(); break;
        case 7: function_override(size); break;
        default:  // ImageUnsupportedRelocationHeader: the relocation's bytes
          emit(Kind::Bytes, pos_, size);
          next_bytes(size);
          break;
      }
    }
    emit(Kind::Plate, at, type);
  }

  /// ImageImportControlTransfer, ImageIndirControlTransfer and ImageSwitchtableBranch: VirtualAddress,
  /// SizeOfBlock, and entries of one width to the block's end (counting its header).
  void block(Kind header, Kind entry, int width) {
    const std::int64_t origin = pos_;
    emit(header, origin);
    (void)next_s32();
    const std::int32_t size = next_s32();
    (void)skip_doomed(records_to(origin + size, width), width);
    while (pos_ < origin + size) {
      emit(entry, pos_);
      if (width == 4) {
        (void)next_s32();
      } else {
        (void)next_u16();
      }
    }
  }

  /// ImageArm64X: its entries, each a bitfield and the value its type and meta size.
  void arm64x() {
    const std::int64_t origin = pos_;
    emit(Kind::Arm64xBlock, origin);
    (void)next_s32();
    const std::int32_t size = next_s32();
    while (pos_ < origin + size) {
      const std::int64_t at = pos_;
      emit(Kind::Arm64xEntry, at);
      const std::uint16_t bits = next_u16();
      if (bits == 0) continue;
      const int type = (bits >> 12) & 3, meta = (bits >> 14) & 3;
      const int n = type == 0 ? 0 : type == 1 ? 1 << meta : 2;  // zero fill, assign value, add delta
      next_bytes(n);
      if (n == 1 || n == 2 || n == 4 || n == 8) emit(Kind::Value, at + 2, n);
    }
  }

  /// ImageFunctionOverrideHeader: its overrides to FuncOverrideSize, then BDD infos for what the
  /// relocation's declared size leaves, from wherever the overrides ended.
  void function_override(std::int32_t relocation_size) {
    emit(Kind::OverrideHeader, pos_);
    const std::int32_t overrides = next_s32();
    std::int64_t start = pos_;
    while (pos_ < start + overrides) override_entry();
    const std::int32_t bdd = isub(isub(relocation_size, 4), overrides);
    start = pos_;
    while (pos_ < start + bdd) bdd_info();
  }

  /// ImageFunctionOverrideDynamicRelocation: its RVAs, then base relocations to BaseRelocSize,
  /// each marked up where the one before it declared it ends.
  void override_entry() {
    const std::int64_t at = pos_;
    emit(Kind::OverrideEntry, at);
    (void)next_s32();
    (void)next_s32();
    const std::int32_t rva_size = next_s32();
    const std::int32_t reloc_size = next_s32();
    const std::int32_t rvas = rva_size / 4;
    if (rvas < 0) throw IoError("Invalid number of elements specified: " + std::to_string(rvas));
    std::int64_t a = at + 16;
    for (std::int64_t i = skip_doomed(rvas, 4); i < rvas; ++i) {
      emit(Kind::Dword, a + 4 * i);
      (void)next_s32();
    }
    a += 4 * static_cast<std::int64_t>(rvas);
    const std::int64_t start = pos_;
    while (pos_ < start + reloc_size) {
      // BaseRelocation(reader): no checks, (SizeOfBlock - 8) / 2 type offsets.
      emit(Kind::BaseRelocation, a);
      (void)next_s32();
      const std::int32_t block = next_s32();
      const std::int32_t words = isub(block, 8) / 2;
      for (std::int64_t k = skip_doomed(words, 2); k < words; ++k) {
        emit(Kind::Word, a + 8 + 2 * k);
        (void)next_u16();
      }
      a += block;
    }
  }

  /// ImageBddInfo: Version, BDDSize, and its nodes.
  void bdd_info() {
    emit(Kind::BddInfo, pos_);
    (void)next_s32();
    const std::int32_t size = next_s32();
    const std::int64_t start = pos_;
    (void)skip_doomed(records_to(start + size, 8), 8);
    while (pos_ < start + size) {
      emit(Kind::BddNode, pos_);
      (void)next_u16();
      (void)next_u16();
      (void)next_s32();
    }
  }

  BinaryReader r_;
  std::int64_t pos_;
  std::int64_t origin_;
  std::int64_t rva_;
  bool wide_;
  std::vector<Item> items_;
};

}  // namespace

std::vector<Item> read(const ByteProvider& provider, std::int64_t file_offset, std::int64_t rva, bool wide) {
  return Parser(provider, file_offset, rva, wide).table();
}

}  // namespace geryon::loaders::pe::dvrt
