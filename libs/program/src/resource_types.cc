// The PE resource data types: lengths and components as Ghidra's getLength and getAllComponents
// read them from memory, MemoryAccessException and the runtime exceptions that end them included.

#include "geryon/program/resource_types.hh"

#include <array>
#include <climits>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <string_view>

namespace geryon::program {

namespace {

/// MemoryAccessException: a byte that isn't there.
struct MemoryAccess {};
/// A RuntimeException out of getAllComponents (an array index, an empty stack, a bad image).
struct RuntimeFailure {};

class Reader {
 public:
  Reader(const ByteAt& byte_at, bool big_endian) : byte_at_(byte_at), big_(big_endian) {}

  [[nodiscard]] std::uint8_t u8(std::int64_t offset) const {
    if (offset < 0) throw MemoryAccess{};
    const auto b = byte_at_(static_cast<std::uint64_t>(offset));
    if (!b) throw MemoryAccess{};
    return *b;
  }
  [[nodiscard]] std::int8_t s8(std::int64_t offset) const { return static_cast<std::int8_t>(u8(offset)); }
  [[nodiscard]] std::int16_t s16(std::int64_t offset) const {
    const std::uint16_t a = u8(offset), b = u8(offset + 1);
    return static_cast<std::int16_t>(big_ ? (a << 8) | b : (b << 8) | a);
  }
  [[nodiscard]] std::int32_t s32(std::int64_t offset) const {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
      const std::uint32_t b = u8(offset + i);
      v |= big_ ? b << (8 * (3 - i)) : b << (8 * i);
    }
    return static_cast<std::int32_t>(v);
  }
  [[nodiscard]] std::int32_t be32(std::int64_t offset) const {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v = (v << 8) | u8(offset + i);
    return static_cast<std::int32_t>(v);
  }
  /// MemBuffer.getBytes: what's there, zeros past it.
  [[nodiscard]] std::uint8_t byte_or_zero(std::int64_t offset) const {
    if (offset < 0) return 0;
    return byte_at_(static_cast<std::uint64_t>(offset)).value_or(0);
  }
  [[nodiscard]] bool has(std::int64_t offset) const { return offset >= 0 && byte_at_(static_cast<std::uint64_t>(offset)).has_value(); }

 private:
  const ByteAt& byte_at_;
  bool big_;
};

std::uint32_t crc32(const std::vector<std::uint8_t>& bytes) {
  static const auto table = [] {
    std::array<std::uint32_t, 256> t{};
    for (std::uint32_t n = 0; n < 256; ++n) {
      std::uint32_t c = n;
      for (int k = 0; k < 8; ++k) c = (c & 1) != 0 ? 0xedb88320U ^ (c >> 1) : c >> 1;
      t[n] = c;
    }
    return t;
  }();
  std::uint32_t c = 0xffffffffU;
  for (const std::uint8_t b : bytes) c = table[(c ^ b) & 0xff] ^ (c >> 8);
  return c ^ 0xffffffffU;
}

/// (int) Math.pow(2.0, n): a fraction below 1 for a negative n, and Java's cast saturates.
int pow2(int n) {
  if (n < 0) return 0;
  if (n >= 31) return INT_MAX;
  return 1 << n;
}

class Components {
 public:
  void add(std::string type_name, int length, std::string name, int& offset) {
    if (length <= 0) return;
    out.push_back({static_cast<int>(out.size()), offset, length, std::move(name), std::move(type_name), false});
    offset += length;
  }
  std::vector<DynamicComponent> out;
};

/// findUnicodeLength over the 1024 bytes getBytes gives: to the first aligned UTF-16 null, or
/// Java's ArrayIndexOutOfBoundsException.
int unicode_length(const Reader& r, std::int64_t offset) {
  for (int i = 0; i < 1024; i += 2) {
    if (r.byte_or_zero(offset + i) == 0 && r.byte_or_zero(offset + i + 1) == 0) return i + 2;
  }
  throw RuntimeFailure{};
}

}  // namespace

std::optional<std::int64_t> png_length(const ByteAt& byte_at) {
  const Reader r(byte_at, true);
  try {
    std::int64_t offset = 0;
    std::uint64_t signature = 0;
    for (int i = 0; i < 8; ++i) signature = (signature << 8) | r.u8(offset++);
    if (signature != 0x89504e470d0a1a0aULL) return std::nullopt;
    std::int64_t saved = offset;
    for (;;) {
      const std::int32_t length = r.be32(offset);
      offset += 4;
      if (length < 0 || length > 10 * 1024 * 1024) return std::nullopt;  // "too big"
      std::vector<std::uint8_t> chunk;
      for (int i = 0; i < 4 + length; ++i) chunk.push_back(r.byte_or_zero(offset + i));
      offset += 4 + length;
      const auto crc = static_cast<std::uint32_t>(r.be32(offset));
      offset += 4;
      if (crc32(chunk) != crc) return std::nullopt;  // "bad CRC"
      saved = offset;
      if (std::memcmp(chunk.data(), "IEND", 4) == 0) break;
    }
    return saved;
  } catch (const MemoryAccess&) {
    return std::nullopt;  // "missing data"
  }
}

std::optional<std::int64_t> gif_length(const ByteAt& byte_at) {
  // MemBufferImageInputStream: read() is -1 past the end; a short read fails.
  const Reader r(byte_at, false);
  std::int64_t pos = 0;
  const auto read = [&]() -> int { return r.has(pos) ? r.u8(pos++) : -1; };
  const auto read_short = [&]() {
    if (!r.has(pos) || !r.has(pos + 1)) throw MemoryAccess{};
    pos += 2;
  };
  try {
    std::array<char, 6> magic{};
    for (char& c : magic) c = static_cast<char>(r.byte_or_zero(pos++));
    if (std::memcmp(magic.data(), "GIF87a", 6) != 0 && std::memcmp(magic.data(), "GIF89a", 6) != 0) return std::nullopt;
    read_short();
    read_short();
    int flags = read();
    (void)read();
    (void)read();
    if ((flags & 0x80) != 0) pos += 3 * (2 << (flags & 7));
    const auto skip_blocks = [&]() {
      for (int size = read(); size > 0; size = read()) pos += size;
    };
    for (int control = read(); control != 0x3b; control = read()) {
      if (control == 0x2c) {
        pos += 8;
        flags = read();
        if ((flags & 0x80) != 0) pos += 3 * (2 << (flags & 7));
        (void)read();
        skip_blocks();
      } else if (control == 0x21) {
        (void)read();
        skip_blocks();
      } else {
        return std::nullopt;
      }
    }
    return pos;
  } catch (const MemoryAccess&) {
    return std::nullopt;
  }
}

std::optional<std::int64_t> wave_length(const ByteAt& byte_at, bool big_endian) {
  const Reader r(byte_at, big_endian);
  static constexpr std::array<std::uint8_t, 15> kMagic = {'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'A', 'V', 'E', 'f', 'm', 't'};
  try {
    for (std::size_t i = 0; i < kMagic.size(); ++i) {
      const std::uint8_t b = r.u8(static_cast<std::int64_t>(i));
      if (i >= 4 && i < 8) continue;  // masked
      if (b != kMagic[i]) return std::nullopt;
    }
    return static_cast<std::int64_t>(static_cast<std::int32_t>(r.s32(4) + 8));
  } catch (const MemoryAccess&) {
    return std::nullopt;
  }
}

std::optional<std::int64_t> midi_length(const ByteAt& byte_at) {
  // A DataInputStream: reads past the end are EOF; skips stop there quietly.
  const Reader r(byte_at, true);
  std::int64_t pos = 0;
  const auto chunk_type = [&]() {
    std::array<char, 4> t{};
    for (char& c : t) {
      if (!r.has(pos)) throw MemoryAccess{};
      c = static_cast<char>(r.u8(pos++));
    }
    return t;
  };
  try {
    if (std::memcmp(chunk_type().data(), "MThd", 4) != 0) return std::nullopt;
    if (static_cast<std::uint32_t>(r.be32(pos)) != 6) return std::nullopt;  // "Unexpected header length."
    pos += 4 + 2;
    int tracks = (r.u8(pos) << 8) | r.u8(pos + 1);
    pos += 2 + 2;
    std::int32_t length = 14;
    while (tracks > 0) {
      const auto type = chunk_type();
      const auto size = static_cast<std::uint32_t>(r.be32(pos));
      pos += 4 + static_cast<std::int64_t>(size);
      length = static_cast<std::int32_t>(static_cast<std::int64_t>(length) + 8 + size);
      if (std::memcmp(type.data(), "MTrk", 4) == 0) --tracks;
    }
    return length;
  } catch (const MemoryAccess&) {
    return std::nullopt;
  }
}

std::optional<std::vector<DynamicComponent>> bitmap_components(const ByteAt& byte_at, bool icon, bool big_endian) {
  const Reader r(byte_at, big_endian);
  // BitmapResource.initialize.
  std::int32_t size = 0, width = 0, height = 0, compression = 0, size_image = 0, clr_used = 0;
  std::int16_t bit_count = 0;
  try {
    size = r.s32(0);
    width = r.s32(4);
    height = r.s32(8);
    (void)r.s16(12);
    bit_count = r.s16(14);
    compression = r.s32(16);
    size_image = r.s32(20);
    (void)r.s32(24);
    (void)r.s32(28);
    clr_used = r.s32(32);
    (void)r.s32(36);
  } catch (const MemoryAccess&) {
    return std::nullopt;  // "Truncated header"
  }
  const auto colors = [&]() {
    if (clr_used == 0) clr_used = pow2(bit_count);
    return clr_used;
  };
  const auto color_map_length = [&]() { return bit_count == 32 || bit_count == 24 ? 0 : colors() * 4; };
  const int image_offset = size + color_map_length();
  if (bit_count < 0 || width < 0 || height < 0 || bit_count > 32 || width > 4096 || height > 4096) return std::nullopt;
  if (clr_used > pow2(bit_count) || clr_used > 0x10000 || (clr_used == 0 && bit_count > 32)) return std::nullopt;
  if (width * height * bit_count / 0x10 < 0 || size_image < 0) return std::nullopt;
  const int h = icon ? height / 2 : height;  // IconResource.getHeight
  const auto bytes_per_line = [&]() {
    int line = width * bit_count;
    line = bit_count == 4 ? (line + 4) / 8 : line / 8;
    if (line % 4 != 0) line += 4 - line % 4;
    return line;
  };
  const auto image_data_size = [&]() {
    if (icon) return bytes_per_line() * h;
    if (size_image == 0) size_image = bytes_per_line() * h;
    return size_image;
  };
  // decompress: the raw size of what's stored, walking RLE codes to their end.
  const auto raw_size = [&]() -> int {
    if (compression == 0) return image_data_size();
    if (compression != 1 && compression != 2) return 0;  // "Unsupported bitmap resource compression type"
    const std::int64_t limit = static_cast<std::int64_t>(image_offset) + image_data_size();
    std::int64_t at = image_offset;
    for (;;) {
      if (at >= limit) throw MemoryAccess{};  // "exceeded memory constraint"
      int value = r.s8(at++);
      if (value == 0) {
        value = r.s8(at++);
        if (value == 1) break;
        if (value == 0) continue;
        if (value == 2) {
          (void)r.u8(at++);
          (void)r.u8(at++);
          continue;
        }
        const int follow = value & 0xff;
        at += compression == 2 ? (follow + 1) / 2 : follow;
        at += at % 2;
        continue;
      }
      (void)r.u8(at++);
    }
    return static_cast<int>(at - image_offset);
  };
  int raw = 0;
  try {
    raw = raw_size();
  } catch (const MemoryAccess&) {
    return std::nullopt;  // "Image data read error"
  }
  // getAllComponents: getDataImage first, whose failures (a zero-sized image, a color map that
  // isn't all there, image data shorter than its rows) are null components.
  if (bit_count == 1 || bit_count == 4 || bit_count == 8 || bit_count == 24 || bit_count == 32) {
    if (width <= 0 || h <= 0) return std::nullopt;
    if (bit_count <= 8) {
      for (int i = 0; i < color_map_length(); ++i) {
        if (!r.has(static_cast<std::int64_t>(size) + i)) return std::nullopt;
      }
    }
    const int row = bit_count == 1 ? (width + 7) / 8 : bit_count == 4 ? (width * 4 + 7) / 8 : bit_count == 8 ? width : width * bit_count / 8;
    int data_length = 0, line = bytes_per_line();
    if (compression == 0) {
      data_length = image_data_size();
    } else if (compression == 1 || compression == 2) {
      data_length = (compression == 2 ? (width + 1) / 2 : width) * h;
      line = data_length / h;
    } else {
      return std::nullopt;  // no decompressed data: a NullPointerException
    }
    if (data_length != 0 && static_cast<std::int64_t>(h - 1) * line + row > data_length) return std::nullopt;
  }
  Components c;
  int offset = 0;
  struct Field {
    const char* type;
    int length;
    const char* name;
  };
  static constexpr Field kHeader[] = {{"dword", 4, "size"},          {"dword", 4, "width"},         {"dword", 4, "height"},     {"word", 2, "planes"},
                                      {"word", 2, "bitCount"},       {"dword", 4, "compression"},   {"dword", 4, "sizeImage"},  {"dword", 4, "XpelsPerMeter"},
                                      {"dword", 4, "YpelsPerMeter"}, {"dword", 4, "clrUsed"},       {"dword", 4, "clrImportant"}};
  for (const Field& f : kHeader) c.add(f.type, f.length, f.name, offset);
  if (const int n = color_map_length(); n > 0) c.add("byte[" + std::to_string(n) + "]", n, "ColorMap", offset);
  if (raw > 0) c.add("byte[" + std::to_string(raw) + "]", raw, "ImageData", offset);
  if (icon) {
    const int mask = ((((width + 7) / 8) + 3) / 4) * 4 * h;
    if (mask > 0) c.add("byte[" + std::to_string(mask) + "]", mask, "BitMask", offset);
  }
  return std::move(c.out);
}

std::optional<std::vector<DynamicComponent>> group_icon_components(const ByteAt& byte_at, bool big_endian) {
  const Reader r(byte_at, big_endian);
  Components c;
  int offset = 0;
  c.add("GRPICONDIR", 6, "GroupIcon Header", offset);
  try {
    const int entries = r.s16(4);
    for (int i = 0; i < entries; ++i) c.add("GRPICONDIRENTRY", 14, "GroupIcon Entry", offset);
  } catch (const MemoryAccess&) {
    // "Error applying GroupIcon Resource Data Type."
  }
  return std::move(c.out);
}

std::optional<std::vector<DynamicComponent>> menu_components(const ByteAt& byte_at, bool big_endian) {
  constexpr int kPopup = 0x10, kEnd = 0x80;
  const Reader r(byte_at, big_endian);
  Components c;
  int offset = 0;
  try {
    if (r.s16(0) != 0) return std::nullopt;  // "Invalid MENUITEM_TEMPLATE_HEADER version number"
    if (r.s16(2) < 0) return std::nullopt;   // "Invalid MENUITEM_TEMPLATE_HEADER offset"
    c.add("MENUITEM_TEMPLATE_HEADER", 4, "Menu Item Template Header Structure", offset);
    std::vector<std::int16_t> parents{0};
    while (!parents.empty()) {
      const std::int16_t option = r.s16(offset);
      c.add("word", 2, "mtOption", offset);
      if ((option & kPopup) != kPopup) c.add("word", 2, "mtID", offset);
      c.add("unicode", unicode_length(r, offset), "Menu Item String", offset);
      if ((option & kPopup) == kPopup) {
        parents.push_back(option);
      } else if ((option & kEnd) == kEnd) {
        // Up to a parent that isn't the last of its own (an empty stack throws).
        std::int16_t parent = 0;
        do {
          if (parents.empty()) throw RuntimeFailure{};
          parent = parents.back();
          parents.pop_back();
        } while ((parent & kEnd) == kEnd);
      }
    }
  } catch (const MemoryAccess&) {
    // "buffer error": what's been laid so far
  } catch (const RuntimeFailure&) {
    return std::nullopt;
  }
  return std::move(c.out);
}

std::optional<std::vector<DynamicComponent>> dialog_components(const ByteAt& byte_at, std::uint64_t address, bool big_endian) {
  static const std::map<int, std::string> kItemTypes = {{0x80, "Button"},   {0x81, "Edit"},       {0x82, "Static"},
                                                        {0x83, "List Box"}, {0x84, "Scoll Bar"}, {0x85, "Combo Box"}};
  const Reader r(byte_at, big_endian);
  Components c;
  int offset = 0;
  // A unicode string's own length, or nothing laid where Java finds none.
  const auto unicode = [&](const char* name) { c.add("unicode", unicode_length(r, offset), name, offset); };
  // The menu and class fields: 0 for none (a signed short is never 0xFFFF, so a name follows).
  const auto menu_or_class = [&](const char* name) {
    if (r.s16(offset) == 0) {
      c.add("short[1]", 2, name, offset);
    } else {
      unicode(name);
    }
  };
  try {
    const bool ex = r.s16(0) == 1 && r.s16(2) == -1;
    c.add(ex ? "DLGTEMPLATEEX" : "DLGTEMPLATE", ex ? 26 : 18, "Dialog Template Structure", offset);
    menu_or_class("Dialog Menu");
    menu_or_class("Dialog Class");
    if (r.s16(offset) == 0) {
      c.add("short[1]", 2, "Dialog Title", offset);
    } else {
      unicode("Dialog Title");
    }
    if ((r.s8(ex ? 12 : 0) & 0x40) > 0) {  // DS_SETFONT
      c.add("short", 2, "Dialog Font Size", offset);
      if (ex) {
        c.add("word", 2, "Dialog Font Weight", offset);
        c.add("byte", 1, "Dialog Font Italic", offset);
        c.add("byte", 1, "Dialog Font Charset", offset);
      }
      unicode("Dialog Font Typeface");
    }
    const int items = r.s16(ex ? 16 : 8);
    for (int i = 0; i < items; ++i) {
      if ((address + static_cast<std::uint64_t>(offset)) % 4 != 0) c.add("Alignment", 2, "Alignment", offset);
      c.add(ex ? "DLGITEMTEMPLATEEX" : "DLGITEMTEMPLATE", ex ? 24 : 18, "Dialog Item Structure", offset);
      if ((r.s16(offset) & 0xffff) == 0xffff) {
        const auto it = kItemTypes.find(r.s16(offset + 2));
        c.add("short[2]", 4, "Item Class Type or Name(" + (it != kItemTypes.end() ? it->second : std::string("null")) + ")", offset);
      } else {
        unicode("Item Class Type or Name");
      }
      if ((r.s16(offset) & 0xffff) == 0xffff) {
        c.add("short[2]", 4, "Item Title or Resource ID", offset);
      } else {
        unicode("Item Title or Resource ID");
      }
      const std::int16_t data = r.s16(offset);
      if (data == 0) {
        c.add("short[1]", 2, "Item Data", offset);
      } else {
        c.add("byte[" + std::to_string(data) + "]", data, "Item Data", offset);
      }
    }
  } catch (const MemoryAccess&) {
    // "buffer error": what's been laid so far
  } catch (const RuntimeFailure&) {
    return std::nullopt;
  }
  return std::move(c.out);
}

std::vector<DynamicComponent> rich_table_components(const ByteAt& byte_at, bool big_endian) {
  constexpr std::int32_t kRich = 0x68636952, kDans = 0x536e6144, kNt = 0x00004550;
  constexpr int kSearch = 100;
  const Reader r(byte_at, big_endian);
  // RichTable.parse from the buffer's start: "Rich" (before any "PE"), the mask after it, then
  // back to the dword the mask makes "DanS", whose three padding dwords mask to zero.
  int records = 0;
  try {
    std::int64_t offset = 0, end = 0;
    for (int i = 0; i < kSearch; ++i, offset += 4) {
      const std::int32_t dw = r.s32(offset);
      if (dw == kRich) {
        end = offset + 8;
        break;
      }
      if (dw == kNt) break;
    }
    if (end != 0) {
      const std::int32_t mask = r.s32(offset + 4);
      int signs = 0;
      bool valid = false;
      std::int64_t start = 0;
      for (std::int64_t scan = offset - 4; scan >= 0; scan -= 4) {
        ++signs;
        if ((r.s32(scan) ^ mask) == kDans) {
          start = scan;
          valid = true;
          break;
        }
      }
      for (int i = 0; valid && i < 3; ++i) valid = (r.s32(start + 4 + 4 * i) ^ mask) == 0;
      if (valid) {
        records = signs / 2 - 2;
        for (int i = 0; i < records; ++i) (void)r.s32(start + 16 + 8 * i + 4);  // each record read
      }
    }
  } catch (const MemoryAccess&) {
    records = 0;
  }
  if (records < 0) records = 0;
  Components c;
  int offset = 0;
  c.add("DanS Field", 4, "", offset);
  for (const char* pad : {"__pad0", "__pad1", "__pad2"}) c.add("XOR Field", 4, pad, offset);
  int width = 1;
  for (int n = records; n > 10; n /= 10) ++width;
  for (int i = 0; i < records; ++i) {
    std::string name = std::to_string(i);
    name.insert(0, name.size() < static_cast<std::size_t>(width) ? static_cast<std::size_t>(width) - name.size() : 0, '0');
    c.add("MSRichRecord", 8, "product_" + name, offset);
  }
  c.add("Signature Field", 4, "signature", offset);
  c.add("dword", 4, "mask", offset);
  return std::move(c.out);
}

namespace {

/// A RuntimeException out of the WEVT and MUI layouts, with the message PeUtils logs.
struct Thrown {
  std::string message;
};

/// Java's int arithmetic, which wraps.
std::int32_t iadd(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)); }
std::int32_t isub(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) - static_cast<std::uint32_t>(b)); }
std::int32_t imul(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) * static_cast<std::uint32_t>(b)); }

std::string hex_text(std::uint64_t v, int digits) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%0*llx", digits, static_cast<unsigned long long>(v));
  return buf;
}

/// A type the layouts nest, as StructureDataType.add sees it.
struct JType {
  enum class Kind { Fixed, Dynamic, Array, Structure };
  Kind kind = Kind::Fixed;
  std::string name;
  std::int32_t length = 0;  ///< getLength
  bool zero_length = false;  ///< isZeroLength
  bool undefined = false;    ///< isNotYetDefined: a structure without components
};

const JType kByte{JType::Kind::Fixed, "byte", 1};
const JType kWord{JType::Kind::Fixed, "word", 2};
const JType kShort{JType::Kind::Fixed, "short", 2};
const JType kDword{JType::Kind::Fixed, "dword", 4};
const JType kInt{JType::Kind::Fixed, "int", 4};
const JType kUint{JType::Kind::Fixed, "uint", 4};
const JType kQword{JType::Kind::Fixed, "qword", 8};
const JType kGuid{JType::Kind::Fixed, "GUID", 16};
const JType kString{JType::Kind::Dynamic, "string", -1};
const JType kUnicode{JType::Kind::Dynamic, "unicode", -1};

/// new ArrayDataType(element, n, …): a negative count refused.
JType array_of(const JType& element, std::int32_t n) {
  if (n < 0) throw Thrown{"Number of array elements may not be negative [" + std::to_string(n) + "]"};
  return {JType::Kind::Array, element.name + "[" + std::to_string(n) + "]", n == 0 ? 1 : imul(n, element.length), n == 0, false};
}

/// A non-packed StructureDataType as far as its length goes: doAdd's validation, preferred
/// component length and growth (a length given for a shorter fixed type still grows it by that
/// length; a dynamic type's, even a negative one, is taken as given).
class JStruct {
 public:
  explicit JStruct(std::string name) : name_(std::move(name)) {}

  void add(const JType& type, std::int32_t length = -1) { add_repeated(type, length, 1); }
  /// add, n times over.
  void add_repeated(const JType& type, std::int32_t length, std::int32_t n) {
    if (n <= 0) return;
    if (type.kind != JType::Kind::Dynamic && type.length <= 0) {
      throw Thrown{"The \"" + type.name + "\" data type is not allowed in a composite data type."};
    }
    std::int32_t component = 0;
    if (type.zero_length && (type.kind == JType::Kind::Array || !type.undefined)) {
      component = 0;  // usesZeroLengthComponent
    } else if (type.kind == JType::Kind::Dynamic) {
      component = length;
    } else {
      component = length <= 0 || type.length < length ? type.length : length;
    }
    count_ += n;
    length_ = iadd(length_, imul(component != 0 && length > 0 ? length : component, n));
  }
  [[nodiscard]] std::int32_t length() const { return length_ == 0 ? 1 : length_; }
  [[nodiscard]] JType type() const { return {JType::Kind::Structure, name_, length(), length_ == 0, count_ == 0}; }

 private:
  std::string name_;
  std::int32_t length_ = 0;
  std::int64_t count_ = 0;
};

/// A MemoryBufferImpl from where the data is: any int offset, those before the start too, and
/// Address.add from the start for the text Java puts in comments.
class JBuffer {
 public:
  JBuffer(const ByteAt& byte_at, std::uint64_t address, std::uint64_t space_max, bool big_endian)
      : byte_at_(byte_at), address_(address), space_max_(space_max), big_(big_endian) {}

  /// The byte there; none outside the space (addNoWrap) or memory.
  [[nodiscard]] std::optional<std::uint8_t> get(std::int64_t offset) const {
    if (offset < 0 ? static_cast<std::uint64_t>(-offset) > address_ : static_cast<std::uint64_t>(offset) > space_max_ - address_) return std::nullopt;
    return byte_at_(static_cast<std::uint64_t>(offset));
  }
  /// getByte.
  [[nodiscard]] std::uint8_t byte(std::int64_t offset) const {
    const auto b = get(offset);
    if (!b) throw MemoryAccess{};
    return *b;
  }
  /// getInt.
  [[nodiscard]] std::int32_t s32(std::int32_t offset) const {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
      const std::uint32_t b = byte(std::int64_t{offset} + i);
      v |= big_ ? b << (8 * (3 - i)) : b << (8 * i);
    }
    return static_cast<std::int32_t>(v);
  }
  /// getBytes into four: what's there from the offset on, zeros after.
  [[nodiscard]] std::string four(std::int32_t offset) const {
    std::string out(4, '\0');
    for (int i = 0; i < 4; ++i) {
      const auto b = get(std::int64_t{offset} + i);
      if (!b) break;
      out[static_cast<std::size_t>(i)] = static_cast<char>(*b);
    }
    return out;
  }
  /// checkMagic: false only for a byte that's there and differs.
  [[nodiscard]] bool magic(std::string_view signature, std::int32_t offset) const {
    for (std::size_t i = 0; i < signature.size(); ++i) {
      const auto b = get(std::int64_t{offset} + static_cast<std::int64_t>(i));
      if (!b) return true;
      if (*b != static_cast<std::uint8_t>(signature[i])) return false;
    }
    return true;
  }
  /// getAddress().add(offset): AddressOutOfBoundsException past either end of the space.
  void address(std::int32_t offset) const {
    if (offset < 0 && static_cast<std::uint64_t>(-std::int64_t{offset}) > address_) {
      throw Thrown{"Address Overflow in subtract: " + hex_text(address_, 8) + " - 0x" + hex_text(static_cast<std::uint64_t>(-std::int64_t{offset}), 1)};
    }
    if (offset > 0 && static_cast<std::uint64_t>(offset) > space_max_ - address_) {
      throw Thrown{"Address Overflow in add: " + hex_text(address_, 8) + " 0x" + hex_text(static_cast<std::uint64_t>(offset), 1)};
    }
  }
  /// The start plus an offset Address.add allowed.
  [[nodiscard]] std::uint64_t at(std::int32_t offset) const { return address_ + static_cast<std::uint64_t>(std::int64_t{offset}); }
  [[nodiscard]] bool big_endian() const { return big_; }

 private:
  const ByteAt& byte_at_;
  std::uint64_t address_;
  std::uint64_t space_max_;
  bool big_;
};

/// addComp: a component where its length is positive, and the offset after it.
class JComponents {
 public:
  std::int32_t add(const JType& type, std::int32_t length, const char* name, std::int32_t offset) {
    if (length <= 0) return offset;
    out.push_back({static_cast<int>(out.size()), offset, length, name, type.name, false});
    return iadd(offset, length);
  }
  std::vector<DynamicComponent> out;
};

/// Each WEVT element's builder checks its own signature.
void signature(const JBuffer& b, std::string_view sig, std::int32_t t) {
  if (!b.magic(sig, t)) throw Thrown{"Error applying WEVT Resource Data Type - Invalid " + std::string(sig) + " signature"};
}

/// A size and the UTF-16 string it counts itself into (keyword, level, map, channel, opcode, task
/// and variable-name data).
JStruct counted_unicode(const JBuffer& b, std::int32_t t, const char* name) {
  JStruct s(name);
  s.add(kDword, 4);
  s.add(kUnicode, isub(b.s32(t), 4));
  return s;
}

JStruct keywords(const JBuffer& b, std::int32_t t) {
  signature(b, "KEYW", t);
  JStruct s("Keyword Definitions");
  s.add(kString, 4);
  s.add(kInt, 4);
  t = iadd(t, 8);
  s.add(kInt, 4);
  const std::int32_t n = b.s32(t);
  t = iadd(t, 4);
  std::vector<std::int32_t> data;
  for (std::int32_t i = 0; i < n; ++i) {
    JStruct d("Keyword definitions");
    d.add(kQword, 8);
    d.add(kDword, 4);
    b.address(b.s32(iadd(t, 12)));
    d.add(kDword, 4);
    s.add(d.type());
    data.push_back(b.s32(iadd(t, 12)));
    t = iadd(t, 16);
  }
  for (const std::int32_t o : data) s.add(counted_unicode(b, o, "Keyword data").type());
  return s;
}

JStruct levels(const JBuffer& b, std::int32_t t) {
  signature(b, "LEVL", t);
  JStruct s("Level Definitions");
  s.add(kString, 4);
  s.add(kInt, 4);
  t = iadd(t, 8);
  s.add(kInt, 4);
  const std::int32_t n = b.s32(t);
  t = iadd(t, 4);
  std::vector<std::int32_t> data;
  for (std::int32_t i = 0; i < n; ++i) {
    JStruct d("Level Definition");
    d.add(kDword, 4);
    d.add(kDword, 4);
    b.address(b.s32(iadd(t, 8)));
    d.add(kDword, 4);
    s.add(d.type());
    data.push_back(b.s32(iadd(t, 8)));
    t = iadd(t, 12);
  }
  for (const std::int32_t o : data) {
    const std::int32_t size = b.s32(t);  // only to step over, as Java does
    s.add(counted_unicode(b, o, "Level Data").type());
    t = iadd(t, size);
  }
  return s;
}

JStruct maps(const JBuffer& b, std::int32_t t) {
  signature(b, "MAPS", t);
  JStruct s("Maps Definitions");
  s.add(kString, 4);
  s.add(kDword, 4);
  t = iadd(t, 8);
  s.add(kDword, 4);
  const std::int32_t n = b.s32(t);
  t = iadd(t, 4);
  std::vector<std::int32_t> defs, strings;
  for (std::int32_t i = 0; i < n; ++i) {
    const std::int32_t offset = b.s32(t);
    b.address(offset);
    s.add(kDword, 4);
    defs.push_back(offset);
    t = iadd(t, 4);
  }
  for (const std::int32_t d : defs) {
    if (b.magic("VMAP", d)) {
      JStruct v("Value Map Definition");
      v.add(kString, 4);
      v.add(kDword, 4);
      v.add(kDword, 4);
      strings.push_back(b.s32(iadd(d, 8)));
      v.add(kDword, 4);
      v.add(kDword, 4);
      JStruct entry("Value Map Entry");
      entry.add(kDword, 4);
      entry.add(kDword, 4);
      v.add_repeated(entry.type(), 8, b.s32(iadd(d, 16)));
      s.add(v.type());
    } else if (b.magic("BMAP", d)) {
      JStruct m("BMAP Map Definition");
      m.add(kString, 4);
      m.add(kDword, 4);
      const std::int32_t rest = isub(b.s32(iadd(d, 4)), 8);
      (void)array_of(kByte, rest);
      m.add(kByte, rest);  // a byte, the structure grown by the rest
      s.add(m.type());
    } else {
      throw Thrown{"Error applying WEVT Resource Data Type - Invalid VMAP or BMAP signature"};
    }
  }
  for (const std::int32_t o : strings) s.add(counted_unicode(b, o, "Map String").type());
  return s;
}

JStruct channels(const JBuffer& b, std::int32_t t) {
  signature(b, "CHAN", t);
  JStruct s("Channel Definition Structure");
  s.add(kString, 4);
  s.add(kInt, 4);
  t = iadd(t, 8);
  s.add(kInt, 4);
  const std::int32_t n = b.s32(t);
  t = iadd(t, 4);
  std::vector<std::int32_t> data;
  for (std::int32_t i = 0; i < n; ++i) {
    JStruct d("Channel Definition");
    d.add(kDword, 4);
    b.address(b.s32(iadd(t, 4)));
    d.add(kDword, 4);
    data.push_back(b.s32(iadd(t, 4)));
    d.add(kDword, 4);
    d.add(kDword, 4);
    s.add(d.type(), 16);
    t = iadd(t, 16);
  }
  for (const std::int32_t o : data) {
    if (t < o) {
      const std::int32_t diff = isub(o, t);
      (void)array_of(kByte, diff);
      s.add(kByte, diff);
      t = o;
    }
    const std::int32_t size = b.s32(t);
    s.add(counted_unicode(b, t, "Channel Data").type(), size);
    t = iadd(t, size);
  }
  return s;
}

JStruct events(const JBuffer& b, std::int32_t t) {
  signature(b, "EVNT", t);
  JStruct s("Event Definitions Structure");
  s.add(kString, 4);
  s.add(kInt, 4);
  t = iadd(t, 8);
  s.add(kInt, 4);
  const std::int32_t n = b.s32(t);
  t = iadd(t, 4);
  s.add(kDword, 4);
  t = iadd(t, 4);
  // getOffsetAddressString: an address only for a positive offset.
  const auto offset_text = [&](std::int32_t offset) {
    if (offset > 0) b.address(offset);
  };
  std::vector<std::int32_t> counts;
  for (std::int32_t i = 0; i < n; ++i) {
    JStruct d("Event Definitions");
    d.add(kWord, 2);
    d.add(array_of(kByte, 6), 6);
    d.add(array_of(kByte, 8), 8);
    d.add(kDword, 4);
    for (const int field : {20, 24, 28, 32}) {  // template, opcode, level, task
      offset_text(b.s32(iadd(t, field)));
      d.add(kDword, 4);
    }
    counts.push_back(b.s32(iadd(t, 36)));
    d.add(kDword, 4);
    offset_text(b.s32(iadd(t, 40)));
    d.add(kDword, 4);
    d.add(kDword, 4);
    s.add(d.type());
    t = iadd(t, 48);
  }
  for (const std::int32_t count : counts) s.add_repeated(kDword, 4, count);  // "Unknown Dword # i"
  return s;
}

JStruct opcodes(const JBuffer& b, std::int32_t t) {
  signature(b, "OPCO", t);
  JStruct s("Opcode Definition Structure");
  s.add(kString, 4);
  s.add(kInt, 4);
  t = iadd(t, 8);
  s.add(kInt, 4);
  const std::int32_t n = b.s32(t);
  if (n < 0) throw Thrown{std::to_string(n)};  // new int[n]: NegativeArraySizeException
  t = iadd(t, 4);
  std::vector<std::int32_t> data;
  for (std::int32_t i = 0; i < n; ++i) {
    data.push_back(b.s32(iadd(t, 8)));
    JStruct d("Opcode Definition");
    d.add(kDword, 4);
    d.add(kDword, 4);
    b.address(b.s32(iadd(t, 8)));
    d.add(kDword, 4);
    s.add(d.type(), 12);
    t = iadd(t, 12);
  }
  for (const std::int32_t o : data) s.add(counted_unicode(b, o, "Opcode Data").type());
  return s;
}

JStruct tasks(const JBuffer& b, std::int32_t t) {
  signature(b, "TASK", t);
  JStruct s("Task Definition Structure");
  s.add(kString, 4);
  s.add(kInt, 4);
  t = iadd(t, 8);
  s.add(kInt, 4);
  const std::int32_t n = b.s32(t);
  t = iadd(t, 4);
  std::vector<std::int32_t> data;
  for (std::int32_t i = 0; i < n; ++i) {
    JStruct d("Task definition");
    d.add(kDword, 4);
    d.add(kDword, 4);
    d.add(kGuid, 16);
    b.address(b.s32(iadd(t, 24)));
    d.add(kDword, 4);
    s.add(d.type(), 28);
    data.push_back(b.s32(iadd(t, 24)));
    t = iadd(t, 28);
  }
  for (const std::int32_t o : data) s.add(counted_unicode(b, o, "Task Data").type());
  return s;
}

JStruct template_definition(const JBuffer& b, std::int32_t t) {
  signature(b, "TEMP", t);
  JStruct s("Template Definition");
  s.add(kString, 4);
  s.add(kInt, 4);
  const std::int32_t descriptors = b.s32(iadd(t, 8));
  s.add(kInt, 4);
  const std::int32_t names = b.s32(iadd(t, 12));
  s.add(kInt, 4);
  const std::int32_t variables = b.s32(iadd(t, 16));
  b.address(variables);
  s.add(kDword, 4);
  s.add(kDword, 4);
  s.add(kGuid, 16);
  const std::int32_t xml = isub(variables, iadd(t, 40));
  (void)array_of(kByte, xml);
  s.add(kByte, xml);  // "Binary XML": a byte, the structure grown by its length
  t = variables;
  std::vector<std::int32_t> name_offsets;
  for (std::int32_t i = 0; i < descriptors; ++i) {
    JStruct d("Template Instance Variable Descriptor");
    d.add(kDword, 4);
    d.add(kByte, 1);
    d.add(kByte, 1);
    d.add(kWord, 2);
    d.add(kDword, 4);
    d.add(kDword, 4);
    b.address(b.s32(iadd(t, 16)));
    d.add(kDword, 4);
    s.add(d.type(), 20);
    name_offsets.push_back(b.s32(iadd(t, 16)));
    t = iadd(t, 20);
  }
  for (std::int32_t i = 0; i < names; ++i) {
    if (static_cast<std::size_t>(i) >= name_offsets.size()) {
      throw Thrown{"Index " + std::to_string(i) + " out of bounds for length " + std::to_string(name_offsets.size())};
    }
    s.add(counted_unicode(b, name_offsets[static_cast<std::size_t>(i)], "Template Instance Variable Name").type());
  }
  return s;
}

JStruct templates(const JBuffer& b, std::int32_t t) {
  signature(b, "TTBL", t);
  JStruct s("Template Table");
  s.add(kString, 4);
  s.add(kInt, 4);
  t = iadd(t, 8);
  s.add(kInt, 4);
  const std::int32_t n = b.s32(t);
  t = iadd(t, 4);
  for (std::int32_t i = 0; i < n; ++i) {
    const std::int32_t size = b.s32(iadd(t, 4));
    s.add(template_definition(b, t).type());
    t = iadd(t, size);
  }
  return s;
}

/// processProviderElement: the element its signature names, laid where it is; -1 for one Java
/// doesn't know.
std::int32_t provider_element(const JBuffer& b, std::int32_t t, JComponents& comps) {
  struct Element {
    std::string_view signature;
    JStruct (*build)(const JBuffer&, std::int32_t);
    const char* name;
  };
  static constexpr Element kElements[] = {
      {"KEYW", keywords, "Keyword Definition"}, {"LEVL", levels, "Level Definition"},  {"MAPS", maps, "Maps Definition"},
      {"CHAN", channels, "Channel Definition"}, {"EVNT", events, "Event Definition"},  {"OPCO", opcodes, "Opcode Definition"},
      {"TASK", tasks, "Task Definition"},       {"TTBL", templates, "Template Table Definition"}};
  const std::string sig = b.four(t);
  for (const Element& e : kElements) {
    if (sig != e.signature) continue;
    const JStruct s = e.build(b, t);
    b.address(t);
    return comps.add(s.type(), s.length(), e.name, t);
  }
  return -1;
}

}  // namespace

DynamicLayout wevt_components(const ByteAt& byte_at, std::uint64_t address, std::uint64_t space_max, bool big_endian) {
  const JBuffer b(byte_at, address, space_max, big_endian);
  if (!b.magic("CRIM", 0)) return {};
  JComponents comps;
  try {
    try {
      const std::int32_t providers = b.s32(12);
      JStruct header("WEVT_Header");
      header.add(kString, 4);
      header.add(kUint, 4);
      header.add(kShort, 2);
      header.add(kShort, 2);
      header.add(kUint, 4);
      std::int32_t t = comps.add(header.type(), 16, "WEVT_Template Header", 0);
      // The descriptors' one structure, its offset comment from the first.
      JStruct descriptor("Event Provider Descriptor");
      descriptor.add(kGuid, 16);
      b.address(b.s32(iadd(t, 16)));
      descriptor.add(kDword, 4);
      (void)b.s32(t);
      const JType descriptors = array_of(descriptor.type(), providers);
      b.address(t);
      t = comps.add(descriptors, imul(20, providers), "Array of Event Provider Descriptors", t);
      // Only the provider straight after them, wherever the descriptors say theirs are.
      signature(b, "WEVT", t);
      JStruct provider("Event Provider");
      provider.add(kString, 4);
      provider.add(kUint, 4);
      provider.add(kDword, 4);
      provider.add(kUint, 4);
      const std::int32_t count = b.s32(iadd(t, 12));
      provider.add(kUint, 4);
      const std::int32_t unknown = imul(b.s32(iadd(t, 16)), 4);
      std::vector<std::int32_t> elements;
      for (std::int32_t i = 0; i < count; ++i) {
        const std::int32_t d = iadd(t, iadd(20, imul(8, i)));
        JStruct e("Provider Element Descriptor");
        b.address(b.s32(d));
        e.add(kDword, 4);
        elements.push_back(b.s32(d));
        e.add(kDword, 4);
        provider.add(e.type());
      }
      provider.add(array_of(kDword, unknown / 4), unknown);
      b.address(t);
      t = comps.add(provider.type(), provider.length(), "Event Provider Structure", t);
      for (const std::int32_t element : elements) {
        const std::int32_t last = t;
        t = element;
        if (last < t) {
          const std::int32_t diff = isub(t, last);
          const JType padding = array_of(kByte, diff);
          b.address(last);
          t = comps.add(padding, diff, "padding", last);
        }
        t = provider_element(b, t, comps);
        if (t < 0) return {};
      }
    } catch (const MemoryAccess&) {
      // what's been laid so far
    }
  } catch (const Thrown& e) {
    return {std::nullopt, e.message};
  }
  return {std::move(comps.out), std::nullopt};
}

DynamicLayout mui_components(const ByteAt& byte_at, std::uint64_t address, std::uint64_t space_max, bool big_endian) {
  const JBuffer b(byte_at, address, space_max, big_endian);
  JComponents comps;
  if (!b.magic("\xcd\xfe\xcd\xfe", 0)) return {std::move(comps.out), std::nullopt};
  try {
    std::int32_t t = comps.add({JType::Kind::Structure, "FILEMUIINFO", 132}, 132, "muiResourceHeader", 0);
    // setArrays: each name's and id's size, a byte at a time after its offset's; what was read of
    // it where memory runs out.
    std::array<std::int32_t, 6> sizes{};
    for (int i = 0; i < 6; ++i) {
      std::uint32_t size = 0;
      try {
        for (int j = 0; j < 4; ++j) {
          (void)b.byte(84 + j + 8 * i);
          const std::uint32_t v = b.byte(88 + j + 8 * i);
          size |= b.big_endian() ? v << (8 * (3 - j)) : v << (8 * j);
        }
      } catch (const MemoryAccess&) {
      }
      sizes[static_cast<std::size_t>(i)] = static_cast<std::int32_t>(size);
    }
    JStruct data("MUIDATA");
    for (std::size_t i = 0; i < sizes.size(); ++i) {
      // Each aligned to 8 where it is in memory.
      std::int32_t padding = 0;
      for (;;) {
        b.address(t);
        if (b.at(t) % 8 == 0) break;
        t = iadd(t, 1);
        ++padding;
      }
      if (padding != 0) data.add(array_of(kByte, padding));
      if (sizes[i] == 0) continue;
      if (i == 1 || i == 3) {
        const JType id = array_of(kByte, sizes[i]);
        t = iadd(t, sizes[i]);
        data.add(id);
      } else {
        data.add(kUnicode, sizes[i]);
        t = iadd(t, sizes[i]);
      }
    }
    b.address(132);
    (void)comps.add(data.type(), data.length(), "muiResourceData", 132);
  } catch (const Thrown& e) {
    return {std::nullopt, e.message};
  }
  return {std::move(comps.out), std::nullopt};
}

std::optional<std::int64_t> components_length(const std::optional<std::vector<DynamicComponent>>& components) {
  if (!components || components->empty()) return std::nullopt;
  return static_cast<std::int64_t>(components->back().offset) + components->back().length;
}

}  // namespace geryon::program
