// The dynamic data types whose layout depends on the bytes under them.

#include "geryon/program/dynamic_types.hh"

namespace geryon::program {

namespace {

/// A BinaryReader over a MemBuffer, from `base` on.
class Reader {
 public:
  Reader(const ByteAt& byte_at, std::int64_t base, std::int64_t pos = 0) : byte_at_(byte_at), base_(base), pos_(pos) {}
  struct Leb {
    std::int64_t value, offset, length;
  };
  [[nodiscard]] std::int64_t pos() const { return pos_; }
  void seek(std::int64_t pos) { pos_ = pos; }
  /// LEB128.read, signed: none where memory ends or the value is too long.
  std::optional<Leb> sleb() {
    const std::int64_t start = pos_;
    std::uint64_t value = 0;
    int shift = 0;
    std::uint8_t next = 0;
    while (true) {
      const auto byte = byte_at_(static_cast<std::uint64_t>(base_ + pos_));
      if (!byte) return std::nullopt;
      ++pos_;
      next = *byte;
      if (shift == 70) return std::nullopt;
      if (shift < 64) value |= static_cast<std::uint64_t>(next & 0x7f) << shift;
      shift += 7;
      if ((next & 0x80) == 0) break;
    }
    if (shift < 64 && (next & 0x40) != 0) value |= ~std::uint64_t{0} << shift;
    return Leb{static_cast<std::int64_t>(value), start, pos_ - start};
  }

 private:
  const ByteAt& byte_at_;
  std::int64_t base_, pos_;
};

struct Group {
  std::int64_t length = 0;        ///< its last component's end
  std::int64_t last_offset = -1;  ///< getLastRelocationOffset
};

/// AndroidElfRelocationGroup's components, `offset` into the table.
std::optional<Group> group(const ByteAt& byte_at, std::int64_t offset, std::int64_t base, std::vector<AndroidRelocationTable::Offset>& offsets) {
  Reader r(byte_at, offset);
  const auto size = r.sleb();
  if (!size) return std::nullopt;
  const auto flags = r.sleb();
  if (!flags) return std::nullopt;
  const bool by_info = (flags->value & 1) != 0, by_delta = (flags->value & 2) != 0, by_addend = (flags->value & 4) != 0, has_addend = (flags->value & 8) != 0;
  int count = 2;
  std::int64_t end = flags->offset + flags->length, delta = 0, reloc = base, last_reloc = 0;
  bool last_is_group = true;  // the last component a group_ one
  if (by_delta) {
    const auto v = r.sleb();
    if (!v) return std::nullopt;
    delta = v->value;
    end = v->offset + v->length;
    ++count;
  }
  for (const bool present : {by_info, by_addend && has_addend}) {
    if (!present) continue;
    const auto v = r.sleb();
    if (!v) return std::nullopt;
    end = v->offset + v->length;
    ++count;
  }
  std::vector<AndroidRelocationTable::Offset> mine;
  if (by_delta && by_info && (!has_addend || by_addend)) {
    reloc += (size->value - 1) * delta;  // no entries of their own
  } else {
    for (int i = 0; i < size->value; ++i) {
      if (by_delta) {
        reloc += delta;
      } else {
        const auto v = r.sleb();
        if (!v) return std::nullopt;
        reloc += v->value;
        mine.push_back({offset + v->offset, reloc});
        end = v->offset + v->length;
        last_is_group = false;
        last_reloc = reloc;
        ++count;
      }
      for (const bool present : {!by_info, has_addend && !by_addend}) {
        if (!present) continue;
        const auto v = r.sleb();
        if (!v) return std::nullopt;
        end = v->offset + v->length;
        last_is_group = false;
        last_reloc = reloc;
        ++count;
      }
    }
  }
  offsets.insert(offsets.end(), mine.begin(), mine.end());
  Group g{end, -1};
  if (count < 3) return g;
  if (by_delta) {
    g.last_offset = base + static_cast<std::int64_t>(static_cast<std::int32_t>(size->value)) * delta;  // its size taken as an int
  } else if (!last_is_group) {
    g.last_offset = last_reloc;
  }
  return g;
}

}  // namespace

std::optional<AndroidRelocationTable> android_relocation_table(const ByteAt& byte_at) {
  for (int i = 0; i < 4; ++i) {
    const auto c = byte_at(static_cast<std::uint64_t>(i));
    if (!c || static_cast<char>(*c) != "APS2"[i]) return std::nullopt;
  }
  Reader r(byte_at, 0, 4);
  const auto count = r.sleb();
  if (!count) return std::nullopt;
  const auto base = r.sleb();
  if (!base) return std::nullopt;
  AndroidRelocationTable table;
  table.length = base->offset + base->length;
  std::int64_t remaining = count->value, group_offset = base->value;
  while (remaining > 0) {
    const std::int64_t offset = static_cast<std::int32_t>(r.pos());  // a 2-GByte MemBuffer at most
    const auto size = r.sleb();
    if (!size) return std::nullopt;
    if (size->value > remaining) break;  // "Group relocation count exceeded total count"
    const auto g = group(byte_at, offset, group_offset, table.offsets);
    if (!g) return std::nullopt;
    table.length = offset + g->length;
    group_offset = g->last_offset;
    if (group_offset < 0) break;
    r.seek(offset + g->length);
    remaining -= size->value;
  }
  return table;
}

std::optional<UnwindInfoLayout> pex64_unwind_info(const ByteAt& byte_at) {
  const auto first = byte_at(0), count_byte = byte_at(2);
  if (!first || !count_byte) return std::nullopt;
  // The flags: the byte, sign-extended, shifted past the 3-bit version.
  const int flags = static_cast<std::int8_t>(static_cast<std::int8_t>(*first) >> 3);
  const int count = static_cast<std::int8_t>(*count_byte);  // getByte: signed
  UnwindInfoLayout out;
  std::int64_t end = 4;  // Version/Flags, SizeOfProlog, CountOfUnwindCodes, FrameRegister/FrameOffset
  if (count > 0) end += 2 * static_cast<std::int64_t>(count);  // UnwindCode[count], 2 bytes each
  const auto aligned = [](std::int64_t at) { return (at + 3) & ~std::int64_t{3}; };
  if ((flags & 1) != 0 || (flags & 2) != 0) {
    const std::int64_t handler = aligned(end);
    out.image_base_offsets.push_back(handler);  // ExceptionHandler
    end = handler + 4;  // and, with an unwind handler, ExceptionData: ulong[0] there
  } else if ((flags & 4) != 0) {
    const std::int64_t chain = aligned(end);
    for (int i = 0; i < 3; ++i) out.image_base_offsets.push_back(chain + 4 * i);  // FunctionStart/End/UnwindInfoAddress
    end = chain + 12;
  }
  out.length = end;
  return out;
}

}  // namespace geryon::program
