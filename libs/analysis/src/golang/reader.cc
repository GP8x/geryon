// MemoryByteProvider over the program's default space and the BinaryReader the Go structures are
// read with (ghidra.app.util.bin), as GoRttiMapper reads them.

#include <cstdio>

#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "golang.hh"

namespace geryon::analysis::golang {

namespace {

std::string unsigned_text(std::uint64_t v) { return std::to_string(v); }

std::string hex_text(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

[[noreturn]] void eof(const std::string& message) { throw formats::JavaIoError("java.io.EOFException", message); }

}  // namespace

MemoryProvider::MemoryProvider(Manager& manager) : m_(manager) {
  const program::Program& p = manager.program();
  space_ = p.addresses().default_space();
  // findAddressSpaceMax: the end of the last of memory's ranges in the space.
  for (const program::MemoryBlock& b : p.blocks()) {
    if (b.start.space != space_ || b.length == 0) continue;
    const std::uint64_t last = b.start.offset + b.length - 1;
    if (empty_ || last > max_offset_) max_offset_ = last;
    empty_ = false;
  }
}

void MemoryProvider::ensure_bounds(std::uint64_t index, std::uint64_t length) const {
  if (length > INT32_MAX) throw IoError("Unable to read more than Integer.MAX_VALUE bytes in one operation: " + unsigned_text(length));
  if (index == 0 && length == 0) return;
  if (empty_ || index > max_offset_) eof("Invalid index: " + unsigned_text(index));
  const std::uint64_t remaining = max_offset_ - index;
  if (length != 0 && length - 1 > remaining) eof("Unable to read past EOF: " + unsigned_text(index) + ", " + std::to_string(length));
}

std::uint8_t MemoryProvider::byte(std::uint64_t index) const {
  ensure_bounds(index, 1);
  const Address a{space_, index};
  const std::vector<std::uint8_t> b = m_.model().bytes(a, 1);
  if (b.empty()) throw IoError("Unable to read bytes at " + program::ghidra_address_string(a));
  return b[0];
}

std::vector<std::uint8_t> MemoryProvider::bytes(std::uint64_t index, std::uint64_t length) const {
  ensure_bounds(index, length);
  const Address a{space_, index};
  if (length == 0) {
    // Memory.getBytes of nothing still wants the address in initialized memory.
    const program::MemoryBlock* b = m_.program().block_at(a);
    if (b == nullptr || !b->initialized()) throw IoError("Unable to read bytes at " + program::ghidra_address_string(a));
    return {};
  }
  std::vector<std::uint8_t> out = m_.model().bytes(a, static_cast<int>(length));
  if (out.empty()) throw IoError("Unable to read bytes at " + program::ghidra_address_string(a));
  if (out.size() != length) throw IoError("Unable to read " + std::to_string(length) + " bytes at index " + unsigned_text(index));
  return out;
}

std::int64_t Reader::value(std::uint64_t at, int length, bool is_unsigned) const {
  if (length < 1 || length > 8) throw JavaError("IndexOutOfBoundsException", "Index " + std::to_string(length) + " out of bounds for length 9");
  const std::vector<std::uint8_t> b = p_->bytes(at, static_cast<std::uint64_t>(length));
  std::uint64_t v = 0;
  for (int i = 0; i < length; ++i) v = (v << 8) | b[static_cast<std::size_t>(little_ ? length - 1 - i : i)];
  if (!is_unsigned && length < 8 && (v >> (length * 8 - 1)) != 0) v |= ~0ULL << (length * 8);
  return static_cast<std::int64_t>(v);
}

std::int64_t Reader::next_value(int length, bool is_unsigned) {
  const std::int64_t v = value(index_, length, is_unsigned);
  index_ += static_cast<std::uint64_t>(length);
  return v;
}

std::uint8_t Reader::next_u8() { return p_->byte(index_++); }

std::uint16_t Reader::next_u16_be() {
  const std::vector<std::uint8_t> b = p_->bytes(index_, 2);
  index_ += 2;
  return static_cast<std::uint16_t>((b[0] << 8) | b[1]);
}

std::uint32_t Reader::next_u32() { return static_cast<std::uint32_t>(next_value(4, true)); }

std::vector<std::uint8_t> Reader::next_bytes(std::uint64_t n) {
  std::vector<std::uint8_t> b = p_->bytes(index_, n);
  index_ += n;
  return b;
}

std::string Reader::next_utf8_string() {
  // readUntilNullTerm: a byte at a time to a NUL.
  std::vector<std::uint8_t> bytes;
  const std::uint64_t start = index_;
  for (std::uint64_t at = start; at >= start; ++at) {
    std::uint8_t b = 0;
    try {
      b = p_->bytes(at, 1)[0];
    } catch (const IoError&) {
      if (bytes.empty()) eof("Attempted to read string at 0x" + hex_text(start));
      break;
    }
    if (b == 0) {
      index_ = start + bytes.size() + 1;
      return program::java_string(bytes, "UTF-8").value_or("");
    }
    bytes.push_back(b);
  }
  eof("Unterminated string at 0x" + hex_text(start) + "..0x" + hex_text(start + bytes.size()));
}

std::string Reader::next_utf8_string(int length) {
  if (length < 0) throw JavaError("IllegalArgumentException", "Invalid charCount: " + std::to_string(length));
  std::vector<std::uint8_t> bytes = next_bytes(static_cast<std::uint64_t>(length));
  while (!bytes.empty() && bytes.back() == 0) bytes.pop_back();
  return program::java_string(bytes, "UTF-8").value_or("");
}

Reader::Leb128 Reader::next_leb128() {
  // LEB128.read: 7 bits a byte, too many for a long an IOException, past the end an EOFException.
  Leb128 out;
  out.offset = index_;
  std::uint64_t value = 0;
  int shift = 0;
  while (true) {
    std::uint8_t b = 0;
    try {
      b = p_->byte(index_);
    } catch (const IoError& e) {
      eof(e.what());
    }
    ++index_;
    ++out.length;
    if (shift == 70 || (shift == 63 && b > 1)) throw IoError("Unsupported LEB128 value, too large to fit in 64bit java long variable");
    value |= static_cast<std::uint64_t>(b & 0x7f) << shift;
    shift += 7;
    if ((b & 0x80) == 0) break;
  }
  out.value = static_cast<std::int64_t>(value);
  return out;
}

std::int32_t Reader::next_uvarint_exact() {
  const Leb128 v = next_leb128();
  // ensureInt32u: InvalidDataException, an IOException.
  if (v.value < 0 || v.value > INT32_MAX) throw IoError("Value out of range for positive java 32 bit unsigned int: " + std::to_string(static_cast<std::uint64_t>(v.value)));
  return static_cast<std::int32_t>(v.value);
}

}  // namespace geryon::analysis::golang
