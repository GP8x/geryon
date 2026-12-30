#pragma once

// The PDB reader's base (ghidra.app.util.bin.format.pdb2.pdbreader): PdbByteReader, which reads
// little-endian values and strings from a record's bytes as Java's does, and the MSF container
// (Msf200 and Msf700: the header page, the stream directory, each stream's pages).

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"

namespace geryon::formats::pdb {

/// PdbException.
class PdbError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// A RuntimeException the reader lets out (a NullPointerException, an IndexOutOfBoundsException),
/// by its class's simple name: nothing that catches PdbException or IOException catches it.
class PdbRuntimeError : public std::runtime_error {
 public:
  PdbRuntimeError(std::string java_class, const std::string& message) : std::runtime_error(message), type(std::move(java_class)) {}
  std::string type;
};

/// PdbByteReader: over a copy of some bytes, with an index into them. Strings decode with the
/// reader options' charsets (UTF-8 for one byte, UTF-16LE for wide), as Java's String decodes.
class PdbByteReader {
 public:
  PdbByteReader() = default;
  explicit PdbByteReader(std::vector<std::uint8_t> bytes) : bytes_(std::move(bytes)) {}

  void reset() { index_ = 0, align_marker_ = 0; }
  [[nodiscard]] int remaining() const { return limit() - index_; }
  [[nodiscard]] int index() const { return index_; }
  [[nodiscard]] int limit() const { return static_cast<int>(bytes_.size()); }
  /// setIndex: ignored outside [0, limit).
  void set_index(int index) {
    if (index >= 0 && index < limit()) index_ = index;
  }
  [[nodiscard]] bool has_more() const { return index_ < limit(); }
  /// hasMoreNonPad: a byte left that isn't LF_PAD (0xf1 or more).
  [[nodiscard]] bool has_more_non_pad() const { return has_more() && bytes_[static_cast<std::size_t>(index_)] <= 0xf0; }

  std::uint8_t unsigned_byte();
  std::int16_t short_value();
  std::uint16_t unsigned_short();
  std::int32_t int_value();
  std::uint32_t unsigned_int();
  std::int64_t long_value();
  std::uint64_t unsigned_long();
  /// parseVarSizedInt (16 or 32 bits, signed), parseVarSizedUInt (8, 16, 32), parseVarSizedOffset
  /// (16 or 32, unsigned), parseVarSizedCount (16 unsigned, 32 signed).
  std::int32_t var_sized_int(int bits);
  std::int64_t var_sized_uint(int bits);
  std::int64_t var_sized_offset(int bits);
  std::int32_t var_sized_count(int bits);
  std::vector<std::uint8_t> bytes(int count);
  std::vector<std::uint8_t> bytes_remaining();
  std::vector<std::uint8_t> short_length_prefixed_bytes();
  PdbByteReader sub_reader(int length) { return PdbByteReader(bytes(length)); }
  /// parseGUID: Data1, Data2, Data3 little-endian, then Data4's eight bytes.
  struct Guid {
    std::uint32_t data1 = 0;
    std::uint16_t data2 = 0, data3 = 0;
    std::uint8_t data4[8] = {};
    /// GUID.toString: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", lower case (NumericUtilities'
    /// toPaddedHexString).
    [[nodiscard]] std::string str() const;
    friend bool operator==(const Guid&, const Guid&) = default;
  };
  Guid guid();
  /// parseNullTerminatedString and parseByteLengthPrefixedString in UTF-8, the wide one in UTF-16LE.
  /// A null-terminated one read from past the end is Java's StringIndexOutOfBoundsException.
  std::string null_terminated_string();
  std::string byte_length_prefixed_string();
  std::string null_terminated_wide_string();
  void mark_align(int marker) { align_marker_ = marker; }
  /// align4: to a multiple of 4 past the marker; the padding skipped.
  int align4();
  /// skipPadding: the LF_PAD bytes (0xf0 and up).
  int skip_padding();
  /// skip: as far as there is.
  void skip(int count);

 private:
  void check(int needed) const;
  [[nodiscard]] int null_terminator(int width) const;
  std::vector<std::uint8_t> bytes_;
  int index_ = 0;
  int align_marker_ = 0;
};

/// One MSF stream: its length and pages.
struct MsfStream {
  std::int32_t length = -1;
  std::vector<std::int32_t> pages;
};

/// Msf200 and Msf700, parsed (MsfParser.parse and deserialize).
class Msf {
 public:
  /// A PdbError where neither header is there or the layout is bad, an IoError where reading fails.
  [[nodiscard]] static std::unique_ptr<Msf> parse(ByteProvider provider);

  [[nodiscard]] int version() const { return version_; }  ///< 200 or 700
  [[nodiscard]] int page_size() const { return page_size_; }
  [[nodiscard]] int num_pages() const { return num_pages_; }
  [[nodiscard]] int num_streams() const { return static_cast<int>(streams_.size()); }
  /// getStream: none for a nil slot.
  [[nodiscard]] const MsfStream* stream(int number) const;
  /// MsfStream.read: `count` bytes from `offset`; an IoError past the end.
  [[nodiscard]] std::vector<std::uint8_t> read(const MsfStream& stream, std::int32_t offset, std::int32_t count) const;
  /// The whole stream.
  [[nodiscard]] std::vector<std::uint8_t> read_all(int number) const;

 private:
  void read_pages(std::int32_t page, std::int32_t offset, std::int32_t count, std::uint8_t* out) const;
  void configure();
  [[nodiscard]] std::int32_t ceil_pages(std::int32_t length) const { return static_cast<std::int32_t>((static_cast<std::int64_t>(length) + page_size_ - 1) >> log2_page_size_); }
  void page_numbers(PdbByteReader& r, MsfStream& s) const;

  ByteProvider provider_;
  int version_ = 700;
  std::int32_t page_size_ = 0x1000;
  int log2_page_size_ = 12;
  std::int32_t num_pages_ = 1;
  std::vector<std::optional<MsfStream>> streams_;
};

}  // namespace geryon::formats::pdb
