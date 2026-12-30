#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::formats {

/// What a loader meets reading past what a file holds, or anything else it can't read: Java's
/// IOException out of a ByteProvider or BinaryReader. Loaders catch it where Ghidra's catch
/// IOException, and the loader's entry point turns what's left into an error.
class IoError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// An IoError that's a particular Java exception, by its class's full name
/// ("java.io.EOFException"), where Ghidra shows the class.
class JavaIoError : public IoError {
 public:
  JavaIoError(std::string type_name, const std::string& message) : IoError(message), type(std::move(type_name)) {}
  std::string type;
};

/// Throwable.toString of what an IoError is in Java: "java.io.IOException: <message>", or the
/// JavaIoError's own class (alone where it has no message).
[[nodiscard]] std::string java_text(const IoError& e);
/// Class.getSimpleName of it: "IOException", or the last part of a JavaIoError's class.
[[nodiscard]] std::string java_simple_name(const IoError& e);

/// The bytes being loaded (ByteProvider), read-only and shared, with where they came from.
class ByteProvider {
 public:
  ByteProvider() = default;
  /// The whole file, mapped. `name` is what the program will be called; empty for the file's name.
  [[nodiscard]] static Result<ByteProvider> open(const std::filesystem::path& path, std::string name = {});
  /// Bytes from memory: a test's, a container member's.
  [[nodiscard]] static ByteProvider from_bytes(std::vector<std::byte> bytes, std::string name, std::filesystem::path path = {});
  /// A part of another provider, sharing its bytes (ByteProviderWrapper).
  [[nodiscard]] ByteProvider slice(std::uint64_t offset, std::uint64_t length, std::string name) const;
  /// A file in a container this provider holds, as the container's file system gives it: no path
  /// of its own, but an FSRL under this one's, `type` naming the file system, and its `path` in
  /// the container as its location.
  [[nodiscard]] ByteProvider member(std::uint64_t offset, std::uint64_t length, std::string name, std::string_view type, const std::string& path) const;
  /// A file a container makes rather than holds (a dylib extracted from a dyld cache): `bytes`,
  /// with an FSRL under this provider's as member() gives one.
  [[nodiscard]] ByteProvider made(std::vector<std::byte> bytes, std::string name, std::string_view type, const std::string& path) const;
  /// The same, of bytes `owner` keeps rather than its own (a compressed file's payload, unpacked
  /// once and shared).
  [[nodiscard]] ByteProvider made(std::span<const std::byte> bytes, std::shared_ptr<const void> owner, std::string name, std::string_view type,
                                  const std::string& path) const;

  [[nodiscard]] std::span<const std::byte> bytes() const { return bytes_; }
  [[nodiscard]] std::uint64_t length() const { return bytes_.size(); }
  [[nodiscard]] const std::string& name() const { return name_; }
  /// Where it came from, absolute; empty for bytes from memory and a container's files.
  [[nodiscard]] const std::filesystem::path& path() const { return path_; }
  /// getAbsolutePath: the file's path, or a container's file's path in it.
  [[nodiscard]] const std::string& location() const { return location_; }
  /// getFSRL, as a string without the MD5: "file://" and the path, and for a container's file
  /// "|<type>://" and its path after the container's; empty for bytes from memory.
  [[nodiscard]] const std::string& fsrl() const { return fsrl_; }
  /// The FSRL as a fully qualified one prints, each part with its file's MD5:
  /// "file:///x?MD5=<hex>", "file:///x.a?MD5=<hex>|coff:///m.o?MD5=<hex>" (what
  /// AbstractLibrarySupportLoader's "Loading …" says); empty for bytes from memory. A slice
  /// names the file it's of, as a ByteProviderWrapper does.
  [[nodiscard]] std::string qualified_fsrl() const;
  [[nodiscard]] bool valid_index(std::uint64_t index) const { return index < bytes_.size(); }
  /// `length` bytes from `offset`; IoError if they aren't all there.
  [[nodiscard]] std::span<const std::byte> read(std::uint64_t offset, std::uint64_t length) const;
  /// What keeps the bytes alive, for whatever holds on to bytes() past the provider.
  [[nodiscard]] std::shared_ptr<const void> owner() const { return owner_; }

 private:
  struct Md5;
  std::shared_ptr<const void> owner_;
  std::span<const std::byte> bytes_;
  std::string name_;
  std::filesystem::path path_;
  std::string location_, fsrl_;
  std::shared_ptr<Md5> md5_;                    ///< the MD5 of the file the FSRL names, worked out once
  std::shared_ptr<const ByteProvider> parent_;  ///< a container's file's container
  std::string member_part_;                     ///< a container's file's "|type://path"
};

/// FSUtilities.escapeEncode, for the characters a path may hold that an FSRL can't.
[[nodiscard]] std::string fsrl_escape(std::string_view text);
/// Its escapes undone: "%xx" back to the byte.
[[nodiscard]] std::string fsrl_unescape(std::string_view text);

/// Ghidra's BinaryReader: reads at an index in either byte order, from a provider. Reads past
/// the end throw IoError, as Java's do.
class BinaryReader {
 public:
  BinaryReader(const ByteProvider& provider, bool little_endian, std::uint64_t index = 0)
      : provider_(&provider), little_endian_(little_endian), index_(index) {}
  /// Over UnlimitedByteProviderWrapper: past the end reads as zeros, and only a negative index
  /// (the top bit set) is an error. The ELF loader reads truncated headers this way.
  [[nodiscard]] static BinaryReader unlimited(const ByteProvider& provider, bool little_endian, std::uint64_t index = 0) {
    BinaryReader r(provider, little_endian, index);
    r.unlimited_ = true;
    return r;
  }
  [[nodiscard]] bool is_unlimited() const { return unlimited_; }

  [[nodiscard]] const ByteProvider& provider() const { return *provider_; }
  [[nodiscard]] bool little_endian() const { return little_endian_; }
  void set_little_endian(bool little) { little_endian_ = little; }
  [[nodiscard]] std::uint64_t index() const { return index_; }
  void set_index(std::uint64_t index) { index_ = index; }
  void skip(std::uint64_t n) { index_ += n; }
  /// Moves on to the next multiple of `alignment`; gives how far that was.
  std::uint64_t align(std::uint64_t alignment);
  [[nodiscard]] std::uint64_t length() const { return provider_->length(); }
  [[nodiscard]] bool valid_index(std::uint64_t index) const { return unlimited_ ? (index >> 63) == 0 : provider_->valid_index(index); }
  /// Another reader over the same bytes, at `index`.
  [[nodiscard]] BinaryReader clone(std::uint64_t index) const {
    BinaryReader r(*provider_, little_endian_, index);
    r.unlimited_ = unlimited_;
    return r;
  }

  [[nodiscard]] std::uint8_t u8(std::uint64_t at) const;
  [[nodiscard]] std::uint16_t u16(std::uint64_t at) const;
  [[nodiscard]] std::uint32_t u32(std::uint64_t at) const;
  [[nodiscard]] std::uint64_t u64(std::uint64_t at) const;
  [[nodiscard]] std::int8_t s8(std::uint64_t at) const { return static_cast<std::int8_t>(u8(at)); }
  [[nodiscard]] std::int16_t s16(std::uint64_t at) const { return static_cast<std::int16_t>(u16(at)); }
  [[nodiscard]] std::int32_t s32(std::uint64_t at) const { return static_cast<std::int32_t>(u32(at)); }
  [[nodiscard]] std::int64_t s64(std::uint64_t at) const { return static_cast<std::int64_t>(u64(at)); }
  /// An unsigned value of `size` bytes (1 to 8).
  [[nodiscard]] std::uint64_t value(std::uint64_t at, int size) const;
  [[nodiscard]] std::vector<std::byte> bytes(std::uint64_t at, std::uint64_t n) const;

  std::uint8_t next_u8() { return u8(advance(1)); }
  std::uint16_t next_u16() { return u16(advance(2)); }
  std::uint32_t next_u32() { return u32(advance(4)); }
  std::uint64_t next_u64() { return u64(advance(8)); }
  std::int8_t next_s8() { return s8(advance(1)); }
  std::int16_t next_s16() { return s16(advance(2)); }
  std::int32_t next_s32() { return s32(advance(4)); }
  std::int64_t next_s64() { return s64(advance(8)); }
  std::uint64_t next_value(int size) { return value(advance(static_cast<std::uint64_t>(size)), size); }
  std::vector<std::byte> next_bytes(std::uint64_t n) { return bytes(advance(n), n); }

  /// BinaryReader.readAsciiString: the bytes up to a NUL, as Java's US-ASCII decoding gives them
  /// (anything over 0x7f becomes U+FFFD). No NUL before the end is an IoError.
  [[nodiscard]] std::string ascii_string(std::uint64_t at) const;
  /// readAsciiString(index, length): exactly `length` bytes, less the NULs they end with.
  [[nodiscard]] std::string fixed_ascii_string(std::uint64_t at, std::uint64_t length) const;
  /// readUtf8String: up to a NUL, as UTF-8 with Java's replacement of what isn't.
  [[nodiscard]] std::string utf8_string(std::uint64_t at) const;
  /// readString(index, charset, 1): up to a NUL, decoded as Java decodes `charset` ("UTF-8",
  /// "US-ASCII", "ISO-8859-1" ...).
  [[nodiscard]] std::string string_in(std::uint64_t at, std::string_view charset) const;
  std::string next_ascii_string();
  std::string next_utf8_string();
  /// readNextString(charset, 1).
  std::string next_string_in(std::string_view charset);

  /// readNext(LEB128::unsigned or ::signed): LEB128.read as Java's long, through the reader's
  /// input stream. Past the end is a java.io.EOFException, a value too large for a long an
  /// IOException. Where it stops short, the index is past what was read.
  std::int64_t next_leb128(bool is_signed);
  /// readNextVarInt: one that has to fit Java's int (ensureInt32s's InvalidDataException).
  std::int32_t next_var_int(bool is_signed);
  /// readNextUnsignedVarIntExact: one that has to be an int of 0 or more (ensureInt32u's).
  std::int32_t next_unsigned_var_int_exact(bool is_signed);

 private:
  std::uint64_t advance(std::uint64_t n) {
    const std::uint64_t at = index_;
    index_ += n;
    return at;
  }

  /// The bytes at `at`, zeros past the end when unlimited.
  [[nodiscard]] std::vector<std::byte> fetch(std::uint64_t at, std::uint64_t n) const;
  [[nodiscard]] std::byte byte_at(std::uint64_t at) const;

  const ByteProvider* provider_;
  bool little_endian_;
  std::uint64_t index_;
  bool unlimited_ = false;
};

}  // namespace geryon::formats
