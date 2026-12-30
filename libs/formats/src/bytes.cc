#include "geryon/formats/bytes.hh"

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>

#include "geryon/base/hash.hh"
#include "geryon/base/mapped_file.hh"
#include "geryon/program/data.hh"

namespace geryon::formats {

namespace {

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

std::string decoded(const std::vector<std::byte>& bytes, std::string_view charset) {
  const auto* data = reinterpret_cast<const std::uint8_t*>(bytes.data());
  return program::java_string(std::span(data, bytes.size()), charset).value_or(std::string());
}

}  // namespace

struct ByteProvider::Md5 {
  explicit Md5(std::span<const std::byte> b) : bytes(b) {}
  std::span<const std::byte> bytes;
  std::once_flag once;
  std::string hex;
};

Result<ByteProvider> ByteProvider::open(const std::filesystem::path& path, std::string name) {
  auto mapped = MappedFile::open(path);
  if (!mapped) return std::unexpected(mapped.error());
  std::shared_ptr<const MappedFile> owner(std::move(*mapped));
  ByteProvider p;
  p.bytes_ = owner->bytes();
  p.owner_ = owner;
  std::error_code ec;
  p.path_ = std::filesystem::absolute(path, ec);
  if (ec) p.path_ = path;
  p.name_ = name.empty() ? path.filename().string() : std::move(name);
  p.location_ = p.path_.string();
  p.fsrl_ = "file://" + fsrl_escape(p.location_);
  p.md5_ = std::make_shared<Md5>(p.bytes_);
  return p;
}

ByteProvider ByteProvider::from_bytes(std::vector<std::byte> bytes, std::string name, std::filesystem::path path) {
  auto owner = std::make_shared<const std::vector<std::byte>>(std::move(bytes));
  ByteProvider p;
  p.bytes_ = std::span(*owner);
  p.owner_ = owner;
  p.name_ = std::move(name);
  p.path_ = std::move(path);
  if (!p.path_.empty()) {
    p.location_ = p.path_.string();
    p.fsrl_ = "file://" + fsrl_escape(p.location_);
  }
  p.md5_ = std::make_shared<Md5>(p.bytes_);
  return p;
}

ByteProvider ByteProvider::member(std::uint64_t offset, std::uint64_t length, std::string name, std::string_view type, const std::string& path) const {
  ByteProvider p = slice(offset, length, std::move(name));
  p.path_.clear();
  p.location_ = path;
  p.member_part_ = "|" + std::string(type) + "://" + fsrl_escape(path);
  p.fsrl_ = fsrl_.empty() ? std::string() : fsrl_ + p.member_part_;
  p.md5_ = std::make_shared<Md5>(p.bytes_);
  p.parent_ = std::make_shared<const ByteProvider>(*this);
  return p;
}

ByteProvider ByteProvider::made(std::vector<std::byte> bytes, std::string name, std::string_view type, const std::string& path) const {
  ByteProvider p = from_bytes(std::move(bytes), std::move(name));
  p.location_ = path;
  p.member_part_ = "|" + std::string(type) + "://" + fsrl_escape(path);
  p.fsrl_ = fsrl_.empty() ? std::string() : fsrl_ + p.member_part_;
  p.parent_ = std::make_shared<const ByteProvider>(*this);
  return p;
}

ByteProvider ByteProvider::made(std::span<const std::byte> bytes, std::shared_ptr<const void> owner, std::string name, std::string_view type,
                                const std::string& path) const {
  ByteProvider p;
  p.bytes_ = bytes;
  p.owner_ = std::move(owner);
  p.name_ = std::move(name);
  p.md5_ = std::make_shared<Md5>(p.bytes_);
  p.location_ = path;
  p.member_part_ = "|" + std::string(type) + "://" + fsrl_escape(path);
  p.fsrl_ = fsrl_.empty() ? std::string() : fsrl_ + p.member_part_;
  p.parent_ = std::make_shared<const ByteProvider>(*this);
  return p;
}

std::string ByteProvider::qualified_fsrl() const {
  if (fsrl_.empty() || md5_ == nullptr) return {};
  std::call_once(md5_->once, [&] { md5_->hex = md5_hex(md5_->bytes); });
  const std::string own = "?MD5=" + md5_->hex;
  return parent_ ? parent_->qualified_fsrl() + member_part_ + own : fsrl_ + own;
}

std::string fsrl_escape(std::string_view text) {
  // escapeEncode: below a space, past '~' and % ? | as appendHexEncoded writes them, an ASCII one
  // in lower-case hex, any other as URLEncoder writes it, its UTF-8 bytes in upper-case hex.
  // Java's URLEncoder makes each half of a character past the BMP a '?' ("%3F%3F"), which reads
  // back as nothing like the file's name: here its bytes are kept, as for any other.
  std::string out;
  char buf[8];
  for (const char c : text) {
    const auto u = static_cast<unsigned char>(c);
    if (u < 0x20 || u == 0x7f || c == '%' || c == '?' || c == '|') {
      std::snprintf(buf, sizeof buf, "%%%02x", u);
      out += buf;
    } else if (u >= 0x80) {
      std::snprintf(buf, sizeof buf, "%%%02X", u);
      out += buf;
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string fsrl_unescape(std::string_view text) {
  const auto hex = [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; };
  std::string out;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '%' && i + 2 < text.size() && hex(text[i + 1]) && hex(text[i + 2])) {
      out.push_back(static_cast<char>(std::stoi(std::string(text.substr(i + 1, 2)), nullptr, 16)));
      i += 2;
    } else {
      out.push_back(text[i]);
    }
  }
  return out;
}

std::string java_text(const IoError& e) {
  const auto* typed = dynamic_cast<const JavaIoError*>(&e);
  // An exception made with no message (new EOFException()) prints as its class alone.
  if (typed != nullptr && *e.what() == '\0') return typed->type;
  return (typed != nullptr ? typed->type : std::string("java.io.IOException")) + ": " + e.what();
}

std::string java_simple_name(const IoError& e) {
  const auto* typed = dynamic_cast<const JavaIoError*>(&e);
  if (typed == nullptr) return "IOException";
  const std::size_t dot = typed->type.rfind('.');
  return dot == std::string::npos ? typed->type : typed->type.substr(dot + 1);
}

ByteProvider ByteProvider::slice(std::uint64_t offset, std::uint64_t length, std::string name) const {
  ByteProvider p = *this;
  offset = std::min<std::uint64_t>(offset, bytes_.size());
  p.bytes_ = bytes_.subspan(offset, std::min<std::uint64_t>(length, bytes_.size() - offset));
  p.name_ = std::move(name);
  return p;
}

std::span<const std::byte> ByteProvider::read(std::uint64_t offset, std::uint64_t length) const {
  // FileByteProvider.ensureBounds's messages, an index Java holds negative shown as one.
  if (offset > bytes_.size()) throw IoError("Invalid index: " + std::to_string(static_cast<std::int64_t>(offset)));
  if (length > bytes_.size() - offset) {
    throw IoError("Unable to read past EOF: " + std::to_string(static_cast<std::int64_t>(offset)) + ", " + std::to_string(length));
  }
  return bytes_.subspan(offset, length);
}

std::uint64_t BinaryReader::align(std::uint64_t alignment) {
  if (alignment == 0) return 0;
  const std::uint64_t pad = (alignment - index_ % alignment) % alignment;
  index_ += pad;
  return pad;
}

std::vector<std::byte> BinaryReader::fetch(std::uint64_t at, std::uint64_t n) const {
  if (!unlimited_) {
    const auto b = provider_->read(at, n);
    return {b.begin(), b.end()};
  }
  if ((at >> 63) != 0) throw IoError("Invalid index: " + std::to_string(static_cast<std::int64_t>(at)));
  // Java allocates the whole array first; a size no file could need is its OutOfMemoryError.
  if (n > (std::uint64_t{1} << 31)) throw IoError("Java heap space: " + std::to_string(n) + " bytes");
  std::vector<std::byte> out(static_cast<std::size_t>(n));
  if (at < provider_->length()) {
    const std::uint64_t have = std::min<std::uint64_t>(n, provider_->length() - at);
    const auto b = provider_->read(at, have);
    std::copy(b.begin(), b.end(), out.begin());
  }
  return out;
}

std::byte BinaryReader::byte_at(std::uint64_t at) const {
  if (unlimited_) {
    if ((at >> 63) != 0) throw IoError("Invalid index: " + std::to_string(static_cast<std::int64_t>(at)));
    return at < provider_->length() ? provider_->bytes()[at] : std::byte{0};
  }
  return provider_->read(at, 1)[0];
}

std::uint64_t BinaryReader::value(std::uint64_t at, int size) const {
  const auto b = fetch(at, static_cast<std::uint64_t>(size));
  std::uint64_t v = 0;
  for (int i = 0; i < size; ++i) {
    const auto byte = static_cast<std::uint64_t>(b[little_endian_ ? static_cast<std::size_t>(size - 1 - i) : static_cast<std::size_t>(i)]);
    v = (v << 8) | byte;
  }
  return v;
}

std::uint8_t BinaryReader::u8(std::uint64_t at) const { return static_cast<std::uint8_t>(value(at, 1)); }
std::uint16_t BinaryReader::u16(std::uint64_t at) const { return static_cast<std::uint16_t>(value(at, 2)); }
std::uint32_t BinaryReader::u32(std::uint64_t at) const { return static_cast<std::uint32_t>(value(at, 4)); }
std::uint64_t BinaryReader::u64(std::uint64_t at) const { return value(at, 8); }

std::vector<std::byte> BinaryReader::bytes(std::uint64_t at, std::uint64_t n) const { return fetch(at, n); }

std::string BinaryReader::ascii_string(std::uint64_t at) const {
  // readUntilNullTerm: no NUL before the end is an error, as is nothing to read.
  std::vector<std::byte> out;
  for (std::uint64_t pos = at;; ++pos) {
    if (!valid_index(pos)) {
      throw JavaIoError("java.io.EOFException", out.empty() ? "Attempted to read string at 0x" + hex(at) : "Unterminated string at 0x" + hex(at) + "..0x" + hex(pos));
    }
    const std::byte b = byte_at(pos);
    if (b == std::byte{0}) break;
    out.push_back(b);
  }
  return decoded(out, "US-ASCII");
}

std::string BinaryReader::fixed_ascii_string(std::uint64_t at, std::uint64_t length) const {
  std::vector<std::byte> b = bytes(at, length);
  while (!b.empty() && b.back() == std::byte{0}) b.pop_back();
  return decoded(b, "US-ASCII");
}

std::string BinaryReader::utf8_string(std::uint64_t at) const { return string_in(at, "UTF-8"); }

std::string BinaryReader::string_in(std::uint64_t at, std::string_view charset) const {
  std::vector<std::byte> out;
  for (std::uint64_t pos = at;; ++pos) {
    if (!valid_index(pos)) {
      throw JavaIoError("java.io.EOFException", out.empty() ? "Attempted to read string at 0x" + hex(at) : "Unterminated string at 0x" + hex(at) + "..0x" + hex(pos));
    }
    const std::byte b = byte_at(pos);
    if (b == std::byte{0}) break;
    out.push_back(b);
  }
  return decoded(out, charset);
}

std::string BinaryReader::next_string_in(std::string_view charset) {
  std::string s = string_in(index_, charset);
  std::uint64_t pos = index_;
  while (byte_at(pos) != std::byte{0}) ++pos;
  index_ = pos + 1;
  return s;
}

std::string BinaryReader::next_ascii_string() {
  std::string s = ascii_string(index_);
  // The index moves past the bytes read and the NUL, however they decoded.
  std::uint64_t pos = index_;
  while (byte_at(pos) != std::byte{0}) ++pos;
  index_ = pos + 1;
  return s;
}

std::int64_t BinaryReader::next_leb128(bool is_signed) {
  // LEB128.read: the stream's read() is -1 at the provider's end.
  std::uint64_t value = 0;
  int shift = 0;
  std::uint8_t b = 0;
  while (true) {
    if (!valid_index(index_)) throw JavaIoError("java.io.EOFException", "");
    b = next_u8();
    if (shift == 70 || (!is_signed && shift == 63 && b > 1)) throw IoError("Unsupported LEB128 value, too large to fit in 64bit java long variable");
    if (shift < 64) value |= static_cast<std::uint64_t>(b & 0x7f) << shift;
    shift += 7;
    if ((b & 0x80) == 0) break;
  }
  if (is_signed && shift < 64 && (b & 0x40) != 0) value |= ~std::uint64_t{0} << shift;
  return static_cast<std::int64_t>(value);
}

std::int32_t BinaryReader::next_var_int(bool is_signed) {
  const std::int64_t value = next_leb128(is_signed);
  if (value < INT32_MIN || value > INT32_MAX) {
    throw JavaIoError("ghidra.app.util.bin.InvalidDataException", "Value out of range for java 32 bit signed int: " + std::to_string(value));
  }
  return static_cast<std::int32_t>(value);
}

std::int32_t BinaryReader::next_unsigned_var_int_exact(bool is_signed) {
  const std::int64_t value = next_leb128(is_signed);
  if (value < 0 || value > INT32_MAX) {
    throw JavaIoError("ghidra.app.util.bin.InvalidDataException",
                      "Value out of range for positive java 32 bit unsigned int: " + std::to_string(static_cast<std::uint64_t>(value)));
  }
  return static_cast<std::int32_t>(value);
}

std::string BinaryReader::next_utf8_string() {
  std::string s = utf8_string(index_);
  std::uint64_t pos = index_;
  while (byte_at(pos) != std::byte{0}) ++pos;
  index_ = pos + 1;
  return s;
}

}  // namespace geryon::formats
