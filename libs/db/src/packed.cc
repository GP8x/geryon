#include "geryon/db/packed.hh"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <limits>
#include <vector>

#include "bytes.hh"
#include "geryon/base/mapped_file.hh"
#include "geryon/base/paths.hh"

namespace geryon::db {

namespace {
constexpr std::uint64_t kPackedMagic = 0x2e30212634e92c20ULL;
constexpr int kPackedFormatVersion = 1;
constexpr std::uint8_t kBlockData = 0x77;      // TC_BLOCKDATA: u8 length
constexpr std::uint8_t kBlockDataLong = 0x7a;  // TC_BLOCKDATALONG: i32 length
constexpr std::uint32_t kZipLocalHeader = 0x04034b50;
constexpr std::uint32_t kZipDataDescriptor = 0x08074b50;
constexpr std::uint16_t kZipDeflated = 8;
constexpr std::uint16_t kZipHasDescriptor = 0x0008;
constexpr std::string_view kEntryName = "FOLDER_ITEM";

std::uint32_t le(const detail::Bytes& b, std::int64_t off, int n) {
  std::uint32_t v = 0;
  for (int i = n - 1; i >= 0; --i) v = (v << 8) | *b.u8(off + i);
  return v;
}

struct Parsed {
  PackedHeader header;
  std::int64_t zip_offset = 0;
};

// The object stream: magic AC ED, version 5, then block-data records holding the header
// fields, written by DataOutput (big-endian, strings as u16 length + modified UTF-8).
Result<Parsed> parse_header(const detail::Bytes& b, const std::string& what) {
  auto bad = [&](const std::string& why) { return fail(Errc::Parse, what + ": " + why); };
  if (!b.has(0, 4) || *b.u8(0) != 0xac || *b.u8(1) != 0xed || *b.i16(2) != 5) return bad("not a packed database");
  std::vector<std::byte> block;
  std::int64_t off = 4;
  while (b.has(off, 1)) {
    const std::uint8_t tag = *b.u8(off);
    std::int64_t len = 0;
    if (tag == kBlockData && b.has(off, 2)) {
      len = *b.u8(off + 1);
      off += 2;
    } else if (tag == kBlockDataLong && b.has(off, 5)) {
      len = *b.i32(off + 1);
      off += 5;
    } else {
      break;
    }
    auto s = b.slice(off, len);
    if (!s) return bad("truncated header");
    block.insert(block.end(), s->begin(), s->end());
    off += len;
  }
  const detail::Bytes h(block);
  std::int64_t p = 0;
  auto utf = [&](std::string& out) -> bool {
    auto n = h.i16(p);
    if (!n) return false;
    auto s = h.slice(p + 2, static_cast<std::uint16_t>(*n));
    if (!s) return false;
    out.assign(reinterpret_cast<const char*>(s->data()), s->size());
    p += 2 + static_cast<std::uint16_t>(*n);
    return true;
  };
  Parsed r;
  auto magic = h.i64(p);
  if (!magic || static_cast<std::uint64_t>(*magic) != kPackedMagic) return bad("bad packed-item magic");
  p += 8;
  auto version = h.i32(p);
  if (!version || *version != kPackedFormatVersion) return bad("unsupported packed format version");
  p += 4;
  if (!utf(r.header.item_name) || !utf(r.header.content_type)) return bad("truncated header");
  auto file_type = h.i32(p);
  auto length = h.i64(p + 4);
  if (!file_type || !length || *length < 0) return bad("truncated header");
  r.header.file_type = *file_type;
  r.header.length = *length;
  r.zip_offset = off;
  return r;
}

int scratch_fd(const std::filesystem::path& requested) {
  std::filesystem::path dir = requested.empty() ? paths::user_cache_dir() / "tmp" : requested;
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  int fd = ::open(dir.c_str(), O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
  if (fd < 0) fd = ::memfd_create("geryon-unpacked-db", MFD_CLOEXEC);
  return fd;
}

bool write_all(int fd, const unsigned char* data, std::size_t n) {
  while (n > 0) {
    const ssize_t w = ::write(fd, data, n);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    data += w;
    n -= static_cast<std::size_t>(w);
  }
  return true;
}
}  // namespace

Result<PackedHeader> read_packed_header(const std::filesystem::path& path) {
  auto m = MappedFile::open(path);
  if (!m) return std::unexpected(m.error());
  auto r = parse_header(detail::Bytes((*m)->bytes()), path.string());
  if (!r) return std::unexpected(r.error());
  return r->header;
}

namespace {

void put_be(std::vector<unsigned char>& out, std::uint64_t v, int n) {
  for (int i = n - 1; i >= 0; --i) out.push_back(static_cast<unsigned char>(v >> (8 * i)));
}
void put_le(std::vector<unsigned char>& out, std::uint64_t v, int n) {
  for (int i = 0; i < n; ++i) out.push_back(static_cast<unsigned char>(v >> (8 * i)));
}
/// DataOutput.writeUTF: a big-endian u16 length and the bytes (ASCII names are the same in
/// modified UTF-8).
void put_utf(std::vector<unsigned char>& out, std::string_view s) {
  put_be(out, s.size(), 2);
  out.insert(out.end(), s.begin(), s.end());
}

}  // namespace

Result<void> write_packed(const std::filesystem::path& buffer_file, const std::filesystem::path& out, PackedHeader header) {
  auto m = MappedFile::open(buffer_file);
  if (!m) return std::unexpected(m.error());
  const auto content = (*m)->bytes();
  header.length = static_cast<std::int64_t>(content.size());
  if (header.item_name.size() > 0xffff || header.content_type.size() > 0xffff) return fail(Errc::InvalidArgument, "a packed item's name is too long");

  // The object stream: its magic and version, then the fields as one block of data.
  std::vector<unsigned char> fields;
  put_be(fields, kPackedMagic, 8);
  put_be(fields, kPackedFormatVersion, 4);
  put_utf(fields, header.item_name);
  put_utf(fields, header.content_type);
  put_be(fields, static_cast<std::uint32_t>(header.file_type), 4);
  put_be(fields, static_cast<std::uint64_t>(header.length), 8);
  std::vector<unsigned char> head = {0xac, 0xed, 0x00, 0x05};
  if (fields.size() <= 0xff) {
    head.push_back(kBlockData);
    head.push_back(static_cast<unsigned char>(fields.size()));
  } else {
    head.push_back(kBlockDataLong);
    put_be(head, fields.size(), 4);
  }
  head.insert(head.end(), fields.begin(), fields.end());

  // ZipOutputStream's local header for an entry whose sizes come after it: version 2.0, a data
  // descriptor (bit 3) and UTF-8 names (bit 11), deflated, its time now.
  const std::time_t now = std::time(nullptr);
  std::tm local{};
  localtime_r(&now, &local);
  const auto dos_time = static_cast<std::uint32_t>((local.tm_hour << 11) | (local.tm_min << 5) | (local.tm_sec / 2));
  const auto dos_date = static_cast<std::uint32_t>(((std::max(local.tm_year, 80) - 80) << 9) | ((local.tm_mon + 1) << 5) | local.tm_mday);
  put_le(head, kZipLocalHeader, 4);
  put_le(head, 20, 2);
  put_le(head, kZipHasDescriptor | 0x0800, 2);
  put_le(head, kZipDeflated, 2);
  put_le(head, dos_time, 2);
  put_le(head, dos_date, 2);
  put_le(head, 0, 4);  // CRC, compressed and uncompressed sizes: in the descriptor
  put_le(head, 0, 4);
  put_le(head, 0, 4);
  put_le(head, kEntryName.size(), 2);
  put_le(head, 0, 2);
  head.insert(head.end(), kEntryName.begin(), kEntryName.end());

  const std::filesystem::path tmp = out.string() + ".geryon-tmp";
  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) return fail(Errc::Io, tmp.string() + ": " + std::strerror(errno));
  const auto failed = [&](const std::string& why) {
    ::close(fd);
    std::error_code ec;
    std::filesystem::remove(tmp, ec);
    return fail(Errc::Io, out.string() + ": " + why);
  };
  if (!write_all(fd, head.data(), head.size())) return failed(std::strerror(errno));

  z_stream zs{};
  if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) return failed("zlib initialization failed");
  std::vector<unsigned char> chunk(std::size_t{1} << 20);
  uLong crc = crc32(0L, Z_NULL, 0);
  std::size_t fed = 0;
  int rc = Z_OK;
  while (rc != Z_STREAM_END) {
    if (zs.avail_in == 0 && fed < content.size()) {
      const std::size_t n = std::min<std::size_t>(content.size() - fed, std::numeric_limits<uInt>::max());
      zs.next_in = reinterpret_cast<Bytef*>(const_cast<std::byte*>(content.data() + fed));
      zs.avail_in = static_cast<uInt>(n);
      crc = crc32(crc, zs.next_in, static_cast<uInt>(n));
      fed += n;
    }
    zs.next_out = chunk.data();
    zs.avail_out = static_cast<uInt>(chunk.size());
    rc = deflate(&zs, fed == content.size() && zs.avail_in == 0 ? Z_FINISH : Z_NO_FLUSH);
    if (rc == Z_STREAM_ERROR) break;
    if (!write_all(fd, chunk.data(), chunk.size() - zs.avail_out)) {
      deflateEnd(&zs);
      return failed(std::strerror(errno));
    }
  }
  const std::uint64_t compressed = zs.total_out;
  deflateEnd(&zs);
  if (rc != Z_STREAM_END) return failed("deflating failed");
  if (compressed > 0xffffffffULL || content.size() > 0xffffffffULL) return failed("a packed database over 4 GiB needs ZIP64, which Ghidra's packer doesn't write");

  std::vector<unsigned char> tail;
  put_le(tail, kZipDataDescriptor, 4);
  put_le(tail, static_cast<std::uint32_t>(crc), 4);
  put_le(tail, compressed, 4);
  put_le(tail, content.size(), 4);
  if (!write_all(fd, tail.data(), tail.size())) return failed(std::strerror(errno));
  if (::fsync(fd) != 0) return failed(std::strerror(errno));
  if (::close(fd) != 0) {
    std::error_code ec;
    std::filesystem::remove(tmp, ec);
    return fail(Errc::Io, out.string() + ": " + std::strerror(errno));
  }
  std::error_code ec;
  std::filesystem::rename(tmp, out, ec);
  if (ec) {
    std::filesystem::remove(tmp, ec);
    return fail(Errc::Io, out.string() + ": " + ec.message());
  }
  return {};
}

Result<std::unique_ptr<BufferFile>> unpack(const std::filesystem::path& path, const UnpackOptions& options) {
  const std::string what = path.string();
  auto bad = [&](const std::string& why) { return fail(Errc::Parse, what + ": " + why); };
  auto m = MappedFile::open(path);
  if (!m) return std::unexpected(m.error());
  const detail::Bytes b((*m)->bytes());
  auto parsed = parse_header(b, what);
  if (!parsed) return std::unexpected(parsed.error());
  const auto& header = parsed->header;
  if (static_cast<std::uint64_t>(header.length) > options.max_size) {
    return fail(Errc::Unsupported, what + ": content of " + std::to_string(header.length) + " bytes exceeds the limit");
  }

  // ZIP local file header.
  const std::int64_t z = parsed->zip_offset;
  if (!b.has(z, 30) || le(b, z, 4) != kZipLocalHeader) return bad("no ZIP entry after the header");
  const auto flags = static_cast<std::uint16_t>(le(b, z + 6, 2));
  const auto method = static_cast<std::uint16_t>(le(b, z + 8, 2));
  const std::uint32_t header_crc = le(b, z + 14, 4);
  const auto name_length = static_cast<std::int64_t>(le(b, z + 26, 2));
  const auto extra_length = static_cast<std::int64_t>(le(b, z + 28, 2));
  auto name = b.slice(z + 30, name_length);
  if (!name) return bad("truncated ZIP header");
  if (std::string_view(reinterpret_cast<const char*>(name->data()), name->size()) != kEntryName) {
    return bad("unexpected ZIP entry");
  }
  if (method != kZipDeflated) return bad("ZIP entry is not deflated");
  const std::int64_t data_start = z + 30 + name_length + extra_length;
  if (!b.has(data_start, 0)) return bad("truncated ZIP header");

  const int fd = scratch_fd(options.scratch_dir);
  if (fd < 0) return fail(Errc::Io, what + ": no scratch file: " + std::strerror(errno));
  auto close_fd = [&] { ::close(fd); };

  z_stream zs{};
  if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
    close_fd();
    return fail(Errc::Internal, "zlib initialization failed");
  }
  const auto input = b.span().subspan(static_cast<std::size_t>(data_start));
  zs.next_in = reinterpret_cast<Bytef*>(const_cast<std::byte*>(input.data()));
  constexpr std::size_t kMaxFeed = std::numeric_limits<uInt>::max();
  std::size_t fed = std::min(input.size(), kMaxFeed);
  zs.avail_in = static_cast<uInt>(fed);
  std::vector<unsigned char> chunk(std::size_t{1} << 20);
  std::uint64_t total = 0;
  uLong crc = crc32(0L, Z_NULL, 0);
  int rc = Z_OK;
  while (rc != Z_STREAM_END) {
    if (zs.avail_in == 0) {
      if (fed == input.size()) break;
      const std::size_t n = std::min(input.size() - fed, kMaxFeed);
      zs.next_in = reinterpret_cast<Bytef*>(const_cast<std::byte*>(input.data() + fed));
      zs.avail_in = static_cast<uInt>(n);
      fed += n;
    }
    zs.next_out = chunk.data();
    zs.avail_out = static_cast<uInt>(chunk.size());
    rc = inflate(&zs, Z_NO_FLUSH);
    if (rc != Z_OK && rc != Z_STREAM_END) break;
    const std::size_t produced = chunk.size() - zs.avail_out;
    total += produced;
    if (total > static_cast<std::uint64_t>(header.length)) {
      rc = Z_DATA_ERROR;
      break;
    }
    crc = crc32(crc, chunk.data(), static_cast<uInt>(produced));
    if (!write_all(fd, chunk.data(), produced)) {
      inflateEnd(&zs);
      close_fd();
      return fail(Errc::Io, what + ": writing the unpacked file failed: " + std::strerror(errno));
    }
  }
  const std::int64_t data_end = data_start + static_cast<std::int64_t>(zs.total_in);
  inflateEnd(&zs);
  if (rc != Z_STREAM_END) {
    close_fd();
    return bad(total > static_cast<std::uint64_t>(header.length) ? "content longer than recorded" : "corrupt deflate data");
  }
  if (total != static_cast<std::uint64_t>(header.length)) {
    close_fd();
    return bad("content is " + std::to_string(total) + " bytes, expected " + std::to_string(header.length));
  }
  std::uint32_t expected_crc = header_crc;
  if ((flags & kZipHasDescriptor) != 0) {
    std::int64_t d = data_end;
    if (b.has(d, 4) && le(b, d, 4) == kZipDataDescriptor) d += 4;
    if (!b.has(d, 4)) {
      close_fd();
      return bad("truncated ZIP data descriptor");
    }
    expected_crc = le(b, d, 4);
  }
  if (static_cast<std::uint32_t>(crc) != expected_crc) {
    close_fd();
    return bad("CRC mismatch in the packed content");
  }
  return BufferFile::open_fd(fd, what + " (unpacked)");
}

}  // namespace geryon::db
