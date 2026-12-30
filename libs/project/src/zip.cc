#include "zip.hh"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>

namespace geryon::project::detail {

namespace {

constexpr std::uint32_t kEocd = 0x06054b50;
constexpr std::uint32_t kEocd64 = 0x06064b50;
constexpr std::uint32_t kEocd64Locator = 0x07064b50;
constexpr std::uint32_t kCentral = 0x02014b50;
constexpr std::uint32_t kLocal = 0x04034b50;
constexpr std::uint16_t kZip64Extra = 0x0001;
constexpr std::size_t kMaxEntries = 4'000'000;

class Le {
 public:
  explicit Le(std::span<const std::byte> d) : d_(d) {}
  [[nodiscard]] bool has(std::uint64_t off, std::uint64_t n) const { return off <= d_.size() && n <= d_.size() - off; }
  [[nodiscard]] std::uint64_t get(std::uint64_t off, int n) const {
    std::uint64_t v = 0;
    for (int i = n - 1; i >= 0; --i) v = (v << 8) | static_cast<std::uint8_t>(d_[off + static_cast<std::uint64_t>(i)]);
    return v;
  }
  [[nodiscard]] std::span<const std::byte> span() const { return d_; }

 private:
  std::span<const std::byte> d_;
};

}  // namespace

Result<std::unique_ptr<ZipReader>> ZipReader::open(const std::filesystem::path& path) {
  auto m = MappedFile::open(path);
  if (!m) return std::unexpected(m.error());
  std::unique_ptr<ZipReader> z(new ZipReader);
  z->description_ = path.string();
  z->map_ = std::move(*m);
  if (auto r = z->read_directory(); !r) return std::unexpected(r.error());
  return z;
}

Result<void> ZipReader::read_directory() {
  const Le b(map_->bytes());
  const std::uint64_t size = map_->bytes().size();
  auto bad = [&](const std::string& why) { return fail(Errc::Parse, description_ + ": " + why); };
  if (size < 22) return bad("not a ZIP archive");
  // The end record sits within the last 64 KiB + 22 bytes (its comment is at most 65535).
  std::uint64_t eocd = std::numeric_limits<std::uint64_t>::max();
  const std::uint64_t floor = size > 65557 ? size - 65557 : 0;
  for (std::uint64_t off = size - 22;; --off) {
    if (b.get(off, 4) == kEocd) {
      eocd = off;
      break;
    }
    if (off == floor) break;
  }
  if (eocd == std::numeric_limits<std::uint64_t>::max()) return bad("not a ZIP archive (no end record)");
  std::uint64_t count = b.get(eocd + 10, 2);
  std::uint64_t cd_size = b.get(eocd + 12, 4);
  std::uint64_t cd_offset = b.get(eocd + 16, 4);
  if (eocd >= 20 && b.get(eocd - 20, 4) == kEocd64Locator) {
    const std::uint64_t e64 = b.get(eocd - 20 + 8, 8);
    if (!b.has(e64, 56) || b.get(e64, 4) != kEocd64) return bad("corrupt ZIP64 end record");
    count = b.get(e64 + 32, 8);
    cd_size = b.get(e64 + 40, 8);
    cd_offset = b.get(e64 + 48, 8);
  }
  if (!b.has(cd_offset, cd_size)) return bad("central directory outside the file");
  if (count > kMaxEntries) return bad("too many entries");
  entries_.reserve(static_cast<std::size_t>(count));
  std::uint64_t p = cd_offset;
  for (std::uint64_t i = 0; i < count; ++i) {
    if (!b.has(p, 46) || b.get(p, 4) != kCentral) return bad("corrupt central directory");
    Entry e;
    const auto made_by = static_cast<std::uint16_t>(b.get(p + 4, 2));
    e.method = static_cast<std::uint16_t>(b.get(p + 10, 2));
    e.crc = static_cast<std::uint32_t>(b.get(p + 16, 4));
    e.compressed = b.get(p + 20, 4);
    e.size = b.get(p + 24, 4);
    const std::uint64_t name_len = b.get(p + 28, 2), extra_len = b.get(p + 30, 2), comment_len = b.get(p + 32, 2);
    const auto external = static_cast<std::uint32_t>(b.get(p + 38, 4));
    e.local_header = b.get(p + 42, 4);
    if (!b.has(p + 46, name_len + extra_len + comment_len)) return bad("corrupt central directory");
    const auto name = map_->bytes().subspan(static_cast<std::size_t>(p + 46), static_cast<std::size_t>(name_len));
    e.name.assign(reinterpret_cast<const char*>(name.data()), name.size());
    // ZIP64 sizes and offset, for the fields that overflowed.
    for (std::uint64_t x = p + 46 + name_len; x + 4 <= p + 46 + name_len + extra_len;) {
      const std::uint64_t id = b.get(x, 2), len = b.get(x + 2, 2);
      if (x + 4 + len > p + 46 + name_len + extra_len) break;
      if (id == kZip64Extra) {
        std::uint64_t f = x + 4;
        auto take = [&](std::uint64_t& v) {
          if (v == 0xffffffffu && f + 8 <= x + 4 + len) {
            v = b.get(f, 8);
            f += 8;
          }
        };
        take(e.size);
        take(e.compressed);
        take(e.local_header);
      }
      x += 4 + len;
    }
    e.directory = e.name.ends_with('/');
    const unsigned mode = external >> 16;
    e.symlink = (made_by >> 8) == 3 && (mode & S_IFMT) == S_IFLNK;
    entries_.push_back(std::move(e));
    p += 46 + name_len + extra_len + comment_len;
  }
  return {};
}

Result<void> ZipReader::unpack(const Entry& e, const std::function<bool(const unsigned char*, std::size_t)>& sink) const {
  const Le b(map_->bytes());
  auto bad = [&](const std::string& why) { return fail(Errc::Parse, description_ + ": " + e.name + ": " + why); };
  if (!b.has(e.local_header, 30) || b.get(e.local_header, 4) != kLocal) return bad("corrupt local header");
  const std::uint64_t data = e.local_header + 30 + b.get(e.local_header + 26, 2) + b.get(e.local_header + 28, 2);
  if (!b.has(data, e.compressed)) return bad("data outside the file");
  if (e.method != 0 && e.method != 8) return bad("unsupported compression method " + std::to_string(e.method));

  std::uint64_t written = 0;
  bool longer = false;
  uLong crc = crc32(0L, Z_NULL, 0);
  auto write_out = [&](const unsigned char* p, std::size_t n) -> bool {
    longer = written + n > e.size;
    if (longer || !sink(p, n)) return false;
    crc = crc32(crc, p, static_cast<uInt>(n));
    written += n;
    return true;
  };
  const auto* in = reinterpret_cast<const unsigned char*>(map_->bytes().data() + data);
  bool ok = true;
  if (e.method == 0) {
    if (e.compressed != e.size) ok = false;
    for (std::uint64_t off = 0; ok && off < e.size; off += 1 << 20) {
      ok = write_out(in + off, static_cast<std::size_t>(std::min<std::uint64_t>(1 << 20, e.size - off)));
    }
  } else {
    z_stream zs{};
    ok = inflateInit2(&zs, -MAX_WBITS) == Z_OK;
    std::vector<unsigned char> chunk(1 << 20);
    std::uint64_t fed = 0;
    int rc = Z_OK;
    while (ok && rc != Z_STREAM_END) {
      if (zs.avail_in == 0 && fed < e.compressed) {
        const auto n = std::min<std::uint64_t>(e.compressed - fed, std::numeric_limits<uInt>::max());
        zs.next_in = const_cast<Bytef*>(in + fed);
        zs.avail_in = static_cast<uInt>(n);
        fed += n;
      }
      zs.next_out = chunk.data();
      zs.avail_out = static_cast<uInt>(chunk.size());
      rc = inflate(&zs, Z_NO_FLUSH);
      if (rc != Z_OK && rc != Z_STREAM_END) {
        ok = false;
        break;
      }
      const std::size_t produced = chunk.size() - zs.avail_out;
      if (produced == 0 && rc != Z_STREAM_END && zs.avail_in == 0 && fed >= e.compressed) ok = false;
      if (ok && produced > 0) ok = write_out(chunk.data(), produced);
    }
    inflateEnd(&zs);
  }
  if (!ok || written != e.size || static_cast<std::uint32_t>(crc) != e.crc) {
    return bad(longer ? "content longer than recorded" : "corrupt data (length or CRC mismatch)");
  }
  return {};
}

Result<void> ZipReader::extract(const Entry& e, const std::filesystem::path& out, std::uint64_t& budget) const {
  if (e.size > budget) return fail(Errc::Parse, description_ + ": " + e.name + ": larger than the archive size limit");
  const int fd = ::open(out.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
  if (fd < 0) return fail(Errc::Io, out.string() + ": " + std::strerror(errno));
  auto done = unpack(e, [fd](const unsigned char* p, std::size_t n) {
    while (n > 0) {
      const ssize_t w = ::write(fd, p, n);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) return false;
      p += w;
      n -= static_cast<std::size_t>(w);
    }
    return true;
  });
  ::close(fd);
  if (!done) {
    std::error_code ec;
    std::filesystem::remove(out, ec);
    return done;
  }
  budget -= e.size;
  return {};
}

Result<std::string> ZipReader::read(const Entry& e, std::uint64_t most) const {
  if (e.size > most) return fail(Errc::Parse, description_ + ": " + e.name + ": larger than the archive size limit");
  std::string out;
  auto done = unpack(e, [&out](const unsigned char* p, std::size_t n) {
    out.append(reinterpret_cast<const char*>(p), n);
    return true;
  });
  if (!done) return std::unexpected(done.error());
  return out;
}

}  // namespace geryon::project::detail
