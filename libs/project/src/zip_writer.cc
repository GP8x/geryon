#include "zip_writer.hh"

#include <zlib.h>

#include <array>
#include <cstring>
#include <ctime>
#include <memory>

namespace geryon::project::detail {

namespace {

constexpr std::uint64_t kMax32 = 0xFFFFFFFFu;
constexpr std::uint32_t kFlags = 0x0808;

void le16(std::vector<std::uint8_t>& b, std::uint32_t v) {
  b.push_back(static_cast<std::uint8_t>(v));
  b.push_back(static_cast<std::uint8_t>(v >> 8));
}
void le32(std::vector<std::uint8_t>& b, std::uint32_t v) {
  for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}
void le64(std::vector<std::uint8_t>& b, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) b.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}

// ZipEntry.setTime's DOS time, in the local time zone as Java's is.
std::uint32_t dos_time(std::int64_t ms) {
  const std::time_t secs = static_cast<std::time_t>(ms / 1000);
  std::tm t{};
  localtime_r(&secs, &t);
  if (t.tm_year < 80) return (1u << 21) | (1u << 16);  // 1980-01-01
  return static_cast<std::uint32_t>(((t.tm_year - 80) << 25) | ((t.tm_mon + 1) << 21) | (t.tm_mday << 16) | (t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec >> 1));
}

}  // namespace

ZipWriter::~ZipWriter() {
  if (out_ != nullptr) std::fclose(out_);
}

Result<std::unique_ptr<ZipWriter>> ZipWriter::create(const std::filesystem::path& path) {
  std::unique_ptr<ZipWriter> w(new ZipWriter());
  w->out_ = std::fopen(path.c_str(), "wb");
  if (w->out_ == nullptr) return fail(Errc::Io, "can't write " + path.string());
  return w;
}

Result<void> ZipWriter::put(const void* data, std::size_t n) {
  if (n != 0 && std::fwrite(data, 1, n, out_) != n) return fail(Errc::Io, "the archive couldn't be written (disk full?)");
  at_ += n;
  return {};
}

template <typename Feed>
Result<void> ZipWriter::write_entry(const std::string& name, std::int64_t mtime, Feed&& feed) {
  Central c;
  c.name = name;
  c.dos_time = dos_time(mtime);
  c.offset = at_;
  c.jar_magic = central_.empty();  // JarOutputStream marks the first entry
  // The local header: version 20, flags 8 (sizes in the descriptor) and 0x800 (UTF-8 names, which
  // Java's UTF-8 ZipCoder sets on every entry), deflated, its CRC and sizes zero until the descriptor.
  std::vector<std::uint8_t> h;
  le32(h, 0x04034b50);
  le16(h, 20);
  le16(h, kFlags);
  le16(h, 8);
  le32(h, c.dos_time);
  le32(h, 0);
  le32(h, 0);
  le32(h, 0);
  le16(h, static_cast<std::uint32_t>(name.size()));
  le16(h, c.jar_magic ? 4 : 0);
  h.insert(h.end(), name.begin(), name.end());
  if (c.jar_magic) {
    le16(h, 0xCAFE);
    le16(h, 0);
  }
  if (auto r = put(h.data(), h.size()); !r) return r;
  z_stream zs{};
  if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) return fail(Errc::Internal, "zlib initialization failed");
  std::unique_ptr<z_stream, decltype(&deflateEnd)> guard(&zs, &deflateEnd);
  std::array<std::uint8_t, 64 * 1024> out{};
  uLong crc = crc32(0, nullptr, 0);
  const auto pump = [&](const std::uint8_t* data, std::size_t n, bool last) -> Result<void> {
    zs.next_in = const_cast<Bytef*>(data);
    zs.avail_in = static_cast<uInt>(n);
    crc = crc32(crc, data, static_cast<uInt>(n));
    c.size += n;
    int rc = Z_OK;
    do {
      zs.next_out = out.data();
      zs.avail_out = static_cast<uInt>(out.size());
      rc = deflate(&zs, last ? Z_FINISH : Z_NO_FLUSH);
      if (rc == Z_STREAM_ERROR) return fail(Errc::Internal, "zlib failed");
      const std::size_t made = out.size() - zs.avail_out;
      if (auto r = put(out.data(), made); !r) return r;
      c.compressed += made;
    } while (zs.avail_out == 0 || (last && rc != Z_STREAM_END));
    return {};
  };
  if (auto r = feed(pump); !r) return r;
  c.crc = static_cast<std::uint32_t>(crc);
  bytes_ += c.size;
  // The data descriptor; ZIP64's 8-byte sizes once either passes 4 GiB (ZipOutputStream).
  std::vector<std::uint8_t> d;
  le32(d, 0x08074b50);
  le32(d, c.crc);
  if (c.size >= kMax32 || c.compressed >= kMax32) {
    le64(d, c.compressed);
    le64(d, c.size);
  } else {
    le32(d, static_cast<std::uint32_t>(c.compressed));
    le32(d, static_cast<std::uint32_t>(c.size));
  }
  if (auto r = put(d.data(), d.size()); !r) return r;
  central_.push_back(std::move(c));
  return {};
}

Result<void> ZipWriter::add(const std::string& name, const std::vector<std::byte>& data, std::int64_t mtime) {
  return write_entry(name, mtime, [&](const auto& pump) { return pump(reinterpret_cast<const std::uint8_t*>(data.data()), data.size(), true); });
}

Result<void> ZipWriter::add_file(const std::string& name, const std::filesystem::path& file, std::int64_t mtime) {
  std::FILE* in = std::fopen(file.c_str(), "rb");
  if (in == nullptr) return fail(Errc::Io, "can't read " + file.string());
  struct Close {
    void operator()(std::FILE* f) const { std::fclose(f); }
  };
  std::unique_ptr<std::FILE, Close> closer(in);
  return write_entry(name, mtime, [&](const auto& pump) -> Result<void> {
    std::vector<std::uint8_t> buf(256 * 1024);
    while (true) {
      const std::size_t n = std::fread(buf.data(), 1, buf.size(), in);
      const bool last = n < buf.size();
      if (std::ferror(in) != 0) return fail(Errc::Io, "can't read " + file.string());
      if (auto r = pump(buf.data(), n, last); !r) return r;
      if (last) return {};
    }
  });
}

Result<void> ZipWriter::finish(const std::string& comment) {
  const std::uint64_t start = at_;
  bool zip64 = central_.size() >= 0xFFFF;
  for (const Central& c : central_) {
    const bool big = c.size >= kMax32 || c.compressed >= kMax32 || c.offset >= kMax32;
    zip64 = zip64 || big;
    std::vector<std::uint8_t> e;
    std::vector<std::uint8_t> extra;
    if (big) {
      le16(extra, 0x0001);
      le16(extra, 24);
      le64(extra, c.size);
      le64(extra, c.compressed);
      le64(extra, c.offset);
    }
    if (c.jar_magic) {
      le16(extra, 0xCAFE);
      le16(extra, 0);
    }
    le32(e, 0x02014b50);
    le16(e, big ? 45 : 20);
    le16(e, big ? 45 : 20);
    le16(e, kFlags);
    le16(e, 8);
    le32(e, c.dos_time);
    le32(e, c.crc);
    le32(e, big ? 0xFFFFFFFFu : static_cast<std::uint32_t>(c.compressed));
    le32(e, big ? 0xFFFFFFFFu : static_cast<std::uint32_t>(c.size));
    le16(e, static_cast<std::uint32_t>(c.name.size()));
    le16(e, static_cast<std::uint32_t>(extra.size()));
    le16(e, 0);
    le16(e, 0);
    le16(e, 0);
    le32(e, 0);
    le32(e, big ? 0xFFFFFFFFu : static_cast<std::uint32_t>(c.offset));
    e.insert(e.end(), c.name.begin(), c.name.end());
    e.insert(e.end(), extra.begin(), extra.end());
    if (auto r = put(e.data(), e.size()); !r) return r;
  }
  const std::uint64_t size = at_ - start;
  zip64 = zip64 || start >= kMax32;
  std::vector<std::uint8_t> end;
  if (zip64) {
    const std::uint64_t record = at_;
    le32(end, 0x06064b50);
    le64(end, 44);
    le16(end, 45);
    le16(end, 45);
    le32(end, 0);
    le32(end, 0);
    le64(end, central_.size());
    le64(end, central_.size());
    le64(end, size);
    le64(end, start);
    le32(end, 0x07064b50);
    le32(end, 0);
    le64(end, record);
    le32(end, 1);
  }
  le32(end, 0x06054b50);
  le16(end, 0);
  le16(end, 0);
  le16(end, zip64 ? 0xFFFF : static_cast<std::uint32_t>(central_.size()));
  le16(end, zip64 ? 0xFFFF : static_cast<std::uint32_t>(central_.size()));
  le32(end, zip64 ? 0xFFFFFFFFu : static_cast<std::uint32_t>(size));
  le32(end, zip64 ? 0xFFFFFFFFu : static_cast<std::uint32_t>(start));
  le16(end, static_cast<std::uint32_t>(comment.size()));
  end.insert(end.end(), comment.begin(), comment.end());
  if (auto r = put(end.data(), end.size()); !r) return r;
  if (std::fclose(out_) != 0) {
    out_ = nullptr;
    return fail(Errc::Io, "the archive couldn't be finished (disk full?)");
  }
  out_ = nullptr;
  return {};
}

}  // namespace geryon::project::detail
