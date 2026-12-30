// libFuzzer harness for the Ghidra DB reader (hostile project files).
//
// The first input byte picks how the rest is used:
//   0  a whole buffer file, header included
//   1  buffer contents behind a valid header (block size 512), so the fuzzer works on
//      DBParms, the master table, B-tree nodes, records and chained buffers directly
//   2  a packed database (.gdt/.gzf): object-stream header, ZIP entry, deflate data
// Every reachable table is scanned and every chained buffer read.

#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <string>

#include "geryon/db/database.hh"
#include "geryon/db/packed.hh"

namespace {

constexpr int kBlock = 512;

int memfd_with(const std::string& bytes) {
  const int fd = ::memfd_create("geryon-fuzz", MFD_CLOEXEC);
  if (fd < 0) return -1;
  std::size_t off = 0;
  while (off < bytes.size()) {
    const ssize_t n = ::write(fd, bytes.data() + off, bytes.size() - off);
    if (n <= 0) {
      ::close(fd);
      return -1;
    }
    off += static_cast<std::size_t>(n);
  }
  return fd;
}

void put32(std::string& s, std::uint32_t v) {
  for (int i = 3; i >= 0; --i) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

std::string structured(const std::uint8_t* data, std::size_t size) {
  std::string out;
  put32(out, 0x2f30312c);
  put32(out, 0x34292c2a);
  put32(out, 0);
  put32(out, 1);
  put32(out, 1);  // header format
  put32(out, kBlock);
  put32(out, 0xffffffff);  // no free buffers
  put32(out, 0);           // no parameters
  out.resize(kBlock, '\0');
  constexpr std::size_t kData = kBlock - 5;
  for (std::size_t i = 0, id = 0; i < size && id < 128; i += kData, ++id) {
    out.push_back('\0');
    put32(out, static_cast<std::uint32_t>(id));
    std::string chunk(reinterpret_cast<const char*>(data + i), std::min(kData, size - i));
    chunk.resize(kData, '\0');
    out += chunk;
  }
  return out;
}

void exercise(const geryon::db::Database& db) {
  for (const auto& t : db.tables()) {
    std::uint64_t n = 0;
    (void)db.scan(t, [&](const geryon::db::Record&) { return ++n < 100000; });
  }
  for (int id : db.chained_buffers()) (void)db.read_chained_buffer(id);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 1) return 0;
  const int mode = data[0] % 3;
  ++data;
  --size;
  if (mode == 2) {
    const int fd = memfd_with(std::string(reinterpret_cast<const char*>(data), size));
    if (fd < 0) return 0;
    geryon::db::UnpackOptions options;
    options.scratch_dir = "/dev/shm";
    options.max_size = 16u << 20;
    auto bf = geryon::db::unpack("/proc/self/fd/" + std::to_string(fd), options);
    ::close(fd);
    if (bf) {
      if (auto db = geryon::db::Database::open(std::move(*bf))) exercise(**db);
    }
    return 0;
  }
  const std::string bytes = mode == 0 ? std::string(reinterpret_cast<const char*>(data), size) : structured(data, size);
  const int fd = memfd_with(bytes);
  if (fd < 0) return 0;
  auto bf = geryon::db::BufferFile::open_fd(fd, "fuzz input");
  if (!bf) return 0;
  if (auto db = geryon::db::Database::open(std::move(*bf))) exercise(**db);
  return 0;
}
