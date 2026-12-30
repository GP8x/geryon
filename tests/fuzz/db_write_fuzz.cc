// libFuzzer harness for the database writer on a hostile file: a program someone sent
// you, opened and edited. The input is a buffer file behind a valid header; every table gets
// records put, replaced and removed, and whatever the file claims, the writer must give errors
// and never touch memory outside its buffers.

#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <string>

#include "geryon/db/store.hh"
#include "geryon/db/writer.hh"

namespace {

constexpr int kBlock = 512;

void put32(std::string& s, std::uint32_t v) {
  for (int i = 3; i >= 0; --i) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

std::string file_of(const std::uint8_t* data, std::size_t size) {
  std::string out;
  put32(out, 0x2f30312c);
  put32(out, 0x34292c2a);
  put32(out, 0);
  put32(out, 1);
  put32(out, 1);  // header format
  put32(out, kBlock);
  put32(out, 0xffffffffU);  // no free buffers
  put32(out, 0);            // no parameters
  out.resize(kBlock, '\0');
  // Every block gets a clean prefix, so the fuzzer works on what's inside the buffers.
  const std::size_t room = kBlock - 5;
  for (std::size_t at = 0, n = 0; at < size; at += room, ++n) {
    out.append(1, '\0');
    put32(out, static_cast<std::uint32_t>(n));
    const std::size_t take = std::min(room, size - at);
    out.append(reinterpret_cast<const char*>(data + at), take);
    out.append(room - take, '\0');
  }
  return out;
}

using namespace geryon;

db::Value value_for(const db::FieldType& type, std::uint64_t n) {
  db::Value v;
  v.kind = type.kind;
  v.integer = static_cast<std::int64_t>(n);
  if (type.kind == db::FieldKind::Fixed10) v.bytes.assign(10, static_cast<char>(n));
  if (type.kind == db::FieldKind::String || type.kind == db::FieldKind::Binary) v.bytes.assign(n % 700, 'x');
  return v;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 16 || size > 1 << 20) return 0;
  const std::string bytes = file_of(data, size);
  const int fd = ::memfd_create("geryon-fuzz", MFD_CLOEXEC);
  if (fd < 0) return 0;
  if (::write(fd, bytes.data(), bytes.size()) != static_cast<ssize_t>(bytes.size())) {
    ::close(fd);
    return 0;
  }
  auto file = db::BufferFile::open_fd(fd, "fuzz");
  if (!file) return 0;
  auto store = db::Store::open(std::move(*file));
  if (!store) return 0;
  auto writer = db::Writer::open(std::move(*store));
  if (!writer) return 0;
  db::Writer& w = **writer;
  std::vector<db::TableInfo> tables = w.tables();
  for (const db::TableInfo& t : tables) {
    if (t.is_index()) continue;
    if (!w.begin()) continue;
    bool failed = false;
    for (std::uint64_t n = 0; n < 40 && !failed; ++n) {
      db::Record r;
      r.key = value_for(t.schema.key, n * 3);
      for (const db::Column& c : t.schema.columns) r.values.push_back(value_for(c.type, n));
      failed = !w.put(t.name, r) || !w.erase(t.name, value_for(t.schema.key, n)) || !w.get(t.name, r.key);
    }
    if (failed) {
      w.abort();
    } else {
      (void)w.commit();
      (void)w.check();
    }
    if (w.can_undo()) (void)w.undo();
  }
  return 0;
}
