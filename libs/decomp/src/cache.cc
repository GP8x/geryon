#include "geryon/decomp/cache.hh"

#include <zlib.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <vector>

#include "geryon/base/file.hh"
#include "geryon/base/hash.hh"

namespace geryon::decomp {

namespace {

constexpr std::string_view kMagic = "GDC1";

void put_u64(std::string& out, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) out += static_cast<char>((v >> (8 * i)) & 0xff);
}

std::uint64_t get_u64(std::string_view in) {
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(static_cast<std::uint8_t>(in[static_cast<std::size_t>(i)])) << (8 * i);
  return v;
}

}  // namespace

std::string cache_key(std::initializer_list<std::string_view> parts) {
  Sha256 hash;
  for (const std::string_view part : parts) {
    hash.update(part);
    hash.update(std::string_view("\0", 1));
  }
  std::string out;
  char hex[3];
  for (const std::uint8_t b : hash.finish()) {
    std::snprintf(hex, sizeof hex, "%02x", b);
    out += hex;
    if (out.size() == 32) break;
  }
  return out;
}

DecompileCache::DecompileCache(std::filesystem::path root, std::string_view key, std::uint64_t limit)
    : root_(std::move(root)), dir_(root_ / std::string(key)), limit_(limit) {
  std::error_code ec;
  std::filesystem::create_directories(dir_, ec);
}

std::filesystem::path DecompileCache::file_of(program::Address entry, std::string_view variant) const {
  char name[32];
  std::snprintf(name, sizeof name, "%016llx", static_cast<unsigned long long>(entry.offset));
  std::string file = entry.space->name + "-" + name;
  if (!variant.empty()) file += "-" + cache_key({variant});
  return dir_ / file;
}

std::optional<Decompiled> DecompileCache::find(program::Address entry, std::string_view variant) const {
  const std::filesystem::path path = file_of(entry, variant);
  std::ifstream in(path, std::ios::binary);
  if (!in) return std::nullopt;
  std::string file((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  constexpr std::size_t kHeader = kMagic.size() + 16;
  if (file.size() < kHeader || !std::string_view(file).starts_with(kMagic)) return std::nullopt;
  const std::uint64_t output = get_u64(std::string_view(file).substr(kMagic.size()));
  const std::uint64_t error = get_u64(std::string_view(file).substr(kMagic.size() + 8));
  std::string raw(static_cast<std::size_t>(output + error), '\0');
  uLongf size = raw.size();
  if (::uncompress(reinterpret_cast<Bytef*>(raw.data()), &size, reinterpret_cast<const Bytef*>(file.data() + kHeader), file.size() - kHeader) != Z_OK || size != raw.size()) {
    return std::nullopt;
  }
  // It's been wanted: it goes after what hasn't.
  std::error_code ec;
  std::filesystem::last_write_time(path, std::filesystem::file_time_type::clock::now(), ec);
  Decompiled out;
  out.error = raw.substr(static_cast<std::size_t>(output));
  raw.resize(static_cast<std::size_t>(output));
  out.output = std::move(raw);
  return out;
}

void DecompileCache::store(program::Address entry, const Decompiled& done, std::string_view variant) {
  if (limit_ == 0) return;
  std::string raw = done.output + done.error;
  uLongf size = ::compressBound(raw.size());
  std::string out(kMagic);
  put_u64(out, done.output.size());
  put_u64(out, done.error.size());
  const std::size_t header = out.size();
  out.resize(header + size);
  if (::compress2(reinterpret_cast<Bytef*>(out.data() + header), &size, reinterpret_cast<const Bytef*>(raw.data()), raw.size(), Z_BEST_SPEED) != Z_OK) return;
  out.resize(header + size);
  if (!write_file_atomic(file_of(entry, variant), out)) return;
  if ((written_ += out.size()) >= std::max<std::uint64_t>(limit_ / 16, 1)) trim();
}

void DecompileCache::trim() {
  const std::unique_lock<std::mutex> lock(trimming_, std::try_to_lock);
  if (!lock.owns_lock()) return;
  written_ = 0;
  struct File {
    std::filesystem::path path;
    std::filesystem::file_time_type time;
    std::uint64_t size = 0;
  };
  std::vector<File> files;
  std::uint64_t total = 0;
  std::error_code ec;
  for (auto it = std::filesystem::recursive_directory_iterator(root_, ec); !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
    if (!it->is_regular_file(ec)) continue;
    const std::uint64_t size = it->file_size(ec);
    const auto time = it->last_write_time(ec);
    if (ec) continue;
    files.push_back({it->path(), time, size});
    total += size;
  }
  if (total <= limit_) return;
  std::ranges::sort(files, {}, &File::time);
  // Down to where it needn't happen again soon.
  const std::uint64_t target = limit_ / 8 * 7;
  for (const File& f : files) {
    if (total <= target) break;
    if (std::filesystem::remove(f.path, ec)) total -= f.size;
  }
}

}  // namespace geryon::decomp
