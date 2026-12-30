#include "geryon/db/versions.hh"

#include <algorithm>
#include <charconv>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "bytes.hh"
#include "geryon/db/store.hh"

namespace geryon::db {

namespace {

constexpr std::int32_t kVersionFileMagic = 0x382D3435;  // VersionFile.MAGIC_NUMBER
constexpr std::string_view kParamPrefix = "~VF.";

/// The <n> of <prefix><n>.gbf files in a directory, sorted.
[[nodiscard]] std::vector<int> numbered(const std::filesystem::path& dir, std::string_view prefix) {
  std::vector<int> out;
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
    const std::string name = entry.path().filename().string();
    if (!name.starts_with(prefix) || !name.ends_with(".gbf")) continue;
    const std::string_view digits(name.data() + prefix.size(), name.size() - prefix.size() - 4);
    int n = 0;
    const auto [end, err] = std::from_chars(digits.data(), digits.data() + digits.size(), n);
    if (err == std::errc() && end == digits.data() + digits.size()) out.push_back(n);
  }
  std::ranges::sort(out);
  return out;
}

[[nodiscard]] std::filesystem::path buffer_file(const std::filesystem::path& dir, int version) { return dir / ("db." + std::to_string(version) + ".gbf"); }
[[nodiscard]] std::filesystem::path version_file(const std::filesystem::path& dir, int version) { return dir / ("ver." + std::to_string(version) + ".gbf"); }

/// One VersionFile: its buffer file, the original buffers it holds (by their index in the
/// original), and what it says of the original.
struct VersionFile {
  std::unique_ptr<BufferFile> file;
  std::map<int, int> buffers;  ///< original index -> index here
  std::vector<int> free;       ///< the original's free list
  int original_count = 0;
  std::int64_t original_id = 0, target_id = 0;
  std::map<std::string, std::int32_t> old_parameters;  ///< the original's header parameters
};

[[nodiscard]] Result<std::int32_t> parameter(const BufferFile& f, const std::string& name) {
  const auto it = f.parameters().find(name);
  if (it == f.parameters().end()) return fail(Errc::Parse, f.description() + ": corrupt version file (no " + name + ")");
  return it->second;
}

/// A chain of list buffers (the buffer map, the free list): the next buffer's index at 0, then
/// entries of `entry` bytes from 4 until one that starts -1.
template <class F>
Result<void> read_chain(const BufferFile& f, int first, int entry, F&& take) {
  int index = first;
  for (int guard = 0; guard < 1 << 20; ++guard) {
    auto data = f.buffer(index);
    if (!data) return fail(Errc::Parse, f.description() + ": corrupt version file (a bad list buffer)");
    const detail::Bytes b(*data);
    const int max_offset = static_cast<int>(data->size()) - entry;
    for (int offset = 4;; offset += entry) {
      if (offset > max_offset) break;
      auto v = b.i32(offset);
      if (!v) return std::unexpected(v.error());
      if (*v < 0) return {};
      if (auto r = take(b, offset); !r) return r;
    }
    auto next = b.i32(0);
    if (!next) return std::unexpected(next.error());
    index = *next;
  }
  return fail(Errc::Parse, f.description() + ": corrupt version file (a list without an end)");
}

[[nodiscard]] Result<VersionFile> read_version_file(const std::filesystem::path& path) {
  auto file = BufferFile::open(path);
  if (!file) return std::unexpected(file.error());
  VersionFile out;
  out.file = std::move(*file);
  const BufferFile& f = *out.file;
  auto magic = parameter(f, "~VF.VersionFile");
  if (!magic) return std::unexpected(magic.error());
  if (*magic != kVersionFileMagic) return fail(Errc::Parse, path.string() + ": corrupt version file");
  const auto id = [&](const char* hi, const char* lo) -> Result<std::int64_t> {
    auto h = parameter(f, hi);
    if (!h) return std::unexpected(h.error());
    auto l = parameter(f, lo);
    if (!l) return std::unexpected(l.error());
    return (static_cast<std::int64_t>(*h) << 32) | (static_cast<std::int64_t>(*l) & 0xffffffffLL);
  };
  auto count = parameter(f, "~VF.OrigBufCnt");
  if (!count) return std::unexpected(count.error());
  out.original_count = *count;
  auto original = id("~VF.OriginalIdHi", "~VF.OriginalIdLow");
  if (!original) return std::unexpected(original.error());
  out.original_id = *original;
  auto target = id("~VF.TargetIdHi", "~VF.TargetIdLow");
  if (!target) return std::unexpected(target.error());
  out.target_id = *target;
  auto map_index = parameter(f, "~VF.MapIndex");
  if (!map_index) return std::unexpected(map_index.error());
  if (auto r = read_chain(f, *map_index, 8, [&](const detail::Bytes& b, int offset) -> Result<void> {
        auto from = b.i32(offset);
        auto to = b.i32(offset + 4);
        if (!from || !to) return fail(Errc::Parse, path.string() + ": corrupt version file (bad buffer map)");
        out.buffers.emplace(*from, *to);
        return {};
      });
      !r) {
    return std::unexpected(r.error());
  }
  auto free_index = parameter(f, "~VF.FreeListIndex");
  if (!free_index) return std::unexpected(free_index.error());
  auto free_size = parameter(f, "~VF.FreeListSize");
  if (!free_size) return std::unexpected(free_size.error());
  if (auto r = read_chain(f, *free_index, 4, [&](const detail::Bytes& b, int offset) -> Result<void> {
        auto v = b.i32(offset);
        if (!v) return std::unexpected(v.error());
        out.free.push_back(*v);
        return {};
      });
      !r) {
    return std::unexpected(r.error());
  }
  if (static_cast<int>(out.free.size()) != *free_size) return fail(Errc::Parse, path.string() + ": corrupt version file (bad free list)");
  std::ranges::sort(out.free);
  for (const auto& [name, value] : f.parameters()) {
    if (!name.starts_with(kParamPrefix)) out.old_parameters.emplace(name, value);
  }
  return out;
}

/// VersionFileHandler and LocalManagedBufferFile.get: a buffer from the earliest version file
/// that has it, else free in the original, else the current file's.
class VersionSource final : public BufferSource {
 public:
  VersionSource(std::unique_ptr<BufferFile> current, std::vector<VersionFile> files) : current_(std::move(current)), files_(std::move(files)) {
    for (std::size_t i = 0; i < files_.size(); ++i) {
      for (const auto& [index, at] : files_[i].buffers) map_.try_emplace(index, i, at);
    }
  }
  [[nodiscard]] int buffer_size() const override { return current_->buffer_size(); }
  [[nodiscard]] int buffer_count() const override { return files_.front().original_count; }
  [[nodiscard]] Result<bool> is_empty(int index) const override {
    if (index < 0 || index >= buffer_count()) return fail(Errc::InvalidArgument, "buffer " + std::to_string(index) + " out of range");
    if (map_.contains(index)) return false;
    if (std::ranges::binary_search(files_.front().free, index)) return true;
    return current_->is_empty(index);
  }
  [[nodiscard]] Result<std::span<const std::byte>> buffer(int index) const override {
    if (index < 0 || index >= buffer_count()) return fail(Errc::InvalidArgument, "buffer " + std::to_string(index) + " out of range");
    if (const auto it = map_.find(index); it != map_.end()) return files_[it->second.first].file->buffer(it->second.second);
    if (std::ranges::binary_search(files_.front().free, index)) return fail(Errc::NotFound, "buffer " + std::to_string(index) + " is free");
    return current_->buffer(index);
  }
  [[nodiscard]] const VersionFile& original() const { return files_.front(); }
  [[nodiscard]] const BufferFile& current() const { return *current_; }

 private:
  std::unique_ptr<BufferFile> current_;
  std::vector<VersionFile> files_;
  std::map<int, std::pair<std::size_t, int>> map_;
};

}  // namespace

Result<ItemVersions> item_versions(const std::filesystem::path& db_dir) {
  const std::vector<int> buffers = numbered(db_dir, "db.");
  if (buffers.empty()) return fail(Errc::NotFound, db_dir.string() + " holds no db.<n>.gbf");
  ItemVersions out;
  out.current = buffers.back();
  out.min = out.current;
  const std::vector<int> versions = numbered(db_dir, "ver.");
  for (auto it = versions.rbegin(); it != versions.rend(); ++it) {
    if (*it >= out.min) continue;
    if (*it != out.min - 1) break;
    --out.min;
  }
  return out;
}

Result<std::unique_ptr<BufferFile>> open_version(const std::filesystem::path& db_dir, int version) {
  auto versions = item_versions(db_dir);
  if (!versions) return std::unexpected(versions.error());
  if (version < versions->min || version > versions->current) {
    return fail(Errc::NotFound, "version " + std::to_string(version) + " isn't kept in " + db_dir.string() + " (" + std::to_string(versions->min) + " to " +
                                    std::to_string(versions->current) + ")");
  }
  auto current = BufferFile::open(buffer_file(db_dir, versions->current));
  if (!current) return std::unexpected(current.error());
  if (version == versions->current) return std::move(*current);
  std::vector<VersionFile> files;
  std::int64_t last_target = 0;
  for (int v = version; v < versions->current; ++v) {
    auto vf = read_version_file(version_file(db_dir, v));
    if (!vf) return std::unexpected(vf.error());
    if (!files.empty() && vf->original_id != last_target) return fail(Errc::Parse, db_dir.string() + ": incorrect version file - wrong file ID");
    last_target = vf->target_id;
    files.push_back(std::move(*vf));
  }
  if (last_target != (*current)->file_id()) return fail(Errc::Parse, db_dir.string() + ": incorrect version file - wrong file ID");
  const int block_size = (*current)->block_size();
  auto source = std::make_shared<VersionSource>(std::move(*current), std::move(files));
  const VersionFile& original = source->original();
  return BufferFile::over(*source, source, db_dir.string() + " version " + std::to_string(version), original.original_id, block_size, original.free,
                          original.old_parameters);
}

}  // namespace geryon::db
