#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include "geryon/decomp/decompiler.hh"
#include "geryon/program/address.hh"

namespace geryon::decomp {

/// Decompiled functions kept on disk, in the user cache directory so that read-only
/// projects and archives are cached too. `key` names the program, the decompiler and its options:
/// each has a directory of its own, so nothing needs invalidating. All programs share the size
/// limit, and the oldest files go first. Safe from any thread.
class DecompileCache {
 public:
  /// `limit` is in bytes.
  DecompileCache(std::filesystem::path root, std::string_view key, std::uint64_t limit);

  /// `variant` tells apart what one function was decompiled with, where it's not the standing
  /// options the key names.
  [[nodiscard]] std::optional<Decompiled> find(program::Address entry, std::string_view variant = {}) const;
  void store(program::Address entry, const Decompiled& done, std::string_view variant = {});
  /// Where this key's results are.
  [[nodiscard]] const std::filesystem::path& directory() const { return dir_; }

 private:
  [[nodiscard]] std::filesystem::path file_of(program::Address entry, std::string_view variant) const;
  void trim();

  std::filesystem::path root_, dir_;
  std::uint64_t limit_;
  std::mutex trimming_;
  std::atomic<std::uint64_t> written_ = 0;  ///< since the last trim
};

/// A cache key: what the pieces hash to.
[[nodiscard]] std::string cache_key(std::initializer_list<std::string_view> parts);

}  // namespace geryon::decomp
