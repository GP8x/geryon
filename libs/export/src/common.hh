#pragma once

// What the export formats share: the file written beside its destination, the options, stopping.

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <map>
#include <span>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/export/export.hh"

namespace geryon::exporting::detail {

/// A file written beside its destination and renamed into place once whole.
class AtomicOut {
 public:
  explicit AtomicOut(std::filesystem::path out) : out_(std::move(out)), part_(out_.string() + ".part") { file_.open(part_, std::ios::binary | std::ios::trunc); }
  ~AtomicOut() {
    if (!done_) {
      file_.close();
      std::error_code ec;
      std::filesystem::remove(part_, ec);
    }
  }
  AtomicOut(const AtomicOut&) = delete;
  AtomicOut& operator=(const AtomicOut&) = delete;
  [[nodiscard]] bool ok() const { return file_.good(); }
  void write(std::span<const std::byte> bytes) {
    file_.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    written_ += bytes.size();
  }
  void line(const std::string& text = {}) {
    file_ << text << '\n';
    written_ += text.size() + 1;
  }
  [[nodiscard]] Result<std::uint64_t> commit() {
    file_.close();
    if (!file_) return fail(Errc::Io, "Can't write " + part_.string());
    std::error_code ec;
    std::filesystem::rename(part_, out_, ec);
    if (ec) return fail(Errc::Io, "Can't put the export in place at " + out_.string() + ": " + ec.message());
    done_ = true;
    return written_;
  }

 private:
  std::filesystem::path out_, part_;
  std::ofstream file_;
  bool done_ = false;
  std::uint64_t written_ = 0;
};

struct Options {
  const std::map<std::string, std::string>& map;
  [[nodiscard]] bool flag(const std::string& name, bool fallback) const {
    const auto it = map.find(name);
    if (it == map.end()) return fallback;
    return it->second == "true" || it->second == "1" || it->second == "yes" || it->second == "on";
  }
  [[nodiscard]] std::string text(const std::string& name, const std::string& fallback) const {
    const auto it = map.find(name);
    return it == map.end() ? fallback : it->second;
  }
  [[nodiscard]] std::int64_t number(const std::string& name, std::int64_t fallback) const {
    const auto it = map.find(name);
    if (it == map.end()) return fallback;
    try {
      return std::stoll(it->second, nullptr, 0);
    } catch (const std::exception&) {
      return fallback;
    }
  }
};

inline Result<void> canceled_if(const Request& r, double done) {
  if (r.progress && !r.progress(std::clamp(done, 0.0, 1.0))) return fail(Errc::Canceled, "The export was stopped");
  return {};
}

}  // namespace geryon::exporting::detail
