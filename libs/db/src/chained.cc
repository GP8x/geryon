#include "chained.hh"

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string>

#include "bytes.hh"
#include "geryon/db/database.hh"

namespace geryon::db::detail {

#include "xor_mask.inc"

namespace {

constexpr std::uint8_t kIndexNode = 8;
constexpr std::uint8_t kDataNode = 9;
// First buffer: type(1) length(4), then data (single buffer) or next-index(4) + ids.
constexpr int kLengthOffset = 1;
constexpr int kNextIndexOffset = 5;
constexpr int kIndexBase = 9;
constexpr int kSingleDataBase = 5;
constexpr int kIndexedDataBase = 1;

std::unexpected<Error> corrupt(int id, const std::string& why) {
  return fail(Errc::Parse, "chained buffer " + std::to_string(id) + ": " + why);
}

void unmask(std::byte* data, std::size_t n) {
  // The mask position restarts in every data buffer.
  for (std::size_t i = 0; i < n; ++i) data[i] ^= static_cast<std::byte>(kXorMask[i % kXorMask.size()]);
}
}  // namespace

Result<std::vector<std::byte>> read_chained(const BufferSource& file, int first_id, std::size_t max_size) {
  auto first = file.buffer(first_id);
  if (!first) return std::unexpected(first.error());
  const Bytes head(*first);
  const std::uint8_t type = *head.u8(0);
  const std::int32_t stored = *head.i32(kLengthOffset);
  const bool masked = stored < 0;
  const auto size = static_cast<std::size_t>(stored & 0x7fffffff);
  if (size > max_size) return corrupt(first_id, "size " + std::to_string(size) + " exceeds the limit");
  const int buffer_size = file.buffer_size();

  std::vector<std::byte> out(size);
  if (type == kDataNode) {
    if (size > static_cast<std::size_t>(buffer_size - kSingleDataBase)) {
      return corrupt(first_id, "size exceeds a single buffer");
    }
    auto data = *head.slice(kSingleDataBase, static_cast<std::int64_t>(size));
    std::copy(data.begin(), data.end(), out.begin());
    if (masked) unmask(out.data(), out.size());
    return out;
  }
  if (type != kIndexNode) return corrupt(first_id, "not a chained buffer (node type " + std::to_string(type) + ")");
  if (size == 0) return out;

  const auto data_space = static_cast<std::size_t>(buffer_size - kIndexedDataBase);
  const std::size_t index_count = ((size - 1) / data_space) + 1;
  const int per_index_buffer = (buffer_size - kIndexBase) / 4;
  if (per_index_buffer <= 0) return corrupt(first_id, "buffer too small for an index");
  // Data buffers are only made when written, so a chained buffer can be bigger than the file,
  // but its index can't.
  if ((index_count - 1) / static_cast<std::size_t>(per_index_buffer) >= static_cast<std::size_t>(file.buffer_count())) {
    return corrupt(first_id, "index larger than the file");
  }

  Bytes index = head;
  int slot = 0;
  std::size_t index_buffers_seen = 1;
  for (std::size_t i = 0; i < index_count; ++i) {
    if (slot == per_index_buffer) {
      const std::int32_t next = *index.i32(kNextIndexOffset);
      if (next < 0) return corrupt(first_id, "index chain ends early");
      if (++index_buffers_seen > static_cast<std::size_t>(file.buffer_count())) {
        return corrupt(first_id, "index chain loops");
      }
      auto b = file.buffer(next);
      if (!b) return std::unexpected(b.error());
      index = Bytes(*b);
      if (*index.u8(0) != kIndexNode) {
        return corrupt(first_id, "index buffer " + std::to_string(next) + " has the wrong type");
      }
      slot = 0;
    }
    const std::int32_t data_id = *index.i32(kIndexBase + 4 * slot++);
    const std::size_t offset = i * data_space;
    const std::size_t n = std::min(data_space, size - offset);
    if (data_id < 0) continue;  // never written: reads as zeros, unmasked
    auto b = file.buffer(data_id);
    if (!b) return std::unexpected(b.error());
    auto data = *Bytes(*b).slice(kIndexedDataBase, static_cast<std::int64_t>(n));
    std::copy(data.begin(), data.end(), out.begin() + static_cast<std::ptrdiff_t>(offset));
    if (masked) unmask(out.data() + offset, n);
  }
  return out;
}

Result<void> chained_layout(const BufferSource& file, int first_id, std::uint64_t& size, bool& masked, int& data_base,
                            std::uint64_t& data_space, std::vector<std::int32_t>& ids) {
  auto first = file.buffer(first_id);
  if (!first) return std::unexpected(first.error());
  const Bytes head(*first);
  const std::uint8_t type = *head.u8(0);
  const std::int32_t stored = *head.i32(kLengthOffset);
  masked = stored < 0;
  size = static_cast<std::uint64_t>(stored & 0x7fffffff);
  const int buffer_size = file.buffer_size();
  ids.clear();
  if (type == kDataNode) {
    if (size > static_cast<std::uint64_t>(buffer_size - kSingleDataBase)) return corrupt(first_id, "size exceeds a single buffer");
    data_base = kSingleDataBase;
    data_space = static_cast<std::uint64_t>(buffer_size - kSingleDataBase);
    ids.push_back(first_id);
    return {};
  }
  if (type != kIndexNode) return corrupt(first_id, "not a chained buffer (node type " + std::to_string(type) + ")");
  data_base = kIndexedDataBase;
  data_space = static_cast<std::uint64_t>(buffer_size - kIndexedDataBase);
  if (size == 0) return {};
  const std::uint64_t count = ((size - 1) / data_space) + 1;
  const int per_index_buffer = (buffer_size - kIndexBase) / 4;
  if (per_index_buffer <= 0 || (count - 1) / static_cast<std::uint64_t>(per_index_buffer) >= static_cast<std::uint64_t>(file.buffer_count())) {
    return corrupt(first_id, "index larger than the file");
  }
  ids.reserve(static_cast<std::size_t>(count));
  Bytes index = head;
  int slot = 0;
  std::size_t hops = 0;
  for (std::uint64_t i = 0; i < count; ++i) {
    if (slot == per_index_buffer) {
      const std::int32_t next = *index.i32(kNextIndexOffset);
      if (next < 0 || ++hops > static_cast<std::size_t>(file.buffer_count())) return corrupt(first_id, "index chain broken");
      auto b = file.buffer(next);
      if (!b) return std::unexpected(b.error());
      index = Bytes(*b);
      slot = 0;
    }
    ids.push_back(*index.i32(kIndexBase + 4 * slot++));
  }
  return {};
}

std::vector<int> chained_buffer_heads(const BufferSource& file) {
  const int n = file.buffer_count();
  std::vector<int> candidates;
  std::vector<bool> inside(static_cast<std::size_t>(std::max(n, 0)));
  auto view = [&](int id) -> std::optional<Bytes> {
    if (id < 0 || id >= n) return std::nullopt;
    auto b = file.buffer(id);
    if (!b) return std::nullopt;
    return Bytes(*b);
  };
  for (int id = 1; id < n; ++id) {
    auto b = view(id);
    if (!b) continue;
    const std::uint8_t type = *b->u8(0);
    if (type == kDataNode || (type == kIndexNode && *b->i32(kLengthOffset) != -1)) candidates.push_back(id);
  }
  const int buffer_size = file.buffer_size();
  const auto data_space = static_cast<std::size_t>(buffer_size - kIndexedDataBase);
  const int per_index_buffer = (buffer_size - kIndexBase) / 4;
  for (int id : candidates) {
    auto index = view(id);
    if (*index->u8(0) != kIndexNode || per_index_buffer <= 0) continue;
    const auto size = static_cast<std::size_t>(*index->i32(kLengthOffset) & 0x7fffffff);
    if (size == 0) continue;
    std::size_t remaining = std::min(((size - 1) / data_space) + 1, static_cast<std::size_t>(n));
    for (int hops = 0; index && remaining > 0 && hops < n; ++hops) {
      for (int slot = 0; slot < per_index_buffer && remaining > 0; ++slot, --remaining) {
        const std::int32_t data_id = *index->i32(kIndexBase + 4 * slot);
        if (data_id >= 0 && data_id < n) inside[static_cast<std::size_t>(data_id)] = true;
      }
      if (remaining == 0) break;
      const std::int32_t next = *index->i32(kNextIndexOffset);
      if (next < 0 || next >= n) break;
      inside[static_cast<std::size_t>(next)] = true;
      index = view(next);
    }
  }
  std::erase_if(candidates, [&](int id) { return inside[static_cast<std::size_t>(id)]; });
  return candidates;
}

}  // namespace geryon::db::detail

namespace geryon::db {

Result<ChainedBuffer> ChainedBuffer::open(const Database& db, int first_buffer, const ChainedBuffer* shadow) {
  ChainedBuffer c;
  c.file_ = &db.file();
  if (auto r = detail::chained_layout(*c.file_, first_buffer, c.size_, c.masked_, c.data_base_, c.data_space_, c.data_ids_); !r) {
    return std::unexpected(r.error());
  }
  if (shadow != nullptr) c.shadow_ = std::make_shared<const ChainedBuffer>(*shadow);
  return c;
}

Result<void> ChainedBuffer::read(std::uint64_t offset, std::span<std::byte> out) const {
  if (offset > size_ || out.size() > size_ - offset) return fail(Errc::InvalidArgument, "read past the end of a chained buffer");
  std::size_t done = 0;
  while (done < out.size()) {
    const std::uint64_t pos = offset + done;
    const std::uint64_t node = pos / data_space_;
    const std::uint64_t in_node = pos % data_space_;
    const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(data_space_ - in_node, out.size() - done));
    const std::int32_t id = data_ids_.at(static_cast<std::size_t>(node));
    if (id < 0) {
      // Never written: the shadow's bytes for a layered buffer, else zeros. Neither is masked.
      if (shadow_ && pos < shadow_->size()) {
        const std::size_t from_shadow = static_cast<std::size_t>(std::min<std::uint64_t>(n, shadow_->size() - pos));
        if (auto r = shadow_->read(pos, out.subspan(done, from_shadow)); !r) return r;
        std::fill(out.begin() + static_cast<std::ptrdiff_t>(done + from_shadow), out.begin() + static_cast<std::ptrdiff_t>(done + n), std::byte{0});
      } else {
        std::fill(out.begin() + static_cast<std::ptrdiff_t>(done), out.begin() + static_cast<std::ptrdiff_t>(done + n), std::byte{0});
      }
    } else {
      auto b = file_->buffer(id);
      if (!b) return std::unexpected(b.error());
      const auto src = b->subspan(static_cast<std::size_t>(data_base_) + static_cast<std::size_t>(in_node), n);
      std::copy(src.begin(), src.end(), out.begin() + static_cast<std::ptrdiff_t>(done));
      if (masked_) {
        for (std::size_t i = 0; i < n; ++i) {
          out[done + i] ^= static_cast<std::byte>(detail::kXorMask[(in_node + i) % detail::kXorMask.size()]);
        }
      }
    }
    done += n;
  }
  return {};
}

std::vector<std::pair<std::uint64_t, std::uint64_t>> ChainedBuffer::own_ranges() const {
  std::vector<std::pair<std::uint64_t, std::uint64_t>> out;
  if (!shadow_) {
    if (size_ > 0) out.emplace_back(0, size_);
    return out;
  }
  for (std::size_t node = 0; node < data_ids_.size(); ++node) {
    if (data_ids_[node] < 0) continue;
    const std::uint64_t first = node * data_space_, end = std::min<std::uint64_t>(first + data_space_, size_);
    if (first >= end) continue;
    if (!out.empty() && out.back().second == first) {
      out.back().second = end;
    } else {
      out.emplace_back(first, end);
    }
  }
  return out;
}

}  // namespace geryon::db
