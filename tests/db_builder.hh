#pragma once

// Builds small Ghidra buffer files by hand for the DB reader tests: a header, buffers,
// DBParms, a master table and table nodes, laid out as Ghidra writes them.

#include <zlib.h>

#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace geryon::test {

/// Big-endian byte appender.
struct Be {
  std::string s;
  Be& u8(int v) {
    s.push_back(static_cast<char>(v & 0xff));
    return *this;
  }
  Be& i16(int v) { return u8(v >> 8).u8(v); }
  Be& i32(std::int64_t v) { return u8(static_cast<int>(v >> 24)).u8(static_cast<int>(v >> 16)).u8(static_cast<int>(v >> 8)).u8(static_cast<int>(v)); }
  Be& i64(std::int64_t v) { return i32(v >> 32).i32(v & 0xffffffff); }
  Be& raw(std::string_view b) {
    s.append(b);
    return *this;
  }
  Be& str(std::string_view b) { return i32(static_cast<std::int64_t>(b.size())).raw(b); }
  Be& null_str() { return i32(-1); }
};

class FileBuilder {
 public:
  static constexpr int kBlockSize = 1024;
  static constexpr int kBufferSize = kBlockSize - 5;

  /// Sets buffer `id` (padded with zeros); grows the file as needed.
  void set(int id, std::string data) {
    if (data.size() > kBufferSize) throw std::runtime_error("buffer too large");
    data.resize(kBufferSize, '\0');
    if (static_cast<int>(buffers_.size()) <= id) buffers_.resize(static_cast<std::size_t>(id) + 1);
    buffers_[static_cast<std::size_t>(id)] = std::move(data);
  }
  /// Marks `id` free, linking to `next` (-1 ends the list).
  void set_free(int id, int next) {
    if (static_cast<int>(buffers_.size()) <= id) buffers_.resize(static_cast<std::size_t>(id) + 1);
    free_[id] = next;
  }
  void param(const std::string& name, int value) { params_[name] = value; }
  void first_free(int id) { first_free_ = id; }

  [[nodiscard]] std::string build(std::uint64_t magic = 0x2f30312c34292c2aULL, int block_size = kBlockSize) const {
    Be h;
    h.i64(static_cast<std::int64_t>(magic)).i64(0x1234).i32(1).i32(block_size).i32(first_free_);
    h.i32(static_cast<std::int64_t>(params_.size()));
    for (const auto& [k, v] : params_) h.str(k).i32(v);
    std::string out = h.s;
    out.resize(kBlockSize, '\0');
    for (std::size_t i = 0; i < buffers_.size(); ++i) {
      Be prefix;
      if (auto f = free_.find(static_cast<int>(i)); f != free_.end()) {
        prefix.u8(1).i32(f->second);
        out += prefix.s + std::string(kBufferSize, '\0');
      } else {
        prefix.u8(0).i32(static_cast<std::int64_t>(i));
        std::string data = buffers_[i];
        data.resize(kBufferSize, '\0');
        out += prefix.s + data;
      }
    }
    return out;
  }

 private:
  std::vector<std::string> buffers_;
  std::map<int, int> free_;
  std::map<std::string, int> params_;
  int first_free_ = -1;
};

/// DBParms: master table root, database id high/low.
inline std::string parms(int master_root, std::int32_t id_high = 0x01020304, std::int32_t id_low = 0x05060708) {
  Be b;
  b.u8(9).i32(1 + 12).u8(1).i32(master_root).i32(id_high).i32(id_low);
  return b.s;
}

/// A master-table record (TableRecord columns).
inline std::string table_record(const std::string& name, int version, int root, int key_type,
                                const std::string& field_types, const std::string& names, int index_column,
                                std::int64_t max_key, int count) {
  Be b;
  b.str(name).i32(version).i32(root).u8(key_type).str(field_types).str(names).i32(index_column).i64(max_key).i32(count);
  return b.s;
}

struct VarEntry {
  std::string key;  ///< encoded key: 8 bytes for long keys, the key's own encoding otherwise
  std::string record;
  bool indirect = false;  ///< record holds a chained buffer id
};

/// LongKey (type 1) or FixedKey (type 6) variable-length record leaf.
inline std::string var_rec_leaf(int type, const std::vector<VarEntry>& entries, int prev = -1, int next = -1) {
  const int key_len = entries.empty() ? 8 : static_cast<int>(entries[0].key.size());
  Be h;
  h.u8(type).i32(static_cast<std::int64_t>(entries.size())).i32(prev).i32(next);
  std::string data(FileBuilder::kBufferSize, '\0');
  int end = FileBuilder::kBufferSize;
  std::string table;
  for (const auto& e : entries) {
    const int off = end - static_cast<int>(e.record.size());
    data.replace(static_cast<std::size_t>(off), e.record.size(), e.record);
    Be t;
    t.raw(e.key).i32(off).u8(e.indirect ? 1 : 0);
    table += t.s;
    end = off;
  }
  (void)key_len;
  const std::string head = h.s + table;
  data.replace(0, head.size(), head);
  return data;
}

/// VarKey record leaf (type 4): key and record stored together from the end.
inline std::string var_key_leaf(int key_type, const std::vector<VarEntry>& entries) {
  Be h;
  h.u8(4).u8(key_type).i32(static_cast<std::int64_t>(entries.size())).i32(-1).i32(-1);
  std::string data(FileBuilder::kBufferSize, '\0');
  int end = FileBuilder::kBufferSize;
  std::string table;
  for (const auto& e : entries) {
    const std::string kr = e.key + e.record;
    const int off = end - static_cast<int>(kr.size());
    data.replace(static_cast<std::size_t>(off), kr.size(), kr);
    Be t;
    t.i32(off).u8(e.indirect ? 1 : 0);
    table += t.s;
    end = off;
  }
  const std::string head = h.s + table;
  data.replace(0, head.size(), head);
  return data;
}

/// LongKey (2) or FixedKey (7) fixed-length record leaf.
inline std::string fixed_rec_leaf(int type, const std::vector<std::pair<std::string, std::string>>& entries) {
  Be h;
  h.u8(type).i32(static_cast<std::int64_t>(entries.size())).i32(-1).i32(-1);
  for (const auto& [k, r] : entries) h.raw(k).raw(r);
  return h.s;
}

/// LongKey (0) or FixedKey (5) interior node.
inline std::string interior(int type, const std::vector<std::pair<std::string, int>>& children) {
  Be h;
  h.u8(type).i32(static_cast<std::int64_t>(children.size()));
  for (const auto& [k, id] : children) h.raw(k).i32(id);
  return h.s;
}

inline std::string long_key(std::int64_t k) { return Be().i64(k).s; }

/// Raw deflate.
inline std::string deflate_raw(const std::string& in) {
  z_stream zs{};
  if (deflateInit2(&zs, Z_BEST_SPEED, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) throw std::runtime_error("zlib");
  std::string out(deflateBound(&zs, static_cast<uLong>(in.size())), '\0');
  zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(in.data()));
  zs.avail_in = static_cast<uInt>(in.size());
  zs.next_out = reinterpret_cast<Bytef*>(out.data());
  zs.avail_out = static_cast<uInt>(out.size());
  deflate(&zs, Z_FINISH);
  out.resize(zs.total_out);
  deflateEnd(&zs);
  return out;
}

inline std::string le(std::uint32_t v, int n) {
  std::string s;
  for (int i = 0; i < n; ++i) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
  return s;
}

/// A packed database as ItemSerializer writes it: object-stream header, then a ZIP whose
/// FOLDER_ITEM entry (deflated, with a data descriptor) is `content`.
inline std::string packed(const std::string& content, std::uint32_t crc_adjust = 0, std::int64_t length = -1) {
  Be block;
  block.i64(0x2e30212634e92c20LL).i32(1);
  block.i16(4).raw("item").i16(7).raw("Archive").i32(0).i64(length < 0 ? static_cast<std::int64_t>(content.size()) : length);
  std::string out("\xac\xed\x00\x05", 4);
  out += static_cast<char>(0x77);
  out += static_cast<char>(block.s.size());
  out += block.s;
  const std::string name = "FOLDER_ITEM";
  const std::string body = deflate_raw(content);
  const auto crc = static_cast<std::uint32_t>(crc32(0, reinterpret_cast<const Bytef*>(content.data()), static_cast<uInt>(content.size()))) + crc_adjust;
  out += le(0x04034b50, 4) + le(20, 2) + le(0x0008, 2) + le(8, 2) + le(0, 4) + le(0, 4) + le(0, 4) + le(0, 4);
  out += le(static_cast<std::uint32_t>(name.size()), 2) + le(0, 2) + name + body;
  out += le(0x08074b50, 4) + le(crc, 4) + le(static_cast<std::uint32_t>(body.size()), 4) +
         le(static_cast<std::uint32_t>(content.size()), 4);
  return out;
}

}  // namespace geryon::test
