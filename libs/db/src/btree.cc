#include "btree.hh"

#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "bytes.hh"
#include "chained.hh"
#include "codec.hh"

namespace geryon::db::detail {

namespace {

enum NodeType : std::uint8_t {
  kLongKeyInterior = 0,
  kLongKeyVarRec = 1,
  kLongKeyFixedRec = 2,
  kVarKeyInterior = 3,
  kVarKeyRec = 4,
  kFixedKeyInterior = 5,
  kFixedKeyVarRec = 6,
  kFixedKeyFixedRec = 7,
};

// Header sizes: type(1) count(4) for LongKey/FixedKey nodes, plus prev(4) next(4) for
// leaves; VarKey nodes add a key type byte after the node type.
constexpr int kKeyedHeader = 5;
constexpr int kKeyedLeafHeader = 13;
constexpr int kVarKeyHeader = 6;
constexpr int kVarKeyLeafHeader = 14;
constexpr int kMaxDepth = 64;

class Walker {
 public:
  Walker(const BufferSource& file, const Schema& schema, const std::function<bool(const Record&)>& visit,
         ScanStats& stats)
      : file_(file), schema_(schema), visit_(visit), stats_(stats),
        visited_(static_cast<std::size_t>(file.buffer_count())) {}

  // false: the visitor asked to stop.
  Result<bool> node(int id, int depth) {
    if (depth > kMaxDepth) return corrupt(id, "tree deeper than " + std::to_string(kMaxDepth));
    if (id < 0 || id >= file_.buffer_count()) return corrupt(id, "child buffer out of range");
    if (visited_[static_cast<std::size_t>(id)]) return corrupt(id, "buffer reached twice (cycle)");
    visited_[static_cast<std::size_t>(id)] = true;
    auto buf = file_.buffer(id);
    if (!buf) return std::unexpected(buf.error());
    const Bytes b(*buf);
    const std::uint8_t type = *b.u8(0);
    if (type < stats_.nodes.size()) ++stats_.nodes[type];
    const bool long_keys = schema_.long_keys();
    const int key_length = schema_.key.fixed_length();
    switch (type) {
      case kLongKeyInterior:
        if (!long_keys) break;
        return interior(b, id, depth, kKeyedHeader, 8);
      case kLongKeyVarRec:
        if (!long_keys) break;
        return var_leaf(b, id, kKeyedLeafHeader, 8, nullptr);
      case kLongKeyFixedRec:
        if (!long_keys || schema_.variable_length) break;
        return fixed_leaf(b, id, 8);
      case kVarKeyInterior:
      case kVarKeyRec: {
        if (long_keys) break;
        // VarKey nodes name their own key type (VarKeyNode reads it from the node).
        auto key_type = FieldType::decode(*b.u8(1));
        if (!key_type) return corrupt(id, key_type.error().message);
        if (type == kVarKeyInterior) return var_interior(b, id, depth);
        return var_key_leaf(b, id, *key_type);
      }
      case kFixedKeyInterior:
        if (long_keys || key_length == 0) break;
        return interior(b, id, depth, kKeyedHeader, key_length);
      case kFixedKeyVarRec:
        if (long_keys || key_length == 0) break;
        return var_leaf(b, id, kKeyedLeafHeader, key_length, &schema_.key);
      case kFixedKeyFixedRec:
        if (long_keys || key_length == 0 || schema_.variable_length) break;
        return fixed_leaf(b, id, key_length);
      default:
        return corrupt(id, "not a table node (type " + std::to_string(type) + ")");
    }
    return corrupt(id, "node type " + std::to_string(type) + " does not suit a " + schema_.key.name() +
                           (schema_.variable_length ? " key with variable-length records" : " key"));
  }

 private:
  static std::unexpected<Error> corrupt(int id, const std::string& why) {
    return fail(Errc::Parse, "table node " + std::to_string(id) + ": " + why);
  }

  Result<std::int32_t> count(const Bytes& b, int id, int offset, int header, int entry_size) const {
    const std::int32_t n = *b.i32(offset);
    if (n < 0 || static_cast<std::int64_t>(n) * entry_size > static_cast<std::int64_t>(b.size()) - header) {
      return corrupt(id, "key count " + std::to_string(n) + " does not fit the node");
    }
    return n;
  }

  // LongKey and FixedKey interior nodes: entries of key(key_length) child(4).
  Result<bool> interior(const Bytes& b, int id, int depth, int header, int key_length) {
    const int entry = key_length + 4;
    auto n = count(b, id, 1, header, entry);
    if (!n) return std::unexpected(n.error());
    if (*n == 0) return corrupt(id, "interior node without children");
    for (std::int32_t i = 0; i < *n; ++i) {
      auto more = node(*b.i32(header + i * entry + key_length), depth + 1);
      if (!more || !*more) return more;
    }
    return true;
  }

  // VarKey interior: entries of key offset(4) child(4); the keys are not needed to walk.
  Result<bool> var_interior(const Bytes& b, int id, int depth) {
    auto n = count(b, id, 2, kVarKeyHeader, 8);
    if (!n) return std::unexpected(n.error());
    if (*n == 0) return corrupt(id, "interior node without children");
    for (std::int32_t i = 0; i < *n; ++i) {
      auto more = node(*b.i32(kVarKeyHeader + i * 8 + 4), depth + 1);
      if (!more || !*more) return more;
    }
    return true;
  }

  Result<void> read_key(const Bytes& b, std::int64_t offset, std::int64_t end, const FieldType* key_type) {
    if (key_type == nullptr) {
      record_.key.kind = FieldKind::Long;
      record_.key.null = false;
      record_.key.integer = *b.i64(offset);
      return {};
    }
    auto next = read_value(b, offset, end, *key_type, record_.key);
    if (!next) return std::unexpected(next.error());
    return {};
  }

  Result<bool> emit(const Bytes& data, std::int64_t offset, std::int64_t end) {
    if (auto r = read_record(data, offset, end, schema_, record_); !r) return std::unexpected(r.error());
    ++stats_.records;
    if (schema_.has_sparse) ++stats_.sparse_records;
    return visit_(record_);
  }

  // A record moved to a chained buffer: `offset` holds that buffer's id.
  Result<bool> emit_indirect(const Bytes& b, std::int64_t offset, std::int64_t length) {
    if (length < 4) return fail(Errc::Parse, "indirect record too short");
    const std::int32_t chained_id = *b.i32(offset);
    auto chained = read_chained(file_, chained_id, max_chained_size());
    if (!chained) return std::unexpected(chained.error());
    ++stats_.indirect_records;
    // The chained buffer's head says how it is stored: type 8 indexed, negative length masked.
    const Bytes head(*file_.buffer(chained_id));
    if (*head.u8(0) == 8) ++stats_.chained_indexed;
    if (*head.i32(1) < 0) ++stats_.chained_masked;
    const Bytes data(*chained);
    return emit(data, 0, static_cast<std::int64_t>(data.size()));
  }

  [[nodiscard]] std::size_t max_chained_size() const {
    return static_cast<std::size_t>(file_.buffer_count()) * static_cast<std::size_t>(file_.buffer_size());
  }

  // Record offsets grow downwards from the end of the buffer, so record i spans
  // [offset(i), offset(i-1)), with offset(-1) the buffer's end.
  Result<bool> var_leaf(const Bytes& b, int id, int header, int key_length, const FieldType* key_type) {
    const int entry = key_length + 5;
    auto n = count(b, id, 1, header, entry);
    if (!n) return std::unexpected(n.error());
    const std::int64_t entries_end = header + static_cast<std::int64_t>(*n) * entry;
    std::int64_t limit = static_cast<std::int64_t>(b.size());
    for (std::int32_t i = 0; i < *n; ++i) {
      const std::int64_t e = header + static_cast<std::int64_t>(i) * entry;
      const std::int32_t offset = *b.i32(e + key_length);
      if (offset < entries_end || offset > limit) return corrupt(id, "record offset out of place");
      if (auto r = read_key(b, e, e + key_length, key_type); !r) return corrupt(id, r.error().message);
      if (!long_key_in_order()) return corrupt(id, "keys out of order");
      auto more = *b.u8(e + key_length + 4) != 0 ? emit_indirect(b, offset, limit - offset)
                                                   : emit(b, offset, limit);
      if (!more) return corrupt(id, more.error().message);
      if (!*more) return false;
      limit = offset;
    }
    return true;
  }

  Result<bool> fixed_leaf(const Bytes& b, int id, int key_length) {
    const int entry = key_length + schema_.fixed_length;
    auto n = count(b, id, 1, kKeyedLeafHeader, entry);
    if (!n) return std::unexpected(n.error());
    const FieldType* key_type = schema_.long_keys() ? nullptr : &schema_.key;
    for (std::int32_t i = 0; i < *n; ++i) {
      const std::int64_t e = kKeyedLeafHeader + static_cast<std::int64_t>(i) * entry;
      if (auto r = read_key(b, e, e + key_length, key_type); !r) return corrupt(id, r.error().message);
      if (!long_key_in_order()) return corrupt(id, "keys out of order");
      auto more = emit(b, e + key_length, e + entry);
      if (!more) return corrupt(id, more.error().message);
      if (!*more) return false;
    }
    return true;
  }

  // VarKey leaves: entries of key offset(4) indirect(1); the record follows its key, and
  // key + record span [offset(i), offset(i-1)).
  Result<bool> var_key_leaf(const Bytes& b, int id, const FieldType& key_type) {
    auto n = count(b, id, 2, kVarKeyLeafHeader, 5);
    if (!n) return std::unexpected(n.error());
    const std::int64_t entries_end = kVarKeyLeafHeader + static_cast<std::int64_t>(*n) * 5;
    std::int64_t limit = static_cast<std::int64_t>(b.size());
    for (std::int32_t i = 0; i < *n; ++i) {
      const std::int64_t e = kVarKeyLeafHeader + static_cast<std::int64_t>(i) * 5;
      const std::int32_t key_offset = *b.i32(e);
      if (key_offset < entries_end || key_offset > limit) return corrupt(id, "key offset out of place");
      auto data_offset = read_value(b, key_offset, limit, key_type, record_.key);
      if (!data_offset) return corrupt(id, data_offset.error().message);
      auto more = *b.u8(e + 4) != 0 ? emit_indirect(b, *data_offset, limit - *data_offset)
                                     : emit(b, *data_offset, limit);
      if (!more) return corrupt(id, more.error().message);
      if (!*more) return false;
      limit = key_offset;
    }
    return true;
  }

  // Long keys must rise strictly through the walk; other key orders are Java's
  // compareTo and are left to the oracle comparison.
  bool long_key_in_order() {
    if (record_.key.kind != FieldKind::Long || !schema_.long_keys()) return true;
    if (have_last_ && record_.key.integer <= last_key_) return false;
    have_last_ = true;
    last_key_ = record_.key.integer;
    return true;
  }

  const BufferSource& file_;
  const Schema& schema_;
  const std::function<bool(const Record&)>& visit_;
  ScanStats& stats_;
  std::vector<bool> visited_;
  Record record_;
  bool have_last_ = false;
  std::int64_t last_key_ = std::numeric_limits<std::int64_t>::min();
};

}  // namespace

Result<void> walk_table(const BufferSource& file, const Schema& schema, int root,
                        const std::function<bool(const Record&)>& visit, ScanStats* stats) {
  if (root < 0) return {};
  ScanStats ignored;
  Walker walker(file, schema, visit, stats != nullptr ? *stats : ignored);
  auto r = walker.node(root, 0);
  if (!r) return std::unexpected(r.error());
  return {};
}

}  // namespace geryon::db::detail
