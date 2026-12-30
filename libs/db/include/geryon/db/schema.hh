#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::db {

/// Stored field type codes (the low nibble of a field type byte).
enum class FieldKind : std::uint8_t {
  Byte = 0,
  Short = 1,
  Int = 2,
  Long = 3,
  String = 4,
  Binary = 5,
  Boolean = 6,
  Fixed10 = 7,
  /// An index-table key: an indexed value followed by the primary key it refers to.
  Index = 0xff,
};

[[nodiscard]] std::string_view field_kind_name(FieldKind kind);

/// A decoded field type byte. Index types carry the indexed field's kind in the low
/// nibble and the primary key's kind in the high nibble (8 means a legacy long key,
/// encoded exactly like a long one).
struct FieldType {
  FieldKind kind = FieldKind::Long;
  FieldKind indexed = FieldKind::Long;      ///< Index only
  FieldKind primary_key = FieldKind::Long;  ///< Index only
  std::uint8_t code = 3;                    ///< the stored byte

  [[nodiscard]] static Result<FieldType> decode(std::uint8_t code);
  [[nodiscard]] bool is_variable_length() const;
  /// Encoded size in bytes; 0 when variable length.
  [[nodiscard]] int fixed_length() const;
  /// "long", "string", "index(string,long)" …
  [[nodiscard]] std::string name() const;
};

/// A decoded field value. Strings keep their stored bytes (UTF-8 when Ghidra wrote them).
struct Value {
  FieldKind kind = FieldKind::Long;
  bool null = false;          ///< absent sparse column, or a string/binary stored as null
  std::int64_t integer = 0;   ///< Byte, Short, Int, Long (sign-extended); Boolean's raw byte
  std::string bytes;          ///< String, Binary, Fixed10
  std::vector<Value> index;   ///< Index: {indexed value, primary key}
};

struct Column {
  std::string name;
  FieldType type;
  bool sparse = false;
};

/// A table schema as stored in the master table (Schema.java).
struct Schema {
  int version = 0;
  std::string key_name;
  FieldType key;
  std::vector<Column> columns;
  bool has_sparse = false;
  bool variable_length = false;
  int fixed_length = 0;  ///< record size when !variable_length (0 for a table without columns)

  /// Decodes the stored form: the key type byte, one type byte per column, optionally
  /// followed by 0xFF and extensions (1 = sparse column list), and the ';'-separated
  /// names (key name first; empty names are skipped, as Java's StringTokenizer does).
  [[nodiscard]] static Result<Schema> decode(int version, std::uint8_t key_type,
                                             std::span<const std::byte> encoded_types,
                                             std::string_view packed_names);
  /// True when the B-tree is keyed by plain longs (LongKey nodes).
  [[nodiscard]] bool long_keys() const { return key.kind == FieldKind::Long; }
};

struct Record {
  Value key;
  std::vector<Value> values;
};

}  // namespace geryon::db
