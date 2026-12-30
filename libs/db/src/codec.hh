#pragma once

#include <cstdint>
#include <span>
#include <string>

#include "bytes.hh"
#include "geryon/db/schema.hh"

namespace geryon::db::detail {

/// Decodes one field of `type` at `offset`, reading no further than `end`.
/// Returns the offset just past it.
[[nodiscard]] Result<std::int64_t> read_value(const Bytes& data, std::int64_t offset, std::int64_t end,
                                              const FieldType& type, Value& out);

/// Decodes a record's columns from [offset, end): every column in order, or for sparse
/// schemas the non-sparse columns, a count byte, then (column index, value) pairs.
[[nodiscard]] Result<void> read_record(const Bytes& data, std::int64_t offset, std::int64_t end,
                                       const Schema& schema, Record& out);

/// The stored length of `v`, a value of `type`.
[[nodiscard]] int value_length(const FieldType& type, const Value& v);
/// Writes `v` at `out` and returns the end of what it wrote.
std::byte* write_value(std::byte* out, const FieldType& type, const Value& v);
/// The stored length of a record, as DBRecord.length() and SparseRecord.computeLength().
[[nodiscard]] int record_length(const Schema& schema, const Record& record);
/// Writes a record at `out`, the inverse of read_record: a sparse column is left out when null.
void write_record(std::byte* out, const Schema& schema, const Record& record);
[[nodiscard]] std::string encode_value(const FieldType& type, const Value& v);
/// Checks `v` can be stored as a `type`.
[[nodiscard]] Result<void> check_value(const FieldType& type, const Value& v);

/// The key of a secondary index: the indexed value, cut to Ghidra's limit if it's long, then
/// the primary key (IndexField).
[[nodiscard]] std::string encode_index_key(const FieldType& key_type, const Value& indexed, const Value& primary_key);

/// The stored length of the value of `type` at the start of `data`, or an error if it doesn't
/// fit there.
[[nodiscard]] Result<int> stored_length(const FieldType& type, std::span<const std::byte> data);

/// Orders two stored values of `type` as Java's Field.compareTo does: integers signed, Fixed10
/// unsigned, null first, binary unsigned, strings by UTF-16 code unit.
[[nodiscard]] int compare_stored(const FieldType& type, std::span<const std::byte> a, std::span<const std::byte> b);

}  // namespace geryon::db::detail
