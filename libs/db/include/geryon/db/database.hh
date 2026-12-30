#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/db/buffer_file.hh"
#include "geryon/db/packed.hh"
#include "geryon/db/schema.hh"
#include "geryon/db/store.hh"

namespace geryon::db {

/// One master-table entry: a primary table, or a secondary index (indexed_column >= 0).
struct TableInfo {
  std::int64_t number = 0;  ///< master-table key
  std::string name;         ///< an index carries the name of the table it indexes
  Schema schema;
  int root_buffer = -1;     ///< -1 for an empty table
  int indexed_column = -1;
  std::int64_t max_key = 0;
  int record_count = 0;
  // The stored schema, as Ghidra wrote it.
  std::uint8_t key_type_code = 0;
  std::string encoded_field_types;
  std::string packed_names;

  [[nodiscard]] bool is_index() const { return indexed_column >= 0; }
};

/// What a scan met on disk, for coverage checks and diagnostics.
struct ScanStats {
  std::array<std::uint64_t, 8> nodes{};  ///< by node type (0-7, NodeMgr's numbering)
  std::uint64_t records = 0;
  std::uint64_t sparse_records = 0;
  std::uint64_t indirect_records = 0;  ///< records kept in a chained buffer
  std::uint64_t chained_indexed = 0;   ///< of those, chained buffers with an index chain
  std::uint64_t chained_masked = 0;    ///< of those, XOR-masked chained buffers

  ScanStats& operator+=(const ScanStats& o);
};

/// One version of a database in Ghidra's format, for reading. Writer changes a database and
/// gives Databases of what it has committed.
///
/// Opening reads only the parameters and the master table; records are decoded as they
/// are scanned. All reads are bounds-checked and the B-tree walk refuses cycles and absurd
/// depths, so hostile files produce errors. A Database is immutable after open() and may
/// be scanned from many threads at once.
class Database {
 public:
  /// Opens a buffer file (*.gbf, *.fidbf), a project item directory (~NNNNNNNN.db, whose
  /// current version is the highest db.N.gbf), or a packed database (*.gdt, *.gzf).
  [[nodiscard]] static Result<std::unique_ptr<Database>> open(const std::filesystem::path& path,
                                                              const UnpackOptions& unpack = {});
  [[nodiscard]] static Result<std::unique_ptr<Database>> open(std::unique_ptr<BufferFile> file);
  /// The database as `store` has it now, unchanged by later commits.
  [[nodiscard]] static Result<std::unique_ptr<Database>> open(std::shared_ptr<Store> store);
  /// The same, by one who knows what the master table holds: reading it for every commit of a
  /// long run takes a tenth of the time. The tables' infos may be shared with other versions.
  [[nodiscard]] static Result<std::unique_ptr<Database>> open(std::shared_ptr<Store> store, std::vector<std::shared_ptr<const TableInfo>> tables);

  [[nodiscard]] const Snapshot& file() const { return snapshot_; }
  /// What holds this database's versions, for writing to it.
  [[nodiscard]] const std::shared_ptr<Store>& store() const { return store_; }
  /// DBParms: [0] master table root, [1..2] database id (high, low), then any others.
  [[nodiscard]] std::span<const std::int32_t> parameters() const { return params_; }
  [[nodiscard]] std::int64_t database_id() const;
  /// Master-table entries in table-number order.
  [[nodiscard]] auto tables() const {
    return std::views::transform(tables_, [](const std::shared_ptr<const TableInfo>& t) -> const TableInfo& { return *t; });
  }
  /// The primary table called `name`, or null.
  [[nodiscard]] const TableInfo* find_table(std::string_view name) const;

  /// Visits a table's records in key order. Stops early, successfully, when `visit`
  /// returns false. The Record is reused between calls.
  [[nodiscard]] Result<void> scan(const TableInfo& table, const std::function<bool(const Record&)>& visit,
                                  ScanStats* stats = nullptr) const;
  /// The record with `key`, found through the table's B-tree (Table.getRecord) without reading
  /// the rest: what a database opened in place is read by.
  [[nodiscard]] Result<std::optional<Record>> get(const TableInfo& table, const Value& key) const;
  /// The keys of the records whose `column` holds `value`, in key order, through the column's
  /// index (Table.indexKeyIterator over one value). An error if the column has none.
  [[nodiscard]] Result<std::vector<Value>> keys_where(const TableInfo& table, int column, const Value& value) const;
  /// Reads a chained buffer (DBBuffer) whole: memory blocks, large records and the like.
  [[nodiscard]] Result<std::vector<std::byte>> read_chained_buffer(int buffer_id) const;
  /// The first buffer of every chained buffer in the file, found from the buffers alone
  /// (no schema knowledge), ascending. For integrity checks and the oracle dump.
  [[nodiscard]] std::vector<int> chained_buffers() const;

  /// The schema of master-table records.
  [[nodiscard]] static const Schema& master_schema();

 private:
  Database() = default;
  [[nodiscard]] Result<void> load_parameters();
  [[nodiscard]] Result<void> load();

  std::shared_ptr<Store> store_;
  Snapshot snapshot_;
  std::vector<std::int32_t> params_;
  /// Each shared with the versions a writer makes that have it as it is: a commit changes a few.
  std::vector<std::shared_ptr<const TableInfo>> tables_;
};

/// Random access to one chained buffer (DBBuffer) without reading it whole: the index is
/// loaded once, then reads copy straight from the mapped data buffers. A layered buffer
/// (Ghidra's modified file bytes) reads unwritten parts from its `shadow`, as
/// ChainedBuffer does with an uninitialized-data source. Cheap to copy; reads are const
/// and thread-safe while the Database lives.
class ChainedBuffer {
 public:
  [[nodiscard]] static Result<ChainedBuffer> open(const Database& db, int first_buffer,
                                                  const ChainedBuffer* shadow = nullptr);
  [[nodiscard]] std::uint64_t size() const { return size_; }
  [[nodiscard]] Result<void> read(std::uint64_t offset, std::span<std::byte> out) const;
  /// What this buffer holds bytes of its own for, as [first, end) runs: a layered buffer's
  /// written parts (where it may differ from its shadow), else all of it.
  [[nodiscard]] std::vector<std::pair<std::uint64_t, std::uint64_t>> own_ranges() const;

 private:
  const Snapshot* file_ = nullptr;
  std::uint64_t size_ = 0;
  bool masked_ = false;
  int data_base_ = 0;           // 5 for a single buffer, 1 for indexed data buffers
  std::uint64_t data_space_ = 0;
  std::vector<std::int32_t> data_ids_;
  std::shared_ptr<const ChainedBuffer> shadow_;
};

/// The current buffer file of a project item directory: its highest-numbered db.N.gbf.
[[nodiscard]] Result<std::filesystem::path> current_buffer_file(const std::filesystem::path& item_dir);

}  // namespace geryon::db
