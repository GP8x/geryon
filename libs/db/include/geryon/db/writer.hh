#pragma once

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <utility>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/db/database.hh"
#include "geryon/db/schema.hh"
#include "geryon/db/store.hh"

namespace geryon::db {

/// What a Save does with the version it replaces.
struct SaveOptions {
  /// Where it's kept: the item's directory in the sidecar. Empty deletes it, as Ghidra does.
  std::filesystem::path backup_dir;
  int backups_kept = 1;
};

/// One record that a commit, undo or redo changed: gone, new or replaced. Index tables aren't
/// reported, since they only follow their tables.
struct RecordChange {
  std::string table;
  Value key;
  std::optional<Record> before;
  std::optional<Record> after;
};

/// The table of a change that says a chained buffer's bytes changed: it holds no records.
inline constexpr std::string_view kChainedBytes = "(chained bytes)";

/// What the database did, for whoever keeps a model of it up to date. `everything` says it
/// can't be told record by record (a recovery), so the model must read it all again; `unlisted`
/// names tables that changed without their records being listed (a step too big to list them),
/// which a model reads again.
struct Changes {
  bool everything = false;
  std::vector<RecordChange> records;
  std::vector<std::string> unlisted;  ///< sorted

  /// Whether `table` changed in a way a model must read it again for.
  [[nodiscard]] bool unlisted_table(std::string_view table) const {
    return everything || std::ranges::binary_search(unlisted, table, std::less<>{});
  }
  /// Nothing changed.
  [[nodiscard]] bool empty() const { return !everything && records.empty() && unlisted.empty(); }
  /// What `more` changed after this, added to it.
  void merge(Changes more) {
    everything = everything || more.everything;
    records.insert(records.end(), std::make_move_iterator(more.records.begin()), std::make_move_iterator(more.records.end()));
    std::vector<std::string> both;
    std::ranges::set_union(unlisted, more.unlisted, std::back_inserter(both));
    unlisted = std::move(both);
  }
};

/// Changes a database, as Ghidra's DBHandle and Table do.
///
/// Every change happens inside a transaction. A commit becomes one step of undo, and is what
/// readers see next: database() gives the latest commit, and Databases already handed out
/// don't change. A Writer belongs to one thread at a time; readers need no coordination.
///
/// An error inside a transaction leaves it unusable: the only way on is abort().
class Writer {
 public:
  static constexpr int kDefaultBlockSize = 16384;

  /// Writes to `store`, which only this Writer may write.
  [[nodiscard]] static Result<std::unique_ptr<Writer>> open(std::shared_ptr<Store> store);
  /// Opens a buffer file or a project item directory for writing.
  [[nodiscard]] static Result<std::unique_ptr<Writer>> open(const std::filesystem::path& path, StoreOptions options = {});
  /// A new, empty database with a new database id.
  [[nodiscard]] static Result<std::unique_ptr<Writer>> create(int block_size = kDefaultBlockSize, StoreOptions options = {});

  ~Writer();
  Writer(const Writer&) = delete;
  Writer& operator=(const Writer&) = delete;

  [[nodiscard]] Store& store() { return *store_; }
  [[nodiscard]] std::shared_ptr<Store> shared_store() { return store_; }

  [[nodiscard]] Result<void> begin();
  /// Publishes the transaction. False if it changed nothing. `name` is how undo calls it. With
  /// `merge` it joins the last step of undo, and changes() says only what this commit did.
  [[nodiscard]] Result<bool> commit(std::string name = {}, bool merge = false);
  void abort();
  [[nodiscard]] bool in_transaction() const;

  /// The latest commit, cached until the next one.
  [[nodiscard]] Result<std::shared_ptr<const Database>> database();

  /// Tables and indexes as this transaction sees them.
  [[nodiscard]] const std::vector<TableInfo>& tables() const { return tables_; }
  [[nodiscard]] const TableInfo* find_table(std::string_view name) const;

  /// Creates a table and an index on each of `indexed_columns`. The schema's stored form is
  /// made here, so only its key, columns and version need filling in.
  [[nodiscard]] Result<void> create_table(std::string_view name, Schema schema, const std::vector<int>& indexed_columns = {});
  [[nodiscard]] Result<void> delete_table(std::string_view name);
  [[nodiscard]] Result<void> rename_table(std::string_view from, std::string_view to);

  /// Adds a record, or replaces the one with its key, keeping indexes up to date.
  [[nodiscard]] Result<void> put(std::string_view table, const Record& record);
  /// Removes a record. False if there wasn't one.
  [[nodiscard]] Result<bool> erase(std::string_view table, const Value& key);
  /// Removes the records with keys from `first` to `last`, and says how many there were.
  [[nodiscard]] Result<std::int64_t> erase_range(std::string_view table, const Value& first, const Value& last);
  /// Removes every record.
  [[nodiscard]] Result<void> clear(std::string_view table);
  [[nodiscard]] Result<std::optional<Record>> get(std::string_view table, const Value& key);
  /// The record with the greatest key below `key`, and the one with the smallest above it.
  [[nodiscard]] Result<std::optional<Record>> before(std::string_view table, const Value& key);
  [[nodiscard]] Result<std::optional<Record>> after(std::string_view table, const Value& key);
  /// The keys of the records whose `column` holds `value`, through the column's index.
  [[nodiscard]] Result<std::vector<Value>> keys_where(std::string_view table, int column, const Value& value);
  /// The first entry of a fixed-length `column`'s index at or after `value` (an index iterator
  /// started there): the column's value and its record's key, nothing past the last.
  [[nodiscard]] Result<std::optional<std::pair<Value, Value>>> index_at_or_after(std::string_view table, int column, const Value& value);
  /// The entry of a fixed-length `column`'s index next to `value` and record `key`, going forward
  /// or back from it (not it): an index iterator's next() or previous() from there. With no `key`
  /// it starts past every record of `value` on the side it leaves (before them going forward,
  /// after them going back). A table keyed by longs or ints only.
  [[nodiscard]] Result<std::optional<std::pair<Value, Value>>> index_next(std::string_view table, int column, const Value& value,
                                                                          const std::optional<Value>& key, bool forward);
  /// Visits a table's records in key order, including this transaction's changes.
  [[nodiscard]] Result<void> scan(std::string_view table, const std::function<bool(const Record&)>& visit);
  /// A long key not yet used by the table (Table.getKey()).
  [[nodiscard]] Result<std::int64_t> next_key(std::string_view table) const;

  /// A chained buffer of `size` zeroed bytes (DBHandle.createBuffer). Masked data is what Ghidra
  /// calls obfuscated.
  [[nodiscard]] Result<int> create_chained(int size, bool masked = false);
  /// Whether a chained buffer of `size` bytes fits in one buffer, where it isn't indexed.
  [[nodiscard]] bool chained_in_one_buffer(int size) const;
  /// `shadow` is what a layered buffer shows where it's never been written (a chained buffer of
  /// the same size): a page written for the first time starts as a copy of it.
  [[nodiscard]] Result<void> write_chained(int id, int offset, std::span<const std::byte> data, std::optional<int> shadow = std::nullopt);
  [[nodiscard]] Result<void> read_chained(int id, int offset, std::span<std::byte> out);
  [[nodiscard]] Result<void> resize_chained(int id, int size, bool preserve);
  [[nodiscard]] Result<void> delete_chained(int id);
  [[nodiscard]] Result<int> split_chained(int id, int offset);
  [[nodiscard]] Result<void> join_chained(int id, int other);

  [[nodiscard]] bool can_undo() const;
  [[nodiscard]] bool can_redo() const;
  [[nodiscard]] Result<bool> undo();
  [[nodiscard]] Result<bool> redo();
  /// Forgets the step redo would take next (Store::discard_redo).
  void discard_redo();
  /// Forgets every step undo and redo could take, as Ghidra's clearUndo.
  void clear_history() {
    store_->clear_history();
    undo_steps_.clear();
    redo_steps_.clear();
  }
  /// How many steps undo keeps (Store::set_max_undos), the steps past it forgotten.
  void set_max_undos(int count) {
    store_->set_max_undos(count);
    trim_steps();
  }
  [[nodiscard]] int max_undos() const { return store_->max_undos(); }
  /// The names of what undo and redo would do next, nearest first.
  [[nodiscard]] std::vector<std::string> undo_names() const;
  [[nodiscard]] std::vector<std::string> redo_names() const;

  /// Starts recording what each commit, undo and redo changes. It costs a read of each record
  /// changed, so it's left off where nothing listens.
  void track_changes() { tracking_ = true; }
  /// The transaction under way changes too much to list (a header parse): its commit, and its
  /// step of undo, say everything changed, as a recovery does, and nothing is read to list it.
  /// With `tables`, only those tables' records aren't listed: the commit names the ones changed.
  void list_no_changes(std::vector<std::string> tables = {});
  /// Says a commit changed what no table holds (chained buffers): undo and redo report it like any
  /// other change, with `size` in the record.
  void note_change(std::string_view table, const Value& key, std::int64_t size);
  /// What the last commit, undo, redo or recovery did.
  [[nodiscard]] const Changes& changes() const { return last_; }

  /// True if the current state isn't what's on disk.
  [[nodiscard]] bool changed() const;
  /// How many steps of undo, or of redo, go back to what's on disk (Store::unsaved_steps).
  [[nodiscard]] std::optional<int> unsaved_steps() const;
  /// The latest commit was written out whole elsewhere (save_copy, packed): it's what's on disk.
  void mark_saved();

  /// Saves the latest commit as the next version of a project item: `db.N.gbf` in `item_dir`,
  /// written beside it and moved into place, so a crash leaves the old version or the new one.
  /// Undo carries on across a Save.
  [[nodiscard]] Result<void> save(const std::filesystem::path& item_dir, const SaveOptions& options = {});
  /// Writes the latest commit to a new buffer file at `path`, leaving this Writer as it was.
  [[nodiscard]] Result<void> save_copy(const std::filesystem::path& path);

  /// Writes a recovery snapshot of the latest commit to `item_dir`, without holding up the writer.
  [[nodiscard]] Result<void> write_recovery(const std::filesystem::path& item_dir);
  [[nodiscard]] bool can_recover(const std::filesystem::path& item_dir) const;
  /// Takes up the newest recovery snapshot in `item_dir`. False if there's none.
  [[nodiscard]] Result<bool> recover(const std::filesystem::path& item_dir);

  /// Walks every tree as Ghidra's isConsistent does, checks record counts and that each index
  /// holds exactly its table's entries.
  [[nodiscard]] Result<void> check();

 private:
  struct Failed;

  explicit Writer(std::shared_ptr<Store> store);
  [[nodiscard]] Result<void> reload();
  [[nodiscard]] Result<void> usable(bool need_transaction) const;
  template <typename F>
  [[nodiscard]] auto guarded(F&& body) -> decltype(body());
  [[nodiscard]] TableInfo& primary(std::string_view name);
  [[nodiscard]] const std::vector<std::size_t>& indexes_of(std::string_view name) const;
  void index_tables();
  void put_table(TableInfo& table, const std::string& key, std::span<const std::byte> record);
  bool erase_table(TableInfo& table, const std::string& key);
  void add_index_entry(TableInfo& index, const TableInfo& table, const Record& record);
  void delete_index_entry(TableInfo& index, const TableInfo& table, const Record& record);
  [[nodiscard]] std::optional<Record> read_record(const TableInfo& table, const std::string& key);
  [[nodiscard]] std::int64_t create_table_record(const std::string& name, Schema schema, int indexed_column);
  void write_table_record(const TableInfo& table);
  void flush();
  void set_parameter(int index, std::int32_t value);
  void erase_table_record(std::int64_t number);

  struct Step {
    std::string name;
    std::vector<RecordChange> changes;
    bool everything = false;  ///< too much was merged into it to go on listing
    std::vector<std::string> unlisted;  ///< tables it changed without listing them, sorted
  };
  void note_change(const TableInfo& table, const Value& key, std::optional<Record> before, std::optional<Record> after);
  void trim_steps();

  /// Whether this transaction's changes to `table` are listed: tracked, and not list_no_changes.
  [[nodiscard]] bool listing(const TableInfo& table);

  std::shared_ptr<Store> store_;
  bool tracking_ = false;
  std::vector<RecordChange> pending_;
  bool pending_everything_ = false;  ///< list_no_changes: the commit reports everything
  std::set<std::string, std::less<>> unlisted_tables_;  ///< list_no_changes(tables): not listed this transaction
  std::set<std::string, std::less<>> pending_unlisted_;  ///< those of them changed
  std::vector<Step> undo_steps_;  // what undo and redo have ahead of them, nearest last
  std::vector<Step> redo_steps_;
  Changes last_;
  std::vector<TableInfo> tables_;
  std::set<std::int64_t> dirty_;  // table numbers whose master record is out of date
  struct Tables {
    std::size_t primary = 0;
    std::vector<std::size_t> indexes;  // by column
  };
  std::map<std::string, Tables, std::less<>> by_name_;
  int master_root_ = -1;
  std::int64_t next_table_ = 0;
  bool failed_ = false;
  std::shared_ptr<const Database> latest_;
  /// The last view's tables, which the next shares where they're the same.
  std::vector<std::shared_ptr<const TableInfo>> shared_tables_;
};

}  // namespace geryon::db
