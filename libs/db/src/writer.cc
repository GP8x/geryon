#include "geryon/db/writer.hh"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <random>

#include "btree.hh"
#include "bytes.hh"
#include "codec.hh"
#include "tree.hh"

namespace geryon::db {

namespace {

using detail::ChainedEditor;
using detail::Tree;
using detail::write_failure;
using detail::WriteFailure;

// DBParms: as in database.cc.
constexpr int kParmsBuffer = 0;
constexpr std::byte kParmsNodeType{9};
constexpr int kParmsLengthOffset = 1;
constexpr int kParmsVersionOffset = 5;
constexpr int kParmsBase = 6;
constexpr int kMasterRootParm = 0;
constexpr int kDatabaseIdHighParm = 1;
constexpr int kDatabaseIdLowParm = 2;
constexpr std::byte kParmsVersion{1};

Value long_value(std::int64_t v) {
  Value out;
  out.kind = FieldKind::Long;
  out.integer = v;
  return out;
}

Value string_value(std::string v) {
  Value out;
  out.kind = FieldKind::String;
  out.bytes = std::move(v);
  return out;
}

Value int_value(FieldKind kind, std::int64_t v) {
  Value out;
  out.kind = kind;
  out.integer = v;
  return out;
}

bool same_value(const Value& a, const Value& b) {
  return a.null == b.null && a.integer == b.integer && a.bytes == b.bytes;
}

std::span<const std::byte> bytes_of(const std::string& s) { return std::as_bytes(std::span(s)); }

// The stored form of a schema: Schema.getEncodedFieldTypes and getPackedFieldNames.
void store_schema(const Schema& s, TableInfo& t) {
  t.key_type_code = s.key.code;
  t.encoded_field_types.clear();
  std::vector<int> sparse;
  for (std::size_t c = 0; c < s.columns.size(); ++c) {
    t.encoded_field_types.push_back(static_cast<char>(s.columns[c].type.code));
    if (s.columns[c].sparse) sparse.push_back(static_cast<int>(c));
  }
  if (!sparse.empty()) {
    t.encoded_field_types.push_back(static_cast<char>(0xff));
    t.encoded_field_types.push_back(1);  // the sparse column extension
    for (int c : sparse) t.encoded_field_types.push_back(static_cast<char>(c));
  }
  t.packed_names = s.key_name + ";";
  for (const Column& c : s.columns) t.packed_names += c.name + ";";
}

Result<void> check_key(const Schema& schema, const Value& key) {
  if (schema.long_keys() && key.kind != FieldKind::Long) return fail(Errc::InvalidArgument, "this table has long keys");
  return detail::check_value(schema.key, key);
}

// A schema made in code: what decoding would have worked out.
Result<void> finish_schema(Schema& s) {
  s.has_sparse = false;
  s.variable_length = false;
  int fixed = 0;
  for (const Column& c : s.columns) {
    if (c.sparse) s.has_sparse = true;
    if (c.type.is_variable_length()) s.variable_length = true;
    fixed += c.type.fixed_length();
    if (c.name.find(';') != std::string::npos) return fail(Errc::InvalidArgument, "a column name can't hold ';'");
  }
  if (s.has_sparse) s.variable_length = true;
  s.fixed_length = s.variable_length ? 0 : fixed;
  if (s.key_name.empty()) return fail(Errc::InvalidArgument, "a schema needs a key name");
  return {};
}

Schema index_schema(const Schema& primary, int column) {
  Schema s;
  s.key_name = "IndexKey";
  const FieldType& indexed = primary.columns[static_cast<std::size_t>(column)].type;
  s.key.kind = FieldKind::Index;
  s.key.indexed = indexed.kind;
  s.key.primary_key = primary.key.kind;
  s.key.code = static_cast<std::uint8_t>((primary.key.code << 4) | indexed.code);
  (void)finish_schema(s);
  return s;
}

}  // namespace

Writer::Writer(std::shared_ptr<Store> store) : store_(std::move(store)) {}
Writer::~Writer() = default;

template <typename F>
auto Writer::guarded(F&& body) -> decltype(body()) {
  try {
    return body();
  } catch (const WriteFailure& f) {
    failed_ = true;
    return std::unexpected(f.error);
  } catch (const std::out_of_range& e) {
    failed_ = true;
    return fail(Errc::Parse, e.what());
  }
}

Result<void> Writer::usable(bool need_transaction) const {
  if (failed_) return fail(Errc::InvalidArgument, "the transaction failed and must be aborted");
  if (need_transaction && !store_->in_transaction()) return fail(Errc::InvalidArgument, "no transaction is running");
  return {};
}

Result<std::unique_ptr<Writer>> Writer::open(std::shared_ptr<Store> store) {
  std::unique_ptr<Writer> w(new Writer(std::move(store)));
  if (auto r = w->reload(); !r) return std::unexpected(r.error());
  return w;
}

Result<std::unique_ptr<Writer>> Writer::open(const std::filesystem::path& path, StoreOptions options) {
  std::error_code ec;
  std::filesystem::path file = path;
  if (std::filesystem::is_directory(path, ec)) {
    auto current = current_buffer_file(path);
    if (!current) return std::unexpected(current.error());
    file = *current;
  }
  auto bf = BufferFile::open(file);
  if (!bf) return std::unexpected(bf.error());
  auto store = Store::open(std::move(*bf), std::move(options));
  if (!store) return std::unexpected(store.error());
  return open(std::move(*store));
}

Result<std::unique_ptr<Writer>> Writer::create(int block_size, StoreOptions options) {
  auto store = Store::create(block_size, std::move(options));
  if (!store) return std::unexpected(store.error());
  std::unique_ptr<Writer> w(new Writer(std::move(*store)));
  if (auto r = w->store_->begin(); !r) return std::unexpected(r.error());
  auto parms = w->store_->allocate();
  if (!parms) return std::unexpected(parms.error());
  parms->data[0] = kParmsNodeType;
  parms->data[kParmsVersionOffset] = kParmsVersion;
  std::random_device random;
  const std::uint64_t id = (static_cast<std::uint64_t>(random()) << 32) | random();
  auto r = w->guarded([&]() -> Result<void> {
    w->set_parameter(kMasterRootParm, -1);
    w->set_parameter(kDatabaseIdHighParm, static_cast<std::int32_t>(id >> 32));
    w->set_parameter(kDatabaseIdLowParm, static_cast<std::int32_t>(id));
    return {};
  });
  if (!r) return std::unexpected(r.error());
  w->store_->commit();
  w->store_->clear_history();
  return w;
}

Result<void> Writer::reload() {
  latest_.reset();
  shared_tables_.clear();
  failed_ = false;
  dirty_.clear();
  auto d = Database::open(store_);
  if (!d) return std::unexpected(d.error());
  std::shared_ptr<const Database> db = std::move(*d);
  master_root_ = db->parameters().empty() ? -1 : db->parameters()[kMasterRootParm];
  const auto all = db->tables();
  tables_.assign(all.begin(), all.end());
  index_tables();
  // An index is only used alongside its table, so it has to suit it.
  std::set<std::string_view> names;
  for (const TableInfo& index : tables_) {
    if (!index.is_index()) {
      if (!names.insert(index.name).second) return fail(Errc::Parse, "two tables are called " + index.name);
      continue;
    }
    const TableInfo* table = find_table(index.name);
    const auto column = static_cast<std::size_t>(index.indexed_column);
    if (table == nullptr || column >= table->schema.columns.size() || index.schema.key.kind != FieldKind::Index ||
        index.schema.key.indexed != table->schema.columns[column].type.kind || index.schema.key.primary_key != table->schema.key.kind) {
      return fail(Errc::Parse, "index on " + index.name + " doesn't suit its table");
    }
  }
  // Numbers aren't reused within a session, even after undoing the table that had one.
  if (!tables_.empty()) next_table_ = std::max(next_table_, tables_.back().number + 1);
  latest_ = std::move(db);
  return {};
}

Result<void> Writer::begin() {
  if (auto r = usable(false); !r) return r;
  return store_->begin();
}

bool Writer::in_transaction() const { return store_->in_transaction(); }

namespace {

// Past this many records, a merged step is read again in whole rather than listed.
constexpr std::size_t kMostMerged = 100000;

}  // namespace

Result<bool> Writer::commit(std::string name, bool merge) {
  if (auto r = usable(true); !r) return std::unexpected(r.error());
  auto flushed = guarded([&]() -> Result<void> {
    flush();
    return {};
  });
  if (!flushed) return std::unexpected(flushed.error());
  merge = merge && !undo_steps_.empty();
  const bool committed = store_->commit(merge);
  if (committed) latest_.reset();
  last_ = Changes{};
  last_.everything = committed && pending_everything_;
  std::vector<std::string> unlisted;
  if (committed && !pending_everything_) unlisted.assign(pending_unlisted_.begin(), pending_unlisted_.end());
  last_.unlisted = unlisted;
  if (committed && merge) {
    Step& step = undo_steps_.back();
    if (pending_everything_ || step.changes.size() + pending_.size() > kMostMerged) {
      step.everything = true;
      step.changes.clear();
      step.changes.shrink_to_fit();
    } else if (!step.everything) {
      step.changes.insert(step.changes.end(), pending_.begin(), pending_.end());
      std::vector<std::string> both;
      std::ranges::set_union(step.unlisted, unlisted, std::back_inserter(both));
      step.unlisted = std::move(both);
    }
    last_.records = std::move(pending_);
    redo_steps_.clear();
  } else if (committed) {
    last_.records = pending_;
    undo_steps_.push_back(Step{std::move(name), std::move(pending_), pending_everything_, std::move(unlisted)});
    redo_steps_.clear();
    trim_steps();
  }
  pending_.clear();
  pending_everything_ = false;
  unlisted_tables_.clear();
  pending_unlisted_.clear();
  return committed;
}

void Writer::list_no_changes(std::vector<std::string> tables) {
  if (tables.empty()) {
    pending_everything_ = true;
    pending_.clear();
    pending_.shrink_to_fit();
    return;
  }
  // What's listed of them already goes: the commit names the table instead.
  for (std::string& table : tables) {
    const bool listed = std::ranges::any_of(pending_, [&](const RecordChange& c) { return c.table == table; });
    if (listed) pending_unlisted_.insert(table);
    unlisted_tables_.insert(std::move(table));
  }
  std::erase_if(pending_, [&](const RecordChange& c) { return unlisted_tables_.contains(c.table); });
}

bool Writer::listing(const TableInfo& table) {
  if (!tracking_ || pending_everything_) return false;
  if (unlisted_tables_.empty() || !unlisted_tables_.contains(table.name)) return true;
  pending_unlisted_.insert(table.name);
  return false;
}

void Writer::abort() {
  store_->abort();
  pending_.clear();
  pending_everything_ = false;
  unlisted_tables_.clear();
  pending_unlisted_.clear();
  if (auto r = reload(); !r) failed_ = true;
}

void Writer::trim_steps() {
  const auto keep = static_cast<std::size_t>(store_->undo_count());
  if (undo_steps_.size() > keep) undo_steps_.erase(undo_steps_.begin(), undo_steps_.end() - static_cast<std::ptrdiff_t>(keep));
}

void Writer::note_change(const TableInfo& table, const Value& key, std::optional<Record> before, std::optional<Record> after) {
  if (table.is_index()) return;
  pending_.push_back(RecordChange{table.name, key, std::move(before), std::move(after)});
}

Result<std::shared_ptr<const Database>> Writer::database() {
  if (latest_ != nullptr) return latest_;
  // Inside a transaction a view shows the last commit, which tables_ has moved on from.
  if (store_->in_transaction()) {
    auto d = Database::open(store_);
    if (!d) return std::unexpected(d.error());
    return std::shared_ptr<const Database>(std::move(*d));
  }
  // Each table's info as the last view had it, where it's the same: a commit changes a few, and
  // copying every table's schema and names at each was a good part of a step.
  const auto same = [](const TableInfo& a, const TableInfo& b) {
    return a.number == b.number && a.root_buffer == b.root_buffer && a.indexed_column == b.indexed_column && a.max_key == b.max_key &&
           a.record_count == b.record_count && a.key_type_code == b.key_type_code && a.schema.version == b.schema.version &&
           a.schema.columns.size() == b.schema.columns.size() && a.name == b.name && a.encoded_field_types == b.encoded_field_types &&
           a.packed_names == b.packed_names;
  };
  std::vector<std::shared_ptr<const TableInfo>> tables;
  tables.reserve(tables_.size());
  for (std::size_t i = 0; i < tables_.size(); ++i) {
    if (i < shared_tables_.size() && same(*shared_tables_[i], tables_[i])) {
      tables.push_back(shared_tables_[i]);
    } else {
      tables.push_back(std::make_shared<const TableInfo>(tables_[i]));
    }
  }
  shared_tables_ = tables;
  auto d = Database::open(store_, std::move(tables));
  if (!d) return std::unexpected(d.error());
  latest_ = std::move(*d);
  return latest_;
}

void Writer::index_tables() {
  by_name_.clear();
  for (std::size_t i = 0; i < tables_.size(); ++i) {
    if (!tables_[i].is_index()) by_name_[tables_[i].name].primary = i;
  }
  for (std::size_t i = 0; i < tables_.size(); ++i) {
    const auto found = by_name_.find(tables_[i].name);
    if (tables_[i].is_index() && found != by_name_.end()) found->second.indexes.push_back(i);
  }
  // Ghidra works through them by column.
  for (auto& [name, entry] : by_name_) {
    std::ranges::sort(entry.indexes, {}, [&](std::size_t i) { return tables_[i].indexed_column; });
  }
}

const TableInfo* Writer::find_table(std::string_view name) const {
  const auto found = by_name_.find(name);
  return found == by_name_.end() ? nullptr : &tables_[found->second.primary];
}

TableInfo& Writer::primary(std::string_view name) {
  const auto found = by_name_.find(name);
  if (found == by_name_.end()) write_failure(Errc::NotFound, "no table called " + std::string(name));
  return tables_[found->second.primary];
}

const std::vector<std::size_t>& Writer::indexes_of(std::string_view name) const {
  static const std::vector<std::size_t> kNone;
  const auto found = by_name_.find(name);
  return found == by_name_.end() ? kNone : found->second.indexes;
}

void Writer::set_parameter(int index, std::int32_t value) {
  auto buffer = store_->edit(kParmsBuffer);
  if (!buffer) throw WriteFailure{buffer.error()};
  const auto put = [&](int offset, std::int32_t v) {
    if (offset + 4 > static_cast<int>(buffer->size())) write_failure(Errc::Parse, "database parameters run past their buffer");
    const auto u = static_cast<std::uint32_t>(v);
    for (int i = 0; i < 4; ++i) (*buffer)[static_cast<std::size_t>(offset + i)] = static_cast<std::byte>(u >> (24 - i * 8));
  };
  const detail::Bytes read(*buffer);
  const std::int32_t size = (*read.i32(kParmsLengthOffset) - 1) / 4;
  if (index >= size) put(kParmsLengthOffset, (index + 1) * 4 + 1);
  put(kParmsBase + index * 4, value);
}

namespace {

/// A table's master-table record, as it's stored.
std::string master_record(const TableInfo& t) {
  Record r;
  r.key = long_value(t.number);
  r.values.push_back(string_value(t.name));
  r.values.push_back(int_value(FieldKind::Int, t.schema.version));
  r.values.push_back(int_value(FieldKind::Int, t.root_buffer));
  r.values.push_back(int_value(FieldKind::Byte, static_cast<std::int8_t>(t.key_type_code)));
  Value types;
  types.kind = FieldKind::Binary;
  types.bytes = t.encoded_field_types;
  r.values.push_back(std::move(types));
  r.values.push_back(string_value(t.packed_names));
  r.values.push_back(int_value(FieldKind::Int, t.indexed_column));
  r.values.push_back(long_value(t.max_key));
  r.values.push_back(int_value(FieldKind::Int, t.record_count));
  const Schema& schema = Database::master_schema();
  std::string bytes(static_cast<std::size_t>(detail::record_length(schema, r)), '\0');
  detail::write_record(reinterpret_cast<std::byte*>(bytes.data()), schema, r);
  return bytes;
}

}  // namespace

void Writer::write_table_record(const TableInfo& t) {
  const Schema& schema = Database::master_schema();
  Tree master(*store_, schema, master_root_);
  (void)master.put(detail::encode_value(schema.key, long_value(t.number)), bytes_of(master_record(t)));
  if (master.root() != master_root_) {
    master_root_ = master.root();
    set_parameter(kMasterRootParm, master_root_);
  }
}

void Writer::erase_table_record(std::int64_t number) {
  const Schema& schema = Database::master_schema();
  Tree master(*store_, schema, master_root_);
  (void)master.erase(detail::encode_value(schema.key, long_value(number)));
  if (master.root() != master_root_) {
    master_root_ = master.root();
    set_parameter(kMasterRootParm, master_root_);
  }
}

void Writer::flush() {
  if (dirty_.empty()) return;
  // Each changed table's record, through the one tree: a commit changes a few, at every step.
  const Schema& schema = Database::master_schema();
  Tree master(*store_, schema, master_root_);
  for (std::int64_t number : dirty_) {
    const auto found = std::ranges::find_if(tables_, [&](const TableInfo& t) { return t.number == number; });
    if (found != tables_.end()) (void)master.put(detail::encode_value(schema.key, long_value(found->number)), bytes_of(master_record(*found)));
  }
  if (master.root() != master_root_) {
    master_root_ = master.root();
    set_parameter(kMasterRootParm, master_root_);
  }
  dirty_.clear();
}

std::int64_t Writer::create_table_record(const std::string& name, Schema schema, int indexed_column) {
  TableInfo t;
  t.number = next_table_++;
  t.name = name;
  store_schema(schema, t);
  t.schema = std::move(schema);
  t.indexed_column = indexed_column;
  t.max_key = std::numeric_limits<std::int64_t>::min();
  write_table_record(t);
  tables_.push_back(std::move(t));
  index_tables();
  return tables_.back().number;
}

Result<void> Writer::create_table(std::string_view name, Schema schema, const std::vector<int>& indexed_columns) {
  if (auto r = usable(true); !r) return r;
  if (find_table(name) != nullptr) return fail(Errc::InvalidArgument, "a table called " + std::string(name) + " exists");
  if (auto r = finish_schema(schema); !r) return r;
  for (int c : indexed_columns) {
    if (c < 0 || static_cast<std::size_t>(c) >= schema.columns.size()) return fail(Errc::InvalidArgument, "no such column to index");
  }
  if (!indexed_columns.empty() && schema.key.is_variable_length()) {
    return fail(Errc::InvalidArgument, "only fixed-length key tables may be indexed");
  }
  return guarded([&]() -> Result<void> {
    (void)create_table_record(std::string(name), schema, -1);
    for (int c : indexed_columns) (void)create_table_record(std::string(name), index_schema(schema, c), c);
    return {};
  });
}

Result<void> Writer::delete_table(std::string_view name) {
  if (auto r = usable(true); !r) return r;
  return guarded([&]() -> Result<void> {
    (void)primary(name);
    std::vector<std::int64_t> numbers;
    for (std::size_t i : indexes_of(name)) numbers.push_back(tables_[i].number);
    numbers.push_back(primary(name).number);
    for (std::int64_t number : numbers) {
      const auto found = std::ranges::find_if(tables_, [&](const TableInfo& t) { return t.number == number; });
      Tree tree(*store_, found->schema, found->root_buffer);
      tree.clear();
      erase_table_record(number);
      dirty_.erase(number);
      tables_.erase(found);
    }
    index_tables();
    return {};
  });
}

Result<void> Writer::rename_table(std::string_view from, std::string_view to) {
  if (auto r = usable(true); !r) return r;
  if (find_table(to) != nullptr) return fail(Errc::InvalidArgument, "a table called " + std::string(to) + " exists");
  return guarded([&]() -> Result<void> {
    (void)primary(from);
    const std::string old_name(from);
    for (TableInfo& t : tables_) {
      if (t.name == old_name) {
        t.name = std::string(to);
        dirty_.insert(t.number);
      }
    }
    index_tables();
    return {};
  });
}

void Writer::put_table(TableInfo& table, const std::string& key, std::span<const std::byte> record) {
  Tree tree(*store_, table.schema, table.root_buffer);
  const bool inserted = tree.put(key, record);
  table.root_buffer = tree.root();
  // Table.recordCount is a Java int: a count read from a database can be anything, and wraps.
  if (inserted) table.record_count = static_cast<int>(static_cast<std::uint32_t>(table.record_count) + 1U);
  dirty_.insert(table.number);
}

bool Writer::erase_table(TableInfo& table, const std::string& key) {
  Tree tree(*store_, table.schema, table.root_buffer);
  const bool removed = tree.erase(key);
  if (removed) {
    table.root_buffer = tree.root();
    table.record_count = static_cast<int>(static_cast<std::uint32_t>(table.record_count) - 1U);  // as Java's int
    dirty_.insert(table.number);
  }
  return removed;
}

void Writer::add_index_entry(TableInfo& index, const TableInfo& table, const Record& record) {
  const auto column = static_cast<std::size_t>(index.indexed_column);
  const Value& value = record.values[column];
  if (table.schema.columns[column].sparse && value.null) return;
  put_table(index, detail::encode_index_key(index.schema.key, value, record.key), {});
}

void Writer::delete_index_entry(TableInfo& index, const TableInfo& table, const Record& record) {
  const auto column = static_cast<std::size_t>(index.indexed_column);
  const Value& value = record.values[column];
  if (table.schema.columns[column].sparse && value.null) return;
  (void)erase_table(index, detail::encode_index_key(index.schema.key, value, record.key));
}

std::optional<Record> Writer::read_record(const TableInfo& table, const std::string& key) {
  Tree tree(*store_, table.schema, table.root_buffer);
  auto stored = tree.find(key);
  if (!stored) return std::nullopt;
  Record out;
  const detail::Bytes key_bytes(bytes_of(key));
  if (auto r = detail::read_value(key_bytes, 0, static_cast<std::int64_t>(key.size()), table.schema.key, out.key); !r) throw WriteFailure{r.error()};
  const detail::Bytes data(bytes_of(*stored));
  if (auto r = detail::read_record(data, 0, static_cast<std::int64_t>(stored->size()), table.schema, out); !r) throw WriteFailure{r.error()};
  return out;
}

Result<void> Writer::put(std::string_view table, const Record& record) {
  if (auto r = usable(true); !r) return r;
  const TableInfo* info = find_table(table);
  if (info == nullptr) return fail(Errc::NotFound, "no table called " + std::string(table));
  const Schema& schema = info->schema;
  if (record.values.size() != schema.columns.size()) return fail(Errc::InvalidArgument, "the record's columns don't match its table");
  if (auto r = check_key(schema, record.key); !r) return r;
  for (std::size_t c = 0; c < schema.columns.size(); ++c) {
    if (auto r = detail::check_value(schema.columns[c].type, record.values[c]); !r) return r;
  }
  return guarded([&]() -> Result<void> {
    TableInfo& t = primary(table);
    const std::string key = detail::encode_value(schema.key, record.key);
    const std::vector<std::size_t>& indexes = indexes_of(table);
    std::optional<Record> old;
    if (!indexes.empty() || listing(t)) old = read_record(t, key);
    if (listing(t)) note_change(t, record.key, old, record);
    if (old) {
      for (std::size_t i : indexes) {
        const auto column = static_cast<std::size_t>(tables_[i].indexed_column);
        if (same_value(old->values[column], record.values[column])) continue;
        delete_index_entry(tables_[i], t, *old);
        add_index_entry(tables_[i], t, record);
      }
    }
    std::string bytes(static_cast<std::size_t>(detail::record_length(schema, record)), '\0');
    detail::write_record(reinterpret_cast<std::byte*>(bytes.data()), schema, record);
    put_table(t, key, bytes_of(bytes));
    if (schema.long_keys() && t.max_key < record.key.integer) t.max_key = record.key.integer;
    if (!old) {
      for (std::size_t i : indexes) add_index_entry(tables_[i], t, record);
    }
    return {};
  });
}

Result<bool> Writer::erase(std::string_view table, const Value& key) {
  if (auto r = usable(true); !r) return std::unexpected(r.error());
  const TableInfo* info = find_table(table);
  if (info == nullptr) return fail(Errc::NotFound, "no table called " + std::string(table));
  if (auto r = check_key(info->schema, key); !r) return std::unexpected(r.error());
  return guarded([&]() -> Result<bool> {
    TableInfo& t = primary(table);
    const std::string encoded = detail::encode_value(t.schema.key, key);
    const std::vector<std::size_t>& indexes = indexes_of(table);
    if (!indexes.empty() || listing(t)) {
      std::optional<Record> old = read_record(t, encoded);
      if (!old) return false;
      for (std::size_t i : indexes) delete_index_entry(tables_[i], t, *old);
      if (listing(t)) note_change(t, key, std::move(old), std::nullopt);
    }
    return erase_table(t, encoded);
  });
}

Result<std::int64_t> Writer::erase_range(std::string_view table, const Value& first, const Value& last) {
  if (auto r = usable(true); !r) return std::unexpected(r.error());
  const TableInfo* info = find_table(table);
  if (info == nullptr) return fail(Errc::NotFound, "no table called " + std::string(table));
  if (auto r = check_key(info->schema, first); !r) return std::unexpected(r.error());
  if (auto r = check_key(info->schema, last); !r) return std::unexpected(r.error());
  return guarded([&]() -> Result<std::int64_t> {
    TableInfo& t = primary(table);
    const std::string low = detail::encode_value(t.schema.key, first);
    const std::string high = detail::encode_value(t.schema.key, last);
    const auto as_span = [](const std::string& s) { return bytes_of(s); };
    if (detail::compare_stored(t.schema.key, as_span(low), as_span(high)) > 0) write_failure(Errc::InvalidArgument, "the range runs backwards");
    const std::vector<std::size_t>& indexes = indexes_of(table);
    std::int64_t removed = 0;
    while (true) {
      Tree tree(*store_, t.schema, t.root_buffer);
      std::optional<std::string> key = tree.at_or_after(low);
      if (!key || detail::compare_stored(t.schema.key, as_span(*key), as_span(high)) > 0) break;
      if (!indexes.empty() || listing(t)) {
        std::optional<Record> old = read_record(t, *key);
        for (std::size_t i : indexes) delete_index_entry(tables_[i], t, *old);
        if (listing(t)) note_change(t, old->key, old, std::nullopt);
      }
      (void)erase_table(t, *key);
      ++removed;
    }
    return removed;
  });
}

Result<void> Writer::clear(std::string_view table) {
  if (auto r = usable(true); !r) return r;
  return guarded([&]() -> Result<void> {
    if (listing(primary(table))) {
      const TableInfo& t = primary(table);
      auto walked = detail::walk_table(*store_, t.schema, t.root_buffer, [&](const Record& r) {
        note_change(t, r.key, r, std::nullopt);
        return true;
      });
      if (!walked) throw WriteFailure{walked.error()};
    }
    std::vector<std::size_t> all = indexes_of(table);
    all.insert(all.begin(), static_cast<std::size_t>(&primary(table) - tables_.data()));
    for (std::size_t i : all) {
      TableInfo& t = tables_[i];
      Tree tree(*store_, t.schema, t.root_buffer);
      tree.clear();
      t.root_buffer = -1;
      t.record_count = 0;
      t.max_key = std::numeric_limits<std::int64_t>::min();
      dirty_.insert(t.number);
    }
    return {};
  });
}

Result<std::optional<Record>> Writer::get(std::string_view table, const Value& key) {
  if (auto r = usable(false); !r) return std::unexpected(r.error());
  const TableInfo* info = find_table(table);
  if (info == nullptr) return fail(Errc::NotFound, "no table called " + std::string(table));
  if (auto r = check_key(info->schema, key); !r) return std::unexpected(r.error());
  return guarded([&]() -> Result<std::optional<Record>> { return read_record(*info, detail::encode_value(info->schema.key, key)); });
}

Result<std::optional<Record>> Writer::before(std::string_view table, const Value& key) {
  if (auto r = usable(false); !r) return std::unexpected(r.error());
  const TableInfo* info = find_table(table);
  if (info == nullptr) return fail(Errc::NotFound, "no table called " + std::string(table));
  if (auto r = check_key(info->schema, key); !r) return std::unexpected(r.error());
  return guarded([&]() -> Result<std::optional<Record>> {
    Tree tree(*store_, info->schema, info->root_buffer);
    const auto found = tree.before(detail::encode_value(info->schema.key, key));
    if (!found) return std::optional<Record>{};
    return read_record(*info, *found);
  });
}

Result<std::optional<Record>> Writer::after(std::string_view table, const Value& key) {
  if (auto r = usable(false); !r) return std::unexpected(r.error());
  const TableInfo* info = find_table(table);
  if (info == nullptr) return fail(Errc::NotFound, "no table called " + std::string(table));
  if (auto r = check_key(info->schema, key); !r) return std::unexpected(r.error());
  return guarded([&]() -> Result<std::optional<Record>> {
    Tree tree(*store_, info->schema, info->root_buffer);
    const auto found = tree.after(detail::encode_value(info->schema.key, key));
    if (!found) return std::optional<Record>{};
    return read_record(*info, *found);
  });
}

Result<std::vector<Value>> Writer::keys_where(std::string_view table, int column, const Value& value) {
  if (auto r = usable(false); !r) return std::unexpected(r.error());
  const TableInfo* info = find_table(table);
  if (info == nullptr) return fail(Errc::NotFound, "no table called " + std::string(table));
  const TableInfo* index = nullptr;
  for (std::size_t i : indexes_of(table)) {
    if (tables_[i].indexed_column == column) index = &tables_[i];
  }
  if (index == nullptr) return fail(Errc::InvalidArgument, "column " + std::to_string(column) + " of " + info->name + " has no index");
  return guarded([&]() -> Result<std::vector<Value>> {
    const FieldType& key_type = index->schema.key;
    Value lowest;
    lowest.kind = info->schema.key.kind;
    lowest.integer = std::numeric_limits<std::int64_t>::min();
    if (lowest.kind == FieldKind::Fixed10) lowest.bytes.assign(10, '\0');
    if (lowest.kind == FieldKind::Int) lowest.integer = std::numeric_limits<std::int32_t>::min();
    const std::string start = detail::encode_index_key(key_type, value, lowest);
    // To the first key whose value is greater, walking the index as FieldIndexTable's
    // PrimaryKeyIterator does (Database::keys_where).
    const FieldType indexed{.kind = key_type.indexed, .indexed = FieldKind::Long, .primary_key = FieldKind::Long, .code = 0};
    Tree tree(*store_, index->schema, index->root_buffer);
    std::vector<Value> out;
    tree.walk_keys(start, [&](const std::string& key) {
      const auto at = detail::stored_length(indexed, bytes_of(key));
      if (!at) throw WriteFailure{at.error()};
      if (detail::compare_stored(indexed, bytes_of(key), bytes_of(start)) > 0) return false;
      const detail::Bytes bytes(bytes_of(key));
      Value found;
      if (auto r = detail::read_value(bytes, *at, static_cast<std::int64_t>(key.size()), info->schema.key, found); !r) throw WriteFailure{r.error()};
      // A long value is indexed by its start, so the record has the last word.
      const auto column_at = static_cast<std::size_t>(column);
      if (info->schema.columns[column_at].type.is_variable_length()) {
        std::optional<Record> record = read_record(*info, detail::encode_value(info->schema.key, found));
        if (!record || !same_value(record->values[column_at], value)) return true;
      }
      out.push_back(std::move(found));
      return true;
    });
    return out;
  });
}

Result<std::optional<std::pair<Value, Value>>> Writer::index_at_or_after(std::string_view table, int column, const Value& value) {
  if (auto r = usable(false); !r) return std::unexpected(r.error());
  const TableInfo* info = find_table(table);
  if (info == nullptr) return fail(Errc::NotFound, "no table called " + std::string(table));
  const TableInfo* index = nullptr;
  for (std::size_t i : indexes_of(table)) {
    if (tables_[i].indexed_column == column) index = &tables_[i];
  }
  if (index == nullptr) return fail(Errc::InvalidArgument, "column " + std::to_string(column) + " of " + info->name + " has no index");
  if (info->schema.columns[static_cast<std::size_t>(column)].type.is_variable_length()) {
    return fail(Errc::InvalidArgument, "column " + std::to_string(column) + " of " + info->name + " isn't fixed-length");
  }
  return guarded([&]() -> Result<std::optional<std::pair<Value, Value>>> {
    const FieldType& key_type = index->schema.key;
    Value lowest;
    lowest.kind = info->schema.key.kind;
    lowest.integer = std::numeric_limits<std::int64_t>::min();
    if (lowest.kind == FieldKind::Fixed10) lowest.bytes.assign(10, '\0');
    if (lowest.kind == FieldKind::Int) lowest.integer = std::numeric_limits<std::int32_t>::min();
    Tree tree(*store_, index->schema, index->root_buffer);
    const auto key = tree.at_or_after(detail::encode_index_key(key_type, value, lowest));
    if (!key) return std::optional<std::pair<Value, Value>>{};
    const detail::Bytes bytes(bytes_of(*key));
    Value found;
    if (auto r = detail::read_value(bytes, 0, static_cast<std::int64_t>(key->size()), key_type, found); !r) throw WriteFailure{r.error()};
    return std::optional<std::pair<Value, Value>>{std::pair{found.index.at(0), found.index.at(1)}};
  });
}

Result<std::optional<std::pair<Value, Value>>> Writer::index_next(std::string_view table, int column, const Value& value, const std::optional<Value>& key,
                                                                  bool forward) {
  if (auto r = usable(false); !r) return std::unexpected(r.error());
  const TableInfo* info = find_table(table);
  if (info == nullptr) return fail(Errc::NotFound, "no table called " + std::string(table));
  const TableInfo* index = nullptr;
  for (std::size_t i : indexes_of(table)) {
    if (tables_[i].indexed_column == column) index = &tables_[i];
  }
  if (index == nullptr) return fail(Errc::InvalidArgument, "column " + std::to_string(column) + " of " + info->name + " has no index");
  if (info->schema.columns[static_cast<std::size_t>(column)].type.is_variable_length()) {
    return fail(Errc::InvalidArgument, "column " + std::to_string(column) + " of " + info->name + " isn't fixed-length");
  }
  const FieldKind kind = info->schema.key.kind;
  if (kind != FieldKind::Long && kind != FieldKind::Int) return fail(Errc::InvalidArgument, info->name + " isn't keyed by longs or ints");
  return guarded([&]() -> Result<std::optional<std::pair<Value, Value>>> {
    const FieldType& key_type = index->schema.key;
    Tree tree(*store_, index->schema, index->root_buffer);
    std::optional<std::string> next;
    if (key) {
      const std::string at = detail::encode_index_key(key_type, value, *key);
      next = forward ? tree.after(at) : tree.before(at);
    } else {
      Value edge;
      edge.kind = kind;
      const bool ints = kind == FieldKind::Int;
      edge.integer = forward ? (ints ? std::numeric_limits<std::int32_t>::min() : std::numeric_limits<std::int64_t>::min())
                             : (ints ? std::numeric_limits<std::int32_t>::max() : std::numeric_limits<std::int64_t>::max());
      const std::string at = detail::encode_index_key(key_type, value, edge);
      next = tree.at_or_after(at);
      if (!forward && (!next || *next != at)) next = tree.before(at);
    }
    if (!next) return std::optional<std::pair<Value, Value>>{};
    const detail::Bytes bytes(bytes_of(*next));
    Value found;
    if (auto r = detail::read_value(bytes, 0, static_cast<std::int64_t>(next->size()), key_type, found); !r) throw WriteFailure{r.error()};
    return std::optional<std::pair<Value, Value>>{std::pair{found.index.at(0), found.index.at(1)}};
  });
}

Result<void> Writer::scan(std::string_view table, const std::function<bool(const Record&)>& visit) {
  if (auto r = usable(false); !r) return r;
  const TableInfo* info = find_table(table);
  if (info == nullptr) return fail(Errc::NotFound, "no table called " + std::string(table));
  return detail::walk_table(*store_, info->schema, info->root_buffer, visit);
}

Result<std::int64_t> Writer::next_key(std::string_view table) const {
  const TableInfo* info = find_table(table);
  if (info == nullptr) return fail(Errc::NotFound, "no table called " + std::string(table));
  return info->max_key == std::numeric_limits<std::int64_t>::min() ? 0 : info->max_key + 1;
}

Result<int> Writer::create_chained(int size, bool masked) {
  if (auto r = usable(true); !r) return std::unexpected(r.error());
  return guarded([&]() -> Result<int> { return ChainedEditor(*store_, size, masked).id(); });
}

bool Writer::chained_in_one_buffer(int size) const { return ChainedEditor::single(*store_, size); }

Result<void> Writer::write_chained(int id, int offset, std::span<const std::byte> data, std::optional<int> shadow) {
  if (auto r = usable(true); !r) return r;
  return guarded([&]() -> Result<void> {
    if (shadow) {
      ChainedEditor source(*store_, *shadow);
      ChainedEditor(*store_, id).put(offset, data, &source);
    } else {
      ChainedEditor(*store_, id).put(offset, data);
    }
    Value key;
    key.kind = FieldKind::Long;
    key.integer = id;
    if (!pending_everything_) pending_.push_back(RecordChange{std::string(kChainedBytes), std::move(key), std::nullopt, std::nullopt});
    return {};
  });
}

void Writer::note_change(std::string_view table, const Value& key, std::int64_t size) {
  if (!tracking_ || pending_everything_) return;
  Record record;
  record.key = key;
  Value length;
  length.kind = FieldKind::Long;
  length.integer = size;
  record.values = {length};
  pending_.push_back(RecordChange{std::string(table), key, record, record});
}

Result<void> Writer::read_chained(int id, int offset, std::span<std::byte> out) {
  if (auto r = usable(false); !r) return r;
  return guarded([&]() -> Result<void> {
    ChainedEditor(*store_, id).get(offset, out);
    return {};
  });
}

Result<void> Writer::resize_chained(int id, int size, bool preserve) {
  if (auto r = usable(true); !r) return r;
  return guarded([&]() -> Result<void> {
    ChainedEditor(*store_, id).set_size(size, preserve);
    return {};
  });
}

Result<void> Writer::delete_chained(int id) {
  if (auto r = usable(true); !r) return r;
  return guarded([&]() -> Result<void> {
    ChainedEditor(*store_, id).erase();
    return {};
  });
}

Result<int> Writer::split_chained(int id, int offset) {
  if (auto r = usable(true); !r) return std::unexpected(r.error());
  return guarded([&]() -> Result<int> { return ChainedEditor(*store_, id).split(offset).id(); });
}

Result<void> Writer::join_chained(int id, int other) {
  if (auto r = usable(true); !r) return r;
  return guarded([&]() -> Result<void> {
    ChainedEditor tail(*store_, other);
    ChainedEditor(*store_, id).append(tail);
    return {};
  });
}

bool Writer::can_undo() const { return store_->can_undo(); }
bool Writer::can_redo() const { return store_->can_redo(); }

Result<bool> Writer::undo() {
  if (!store_->undo()) return false;
  if (auto r = reload(); !r) return std::unexpected(r.error());
  last_ = Changes{};
  if (!undo_steps_.empty()) {
    Step step = std::move(undo_steps_.back());
    undo_steps_.pop_back();
    last_.everything = step.everything;
    last_.unlisted = step.unlisted;
    for (auto it = step.changes.rbegin(); it != step.changes.rend(); ++it) {
      last_.records.push_back(RecordChange{it->table, it->key, it->after, it->before});
    }
    redo_steps_.push_back(std::move(step));
  }
  return true;
}

void Writer::discard_redo() {
  store_->discard_redo();
  if (!redo_steps_.empty()) redo_steps_.pop_back();
}

Result<bool> Writer::redo() {
  if (!store_->redo()) return false;
  if (auto r = reload(); !r) return std::unexpected(r.error());
  last_ = Changes{};
  if (!redo_steps_.empty()) {
    Step step = std::move(redo_steps_.back());
    redo_steps_.pop_back();
    last_.everything = step.everything;
    last_.unlisted = step.unlisted;
    last_.records = step.changes;
    undo_steps_.push_back(std::move(step));
  }
  return true;
}

std::vector<std::string> Writer::undo_names() const {
  std::vector<std::string> out;
  for (auto it = undo_steps_.rbegin(); it != undo_steps_.rend(); ++it) out.push_back(it->name);
  return out;
}

std::vector<std::string> Writer::redo_names() const {
  std::vector<std::string> out;
  for (auto it = redo_steps_.rbegin(); it != redo_steps_.rend(); ++it) out.push_back(it->name);
  return out;
}

bool Writer::changed() const { return store_->changed(); }

std::optional<int> Writer::unsaved_steps() const { return store_->unsaved_steps(); }

void Writer::mark_saved() { store_->mark_saved(); }

namespace {

int version_of(const std::filesystem::path& file) {
  const std::string name = file.filename().string();  // db.N.gbf
  return std::atoi(name.c_str() + 3);
}

// Oldest first, so what's over the limit can go.
std::vector<std::filesystem::path> backups_in(const std::filesystem::path& dir) {
  std::vector<std::filesystem::path> out;
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
    const std::string name = entry.path().filename().string();
    if (name.starts_with("db.") && name.ends_with(".gbf")) out.push_back(entry.path());
  }
  std::ranges::sort(out, {}, version_of);
  return out;
}

Result<void> keep_backup(const std::filesystem::path& old_file, const SaveOptions& options) {
  std::error_code ec;
  if (options.backup_dir.empty() || options.backups_kept <= 0) {
    std::filesystem::remove(old_file, ec);
    if (ec) return fail(Errc::Io, "can't remove " + old_file.string() + ": " + ec.message());
    return {};
  }
  std::filesystem::create_directories(options.backup_dir, ec);
  if (ec) return fail(Errc::Io, "can't make " + options.backup_dir.string() + ": " + ec.message());
  const std::filesystem::path target = options.backup_dir / old_file.filename();
  std::filesystem::rename(old_file, target, ec);
  if (ec) {  // the sidecar is on another file system
    std::filesystem::copy_file(old_file, target, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) return fail(Errc::Io, "can't back up " + old_file.string() + ": " + ec.message());
    std::filesystem::remove(old_file, ec);
  }
  std::vector<std::filesystem::path> kept = backups_in(options.backup_dir);
  while (static_cast<int>(kept.size()) > options.backups_kept) {
    std::filesystem::remove(kept.front(), ec);
    kept.erase(kept.begin());
  }
  return {};
}

}  // namespace

Result<void> Writer::save(const std::filesystem::path& item_dir, const SaveOptions& options) {
  if (auto r = usable(false); !r) return r;
  if (in_transaction()) return fail(Errc::InvalidArgument, "can't save during a transaction");
  std::error_code ec;
  std::filesystem::create_directories(item_dir, ec);
  auto current = current_buffer_file(item_dir);
  const int version = current ? version_of(*current) : 0;
  if (!current && current.error().code != Errc::NotFound) return std::unexpected(current.error());
  const std::filesystem::path target = item_dir / ("db." + std::to_string(version + 1) + ".gbf");
  const std::filesystem::path temporary = target.string() + ".tmp";
  const int fd = ::open(temporary.c_str(), O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0644);
  if (fd < 0) return fail(Errc::Io, "can't write " + temporary.string() + ": " + std::strerror(errno));
  const Snapshot view = store_->snapshot();
  auto written = store_->write_file(view, fd);
  ::close(fd);
  if (!written) {
    std::filesystem::remove(temporary, ec);
    return written;
  }
  std::filesystem::rename(temporary, target, ec);
  if (ec) return fail(Errc::Io, "can't move " + target.string() + " into place: " + ec.message());
  const int dir = ::open(item_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dir >= 0) {
    ::fsync(dir);
    ::close(dir);
  }
  auto saved = BufferFile::open(target);
  if (!saved) return std::unexpected(saved.error());
  store_->rebase(std::move(*saved));
  latest_.reset();
  Store::clear_recovery(item_dir);
  if (current) return keep_backup(*current, options);
  return {};
}

Result<void> Writer::save_copy(const std::filesystem::path& path) {
  if (auto r = usable(false); !r) return r;
  const std::filesystem::path temporary = path.string() + ".tmp";
  const int fd = ::open(temporary.c_str(), O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0644);
  if (fd < 0) return fail(Errc::Io, "can't write " + temporary.string() + ": " + std::strerror(errno));
  auto written = store_->write_file(store_->snapshot(), fd);
  ::close(fd);
  std::error_code ec;
  if (!written) {
    std::filesystem::remove(temporary, ec);
    return written;
  }
  std::filesystem::rename(temporary, path, ec);
  if (ec) return fail(Errc::Io, "can't move " + path.string() + " into place: " + ec.message());
  return {};
}

Result<void> Writer::write_recovery(const std::filesystem::path& item_dir) { return store_->write_recovery(store_->snapshot(), item_dir); }

bool Writer::can_recover(const std::filesystem::path& item_dir) const { return store_->can_recover(item_dir); }

Result<bool> Writer::recover(const std::filesystem::path& item_dir) {
  auto recovered = store_->recover(item_dir);
  if (!recovered || !*recovered) return recovered;
  if (auto r = reload(); !r) return std::unexpected(r.error());
  undo_steps_.clear();
  redo_steps_.clear();
  last_ = Changes{.everything = true, .records = {}};
  return true;
}

Result<void> Writer::check() {
  if (auto r = usable(false); !r) return r;
  return guarded([&]() -> Result<void> {
    {
      Tree master(*store_, Database::master_schema(), master_root_);
      auto n = master.check();
      if (!n) return fail(n.error().code, "master table: " + n.error().message);
      if (*n != static_cast<std::int64_t>(tables_.size())) return fail(Errc::Parse, "master table has the wrong number of records");
    }
    for (const TableInfo& t : tables_) {
      Tree tree(*store_, t.schema, t.root_buffer);
      auto n = tree.check();
      if (!n) return fail(n.error().code, "table " + t.name + ": " + n.error().message);
      if (*n != t.record_count) {
        return fail(Errc::Parse, "table " + t.name + " holds " + std::to_string(*n) + " records, not " + std::to_string(t.record_count));
      }
    }
    for (const TableInfo& t : tables_) {
      const std::vector<std::size_t> indexes = t.is_index() ? std::vector<std::size_t>{} : indexes_of(t.name);
      if (indexes.empty()) continue;
      std::vector<std::vector<std::string>> wanted(indexes.size());
      auto walked = detail::walk_table(*store_, t.schema, t.root_buffer, [&](const Record& r) {
        for (std::size_t i = 0; i < indexes.size(); ++i) {
          const TableInfo& index = tables_[indexes[i]];
          const auto column = static_cast<std::size_t>(index.indexed_column);
          if (t.schema.columns[column].sparse && r.values[column].null) continue;
          wanted[i].push_back(detail::encode_index_key(index.schema.key, r.values[column], r.key));
        }
        return true;
      });
      if (!walked) return walked;
      for (std::size_t i = 0; i < indexes.size(); ++i) {
        const TableInfo& index = tables_[indexes[i]];
        const auto before = [&](const std::string& a, const std::string& b) {
          return detail::compare_stored(index.schema.key, bytes_of(a), bytes_of(b)) < 0;
        };
        std::ranges::sort(wanted[i], before);
        std::size_t at = 0;
        bool same = true;
        auto entries = detail::walk_table(*store_, index.schema, index.root_buffer, [&](const Record& r) {
          const std::string key = detail::encode_value(index.schema.key, r.key);
          if (at >= wanted[i].size() || wanted[i][at] != key) same = false;
          ++at;
          return same;
        });
        if (!entries) return entries;
        if (!same || at != wanted[i].size()) {
          return fail(Errc::Parse, "the index on column " + std::to_string(index.indexed_column) + " of " + t.name + " doesn't match the table");
        }
      }
    }
    return {};
  });
}

}  // namespace geryon::db
