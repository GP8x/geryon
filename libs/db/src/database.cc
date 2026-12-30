#include "geryon/db/database.hh"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <limits>
#include <optional>
#include <stdexcept>

#include "btree.hh"
#include "bytes.hh"
#include "chained.hh"
#include "codec.hh"
#include "tree.hh"
#include "geryon/db/packed.hh"

namespace geryon::db {

namespace {
// DBParms lives in buffer 0, laid out like a one-buffer chained buffer:
// type(1) = 9, data length(4), version(1) = 1, then int parameters.
constexpr int kParmsBuffer = 0;
constexpr std::uint8_t kParmsNodeType = 9;
constexpr std::uint8_t kParmsVersion = 1;
constexpr int kParmsLengthOffset = 1;
constexpr int kParmsVersionOffset = 5;
constexpr int kParmsBase = 6;
constexpr int kMasterRootParm = 0;
constexpr int kDatabaseIdHighParm = 1;
constexpr int kDatabaseIdLowParm = 2;

enum MasterColumn : std::size_t {
  kName,
  kVersion,
  kRootBuffer,
  kKeyType,
  kFieldTypes,
  kFieldNames,
  kIndexColumn,
  kMaxKey,
  kRecordCount,
};

Schema make_master_schema() {
  auto t = [](FieldKind k) { return FieldType{.kind = k, .indexed = k, .primary_key = k, .code = static_cast<std::uint8_t>(k)}; };
  Schema s;
  s.key_name = "TableNum";
  s.key = t(FieldKind::Long);
  const std::array<std::pair<const char*, FieldKind>, 9> columns = {{
      {"TableName", FieldKind::String},
      {"SchemaVersion", FieldKind::Int},
      {"RootBufferId", FieldKind::Int},
      {"KeyType", FieldKind::Byte},
      {"FieldTypes", FieldKind::Binary},
      {"FieldNames", FieldKind::String},
      {"IndexColumn", FieldKind::Int},
      {"MaxKey", FieldKind::Long},
      {"RecordCount", FieldKind::Int},
  }};
  for (const auto& [name, kind] : columns) s.columns.push_back(Column{.name = name, .type = t(kind), .sparse = false});
  s.variable_length = true;
  return s;
}

bool starts_with_magic(int fd, std::span<const std::uint8_t> magic) {
  std::array<std::uint8_t, 8> head{};
  const auto n = ::pread(fd, head.data(), magic.size(), 0);
  return n == static_cast<ssize_t>(magic.size()) && std::equal(magic.begin(), magic.end(), head.begin());
}
}  // namespace

const Schema& Database::master_schema() {
  static const Schema schema = make_master_schema();
  return schema;
}

Result<std::filesystem::path> current_buffer_file(const std::filesystem::path& item_dir) {
  std::error_code ec;
  int best = -1;
  std::filesystem::path best_path;
  for (const auto& entry : std::filesystem::directory_iterator(item_dir, ec)) {
    const std::string name = entry.path().filename().string();
    // db.<version>.gbf; ver.N.gbf and change.*.gbf are versioning state, not the item.
    if (!name.starts_with("db.") || !name.ends_with(".gbf")) continue;
    const std::string_view digits(name.data() + 3, name.size() - 7);
    int v = -1;
    auto [end, err] = std::from_chars(digits.data(), digits.data() + digits.size(), v);
    if (err != std::errc{} || end != digits.data() + digits.size() || v < 0) continue;
    if (v > best) {
      best = v;
      best_path = entry.path();
    }
  }
  if (ec) return fail(Errc::Io, item_dir.string() + ": " + ec.message());
  if (best < 0) return fail(Errc::NotFound, item_dir.string() + " holds no db.N.gbf buffer file");
  return best_path;
}

Result<std::unique_ptr<Database>> Database::open(const std::filesystem::path& path, const UnpackOptions& unpack) {
  std::error_code ec;
  if (std::filesystem::is_directory(path, ec)) {
    auto file = current_buffer_file(path);
    if (!file) return std::unexpected(file.error());
    auto bf = BufferFile::open(*file);
    if (!bf) return std::unexpected(bf.error());
    return open(std::move(*bf));
  }
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return fail(errno == ENOENT ? Errc::NotFound : Errc::Io, "cannot open " + path.string() + ": " + std::strerror(errno));
  }
  constexpr std::array<std::uint8_t, 4> kJavaStream = {0xac, 0xed, 0x00, 0x05};
  const bool packed = starts_with_magic(fd, kJavaStream);
  ::close(fd);
  if (packed) {
    auto bf = db::unpack(path, unpack);
    if (!bf) return std::unexpected(bf.error());
    return open(std::move(*bf));
  }
  auto bf = BufferFile::open(path);
  if (!bf) return std::unexpected(bf.error());
  return open(std::move(*bf));
}

Result<std::unique_ptr<Database>> Database::open(std::unique_ptr<BufferFile> file) {
  auto store = Store::open(std::move(file));
  if (!store) return std::unexpected(store.error());
  return open(std::move(*store));
}

Result<std::unique_ptr<Database>> Database::open(std::shared_ptr<Store> store) {
  std::unique_ptr<Database> db(new Database);
  db->snapshot_ = store->snapshot();
  db->store_ = std::move(store);
  if (auto r = db->load(); !r) {
    return fail(r.error().code, db->snapshot_.description() + ": " + r.error().message);
  }
  return db;
}

Result<std::unique_ptr<Database>> Database::open(std::shared_ptr<Store> store, std::vector<std::shared_ptr<const TableInfo>> tables) {
  std::unique_ptr<Database> db(new Database);
  db->snapshot_ = store->snapshot();
  db->store_ = std::move(store);
  if (auto r = db->load_parameters(); !r) {
    return fail(r.error().code, db->snapshot_.description() + ": " + r.error().message);
  }
  db->tables_ = std::move(tables);
  return db;
}

std::int64_t Database::database_id() const {
  if (params_.size() <= kDatabaseIdLowParm) return 0;
  return static_cast<std::int64_t>((static_cast<std::uint64_t>(static_cast<std::uint32_t>(params_[kDatabaseIdHighParm])) << 32) |
                                   static_cast<std::uint32_t>(params_[kDatabaseIdLowParm]));
}

const TableInfo* Database::find_table(std::string_view name) const {
  for (const auto& t : tables_) {
    if (!t->is_index() && t->name == name) return t.get();
  }
  return nullptr;
}

Result<void> Database::load_parameters() {
  if (snapshot_.buffer_count() < 1) return fail(Errc::Parse, "no buffers");
  auto parms = snapshot_.buffer(kParmsBuffer);
  if (!parms) return fail(Errc::Parse, "database parameters: " + parms.error().message);
  const detail::Bytes p(*parms);
  if (*p.u8(0) != kParmsNodeType) return fail(Errc::Parse, "buffer 0 is not a database parameter buffer");
  if (*p.u8(kParmsVersionOffset) != kParmsVersion) return fail(Errc::Unsupported, "unsupported database parameter version");
  const std::int32_t data_length = *p.i32(kParmsLengthOffset);
  if (data_length < 1) return fail(Errc::Parse, "corrupt database parameters");
  const std::int32_t count = (data_length - 1) / 4;
  for (std::int32_t i = 0; i < count; ++i) {
    auto v = p.i32(kParmsBase + 4 * static_cast<std::int64_t>(i));
    if (!v) return fail(Errc::Parse, "database parameters run past their buffer");
    params_.push_back(*v);
  }
  if (params_.empty()) return fail(Errc::Parse, "no master table");
  return {};
}

Result<void> Database::load() {
  if (auto r = load_parameters(); !r) return r;
  std::optional<Error> problem;
  auto r = detail::walk_table(snapshot_, master_schema(), params_[kMasterRootParm], [&](const Record& rec) {
    const auto& v = rec.values;
    TableInfo t;
    t.number = rec.key.integer;
    t.name = v[kName].bytes;
    t.root_buffer = static_cast<int>(v[kRootBuffer].integer);
    t.indexed_column = static_cast<int>(v[kIndexColumn].integer);
    t.max_key = v[kMaxKey].integer;
    t.record_count = static_cast<int>(v[kRecordCount].integer);
    t.key_type_code = static_cast<std::uint8_t>(v[kKeyType].integer);
    t.encoded_field_types = v[kFieldTypes].bytes;
    t.packed_names = v[kFieldNames].bytes;
    auto schema = Schema::decode(static_cast<int>(v[kVersion].integer), t.key_type_code,
                                 std::as_bytes(std::span(t.encoded_field_types)), t.packed_names);
    if (!schema) {
      problem = Error{schema.error().code, "table '" + t.name + "': " + schema.error().message};
      return false;
    }
    t.schema = std::move(*schema);
    tables_.push_back(std::make_shared<const TableInfo>(std::move(t)));
    return true;
  });
  if (!r) return fail(r.error().code, "master table: " + r.error().message);
  if (problem) return std::unexpected(*problem);
  return {};
}

Result<void> Database::scan(const TableInfo& table, const std::function<bool(const Record&)>& visit,
                            ScanStats* stats) const {
  return detail::walk_table(snapshot_, table.schema, table.root_buffer, visit, stats);
}

namespace {

std::span<const std::byte> bytes_of(const std::string& s) { return std::as_bytes(std::span(s)); }

// What Tree throws, as an error.
template <class F>
auto guarded(F&& body) -> decltype(body()) {
  try {
    return body();
  } catch (const detail::WriteFailure& f) {
    return std::unexpected(f.error);
  } catch (const std::out_of_range& e) {
    return fail(Errc::Parse, e.what());
  }
}

}  // namespace

Result<std::optional<Record>> Database::get(const TableInfo& table, const Value& key) const {
  if (table.schema.long_keys() && key.kind != FieldKind::Long) return fail(Errc::InvalidArgument, "this table has long keys");
  if (auto r = detail::check_value(table.schema.key, key); !r) return std::unexpected(r.error());
  return guarded([&]() -> Result<std::optional<Record>> {
    detail::Tree tree(snapshot_, table.schema, table.root_buffer);
    const std::string encoded = detail::encode_value(table.schema.key, key);
    const auto stored = tree.find(encoded);
    if (!stored) return std::optional<Record>{};
    Record out;
    const detail::Bytes key_bytes(bytes_of(encoded));
    if (auto r = detail::read_value(key_bytes, 0, static_cast<std::int64_t>(encoded.size()), table.schema.key, out.key); !r) {
      return std::unexpected(r.error());
    }
    const detail::Bytes data(bytes_of(*stored));
    if (auto r = detail::read_record(data, 0, static_cast<std::int64_t>(stored->size()), table.schema, out); !r) return std::unexpected(r.error());
    return std::optional<Record>{std::move(out)};
  });
}

Result<std::vector<Value>> Database::keys_where(const TableInfo& table, int column, const Value& value) const {
  const TableInfo* index = nullptr;
  for (const auto& t : tables_) {
    if (t->is_index() && t->name == table.name && t->indexed_column == column) index = t.get();
  }
  if (index == nullptr) return fail(Errc::InvalidArgument, "column " + std::to_string(column) + " of " + table.name + " has no index");
  return guarded([&]() -> Result<std::vector<Value>> {
    // As Writer::keys_where: the index's keys are the value then the record's key, so those of
    // `value` follow the lowest key there could be, and end before the first whose value is
    // greater, walking the index as FieldIndexTable's PrimaryKeyIterator does.
    Value lowest;
    lowest.kind = table.schema.key.kind;
    lowest.integer = std::numeric_limits<std::int64_t>::min();
    if (lowest.kind == FieldKind::Fixed10) lowest.bytes.assign(10, '\0');
    if (lowest.kind == FieldKind::Int) lowest.integer = std::numeric_limits<std::int32_t>::min();
    const std::string start = detail::encode_index_key(index->schema.key, value, lowest);
    const FieldType indexed{.kind = index->schema.key.indexed, .indexed = FieldKind::Long, .primary_key = FieldKind::Long, .code = 0};
    detail::Tree tree(snapshot_, index->schema, index->root_buffer);
    std::vector<Value> out;
    tree.walk_keys(start, [&](const std::string& key) {
      const auto at = detail::stored_length(indexed, bytes_of(key));
      if (!at) throw detail::WriteFailure{at.error()};
      if (detail::compare_stored(indexed, bytes_of(key), bytes_of(start)) > 0) return false;
      const detail::Bytes bytes(bytes_of(key));
      Value found;
      if (auto r = detail::read_value(bytes, *at, static_cast<std::int64_t>(key.size()), table.schema.key, found); !r) throw detail::WriteFailure{r.error()};
      // A long value is indexed by its start, so the record has the last word.
      const auto column_at = static_cast<std::size_t>(column);
      if (table.schema.columns[column_at].type.is_variable_length()) {
        auto record = get(table, found);
        if (!record) throw detail::WriteFailure{record.error()};
        if (!*record) return true;
        const Value& held = (**record).values[column_at];
        if (held.null != value.null || held.integer != value.integer || held.bytes != value.bytes) return true;
      }
      out.push_back(std::move(found));
      return true;
    });
    return out;
  });
}

std::vector<int> Database::chained_buffers() const { return detail::chained_buffer_heads(snapshot_); }

ScanStats& ScanStats::operator+=(const ScanStats& o) {
  for (std::size_t i = 0; i < nodes.size(); ++i) nodes[i] += o.nodes[i];
  records += o.records;
  sparse_records += o.sparse_records;
  indirect_records += o.indirect_records;
  chained_indexed += o.chained_indexed;
  chained_masked += o.chained_masked;
  return *this;
}

Result<std::vector<std::byte>> Database::read_chained_buffer(int buffer_id) const {
  return detail::read_chained(snapshot_, buffer_id,
                              static_cast<std::size_t>(snapshot_.buffer_count()) * static_cast<std::size_t>(snapshot_.buffer_size()));
}

}  // namespace geryon::db
