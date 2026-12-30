// FidDB's write half: see fid_writer.hh.

#include "geryon/formats/fid/fid_writer.hh"

#include <random>
#include <system_error>

#include "geryon/db/database.hh"
#include "geryon/db/packed.hh"
#include "geryon/db/store.hh"
#include "geryon/db/writer.hh"

namespace geryon::formats::fid {

namespace {

constexpr std::string_view kLibrariesTable = "Libraries Table";
constexpr std::string_view kStringsTable = "Strings Table";
constexpr std::string_view kFunctionsTable = "Functions Table";
constexpr std::string_view kInferiorTable = "Inferior Table";
constexpr std::string_view kSuperiorTable = "Superior Table";
constexpr int kStringValueColumn = 0;
constexpr int kFullHashColumn = 1, kNameIdColumn = 5, kFlagsColumn = 8;

using db::FieldKind;

db::Value long_value(std::int64_t v) {
  db::Value out;
  out.kind = FieldKind::Long;
  out.integer = v;
  return out;
}
db::Value int_value(std::int32_t v) {
  db::Value out;
  out.kind = FieldKind::Int;
  out.integer = v;
  return out;
}
db::Value short_value(std::int32_t v) {
  db::Value out;
  out.kind = FieldKind::Short;
  out.integer = static_cast<std::int16_t>(v);
  return out;
}
db::Value byte_value(std::int32_t v) {
  db::Value out;
  out.kind = FieldKind::Byte;
  out.integer = static_cast<std::int8_t>(v);
  return out;
}
db::Value string_value(const std::string& s) {
  db::Value out;
  out.kind = FieldKind::String;
  out.bytes = s;
  return out;
}
std::optional<std::string> string_of(const db::Value& v) {
  if (v.null) return std::nullopt;
  return v.bytes;
}

const db::TableInfo* find_table(const db::Writer& w, std::string_view name) {
  for (const db::TableInfo& t : w.tables()) {
    if (t.name == name && t.indexed_column < 0) return &t;
  }
  return nullptr;
}

db::Column column(std::string name, FieldKind kind) {
  db::Column c;
  c.name = std::move(name);
  c.type.kind = kind;
  c.type.code = static_cast<std::uint8_t>(kind);
  return c;
}

db::Schema schema(std::string key_name, std::vector<db::Column> columns) {
  db::Schema s;
  s.version = kLibrariesVersion;
  s.key_name = std::move(key_name);
  s.columns = std::move(columns);
  return s;
}

/// UniversalIdGenerator.nextID: a key no table here has.
std::int64_t universal_id() {
  static std::mt19937_64 random{std::random_device{}()};
  return static_cast<std::int64_t>(random() >> 1);
}

LibraryRecord library_of(const db::Record& r) {
  LibraryRecord out;
  out.id = r.key.integer;
  out.family = string_of(r.values[0]);
  out.version = string_of(r.values[1]);
  out.variant = string_of(r.values[2]);
  out.ghidra_version = string_of(r.values[3]);
  out.language_id = string_of(r.values[4]);
  out.language_version = static_cast<std::int32_t>(r.values[5].integer);
  out.language_minor_version = static_cast<std::int32_t>(r.values[6].integer);
  out.metadata = string_of(r.values[7]);
  return out;
}

FunctionRecord function_of(const db::Record& r) {
  FunctionRecord out;
  out.id = r.key.integer;
  out.hash.code_unit_size = static_cast<std::int16_t>(r.values[0].integer);
  out.hash.full_hash = r.values[1].integer;
  out.hash.specific_hash_additional_size = static_cast<std::int8_t>(r.values[2].integer);
  out.hash.specific_hash = r.values[3].integer;
  out.library_id = r.values[4].integer;
  out.name_id = r.values[5].integer;
  out.entry_point = r.values[6].integer;
  out.domain_path_id = r.values[7].integer;
  out.flags = static_cast<std::int8_t>(r.values[8].integer);
  return out;
}

}  // namespace

Writer::Writer() = default;
Writer::~Writer() = default;
Writer::Writer(Writer&&) noexcept = default;
Writer& Writer::operator=(Writer&&) noexcept = default;

Result<Writer> Writer::create() {
  auto made = db::Writer::create();
  if (!made) return std::unexpected(made.error());
  Writer out;
  out.db_ = std::move(*made);
  out.open_ = out.db_->in_transaction();
  if (auto r = out.ensure_transaction(); !r) return std::unexpected(r.error());
  // LibrariesTable, StringsTable, FunctionsTable and RelationsTable.createTables, in order.
  auto libraries = schema("Library ID", {column("Library Family Name", FieldKind::String), column("Library Version", FieldKind::String),
                                         column("Library Variant", FieldKind::String), column("Ghidra Version", FieldKind::String),
                                         column("Ghidra Language ID", FieldKind::String), column("Ghidra Language Version", FieldKind::Int),
                                         column("Ghidra Language Minor Version", FieldKind::Int), column("Library Metadata", FieldKind::String)});
  if (auto r = out.db_->create_table(kLibrariesTable, std::move(libraries), {0, 1}); !r) return std::unexpected(r.error());
  if (auto r = out.db_->create_table(kStringsTable, schema("String ID", {column("String Value", FieldKind::String)}), {kStringValueColumn}); !r) {
    return std::unexpected(r.error());
  }
  auto functions = schema("Function ID", {column("Code Unit Size", FieldKind::Short), column("Full Hash", FieldKind::Long),
                                          column("Specific Hash Additional Size", FieldKind::Byte), column("Specific Hash", FieldKind::Long),
                                          column("Library ID", FieldKind::Long), column("Name ID", FieldKind::Long), column("Entry Point", FieldKind::Long),
                                          column("Domain Path ID", FieldKind::Long), column("Flags", FieldKind::Byte)});
  if (auto r = out.db_->create_table(kFunctionsTable, std::move(functions), {kFullHashColumn, kNameIdColumn}); !r) return std::unexpected(r.error());
  if (auto r = out.db_->create_table(kInferiorTable, schema("Relation Smash", {})); !r) return std::unexpected(r.error());
  if (auto r = out.db_->create_table(kSuperiorTable, schema("Relation Smash", {})); !r) return std::unexpected(r.error());
  if (auto r = out.commit(); !r) return std::unexpected(r.error());
  return out;
}

Result<Writer> Writer::open(const std::filesystem::path& file) {
  // A packed database is unpacked to a buffer file of its own first; a raw one opens in place.
  Result<std::unique_ptr<db::Writer>> opened = fail(Errc::Internal, "unopened");
  if (db::read_packed_header(file).has_value()) {
    auto bf = db::unpack(file, {});
    if (!bf) return std::unexpected(bf.error());
    auto store = db::Store::open(std::move(*bf), {});
    if (!store) return std::unexpected(store.error());
    opened = db::Writer::open(std::move(*store));
  } else {
    opened = db::Writer::open(file);
  }
  if (!opened) return std::unexpected(opened.error());
  Writer out;
  out.db_ = std::move(*opened);
  const db::TableInfo* libraries = find_table(*out.db_, kLibrariesTable);
  if (libraries == nullptr) return fail(Errc::Parse, file.string() + " has no " + std::string(kLibrariesTable));
  if (libraries->schema.version != kLibrariesVersion) {
    return fail(Errc::Unsupported, "Expected version " + std::to_string(kLibrariesVersion) + " for table " + std::string(kLibrariesTable) + " but got " +
                                       std::to_string(libraries->schema.version));
  }
  for (const std::string_view t : {kStringsTable, kFunctionsTable, kInferiorTable, kSuperiorTable}) {
    if (find_table(*out.db_, t) == nullptr) return fail(Errc::Parse, file.string() + " has no " + std::string(t));
  }
  return out;
}

Result<void> Writer::ensure_transaction() {
  if (db_->in_transaction()) return {};
  return db_->begin();
}

Result<void> Writer::commit() {
  if (!db_->in_transaction()) return {};
  auto r = db_->commit("Function ID");
  if (!r) return std::unexpected(r.error());
  return {};
}

Result<std::int64_t> Writer::intern(const std::string& value) {
  // StringsTable.obtainStringID: the interned string's key, or a new one.
  auto keys = db_->keys_where(kStringsTable, kStringValueColumn, string_value(value));
  if (!keys) return std::unexpected(keys.error());
  if (!keys->empty()) return keys->front().integer;
  const std::int64_t key = universal_id();
  db::Record r;
  r.key = long_value(key);
  r.values = {string_value(value)};
  if (auto w = db_->put(kStringsTable, r); !w) return std::unexpected(w.error());
  return key;
}

Result<LibraryRecord> Writer::add_library(const std::string& family, const std::string& version, const std::string& variant, const std::string& ghidra_version,
                                          const std::string& language_id, int language_version, int language_minor_version, const std::string& compiler_specs,
                                          const std::string& source_languages) {
  if (auto r = ensure_transaction(); !r) return std::unexpected(r.error());
  db::Record r;
  r.key = long_value(universal_id());
  r.values = {string_value(family),          string_value(version),         string_value(variant),
              string_value(ghidra_version),  string_value(language_id),     int_value(language_version),
              int_value(language_minor_version), string_value(compiler_specs + ":" + source_languages)};
  if (auto w = db_->put(kLibrariesTable, r); !w) return std::unexpected(w.error());
  return library_of(r);
}

Result<FunctionRecord> Writer::add_function(const LibraryRecord& library, const HashQuad& hash, const std::string& name, std::int64_t entry_point,
                                            const std::string& domain_path, bool has_terminator) {
  if (auto r = ensure_transaction(); !r) return std::unexpected(r.error());
  // createFunctionRecord: the key first, then the name's and the path's strings.
  const std::int64_t key = universal_id();
  auto name_id = intern(name);
  if (!name_id) return std::unexpected(name_id.error());
  auto path_id = intern(domain_path);
  if (!path_id) return std::unexpected(path_id.error());
  db::Record r;
  r.key = long_value(key);
  r.values = {short_value(hash.code_unit_size),
              long_value(hash.full_hash),
              byte_value(hash.specific_hash_additional_size),
              long_value(hash.specific_hash),
              long_value(library.id),
              long_value(*name_id),
              long_value(entry_point),
              long_value(*path_id),
              byte_value(has_terminator ? FunctionRecord::kHasTerminator : 0)};
  if (auto w = db_->put(kFunctionsTable, r); !w) return std::unexpected(w.error());
  return function_of(r);
}

Result<void> Writer::add_relation(const FunctionRecord& superior, const FunctionRecord& inferior, RelationType type) {
  if (auto r = ensure_transaction(); !r) return r;
  db::Record s;
  s.key = long_value(hash_smash(superior.id, inferior.hash.full_hash));
  if (auto w = db_->put(kSuperiorTable, s); !w) return w;
  if (type != RelationType::InterLibraryCall) return add_inferior_relation(superior, inferior);
  return {};
}

Result<void> Writer::add_inferior_relation(const FunctionRecord& superior, const FunctionRecord& inferior) {
  if (auto r = ensure_transaction(); !r) return r;
  db::Record i;
  i.key = long_value(hash_smash(inferior.id, superior.hash.full_hash));
  return db_->put(kInferiorTable, i);
}

Result<FunctionRecord> Writer::set_flags(std::int64_t function, int mask, bool value) {
  if (auto r = ensure_transaction(); !r) return std::unexpected(r.error());
  auto row = db_->get(kFunctionsTable, long_value(function));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "Function record does not exist");
  db::Record r = **row;
  auto flags = static_cast<std::int8_t>(r.values[kFlagsColumn].integer);
  flags = value ? static_cast<std::int8_t>(flags | mask) : static_cast<std::int8_t>(flags & ~mask);
  r.values[kFlagsColumn] = byte_value(flags);
  if (auto w = db_->put(kFunctionsTable, r); !w) return std::unexpected(w.error());
  return function_of(r);
}

Result<std::vector<FunctionRecord>> Writer::functions_by_full_hash(std::int64_t full_hash) {
  auto keys = db_->keys_where(kFunctionsTable, kFullHashColumn, long_value(full_hash));
  if (!keys) return std::unexpected(keys.error());
  std::vector<FunctionRecord> out;
  for (const db::Value& k : *keys) {
    auto row = db_->get(kFunctionsTable, k);
    if (!row) return std::unexpected(row.error());
    if (*row) out.push_back(function_of(**row));
  }
  return out;
}

Result<std::vector<FunctionRecord>> Writer::functions_by_library_and_name(const LibraryRecord& library, const std::string& name) {
  // StringsTable.lookupStringID, then the Name ID index.
  auto ids = db_->keys_where(kStringsTable, kStringValueColumn, string_value(name));
  if (!ids) return std::unexpected(ids.error());
  std::vector<FunctionRecord> out;
  if (ids->empty()) return out;
  auto keys = db_->keys_where(kFunctionsTable, kNameIdColumn, long_value(ids->front().integer));
  if (!keys) return std::unexpected(keys.error());
  for (const db::Value& k : *keys) {
    auto row = db_->get(kFunctionsTable, k);
    if (!row) return std::unexpected(row.error());
    if (*row && (**row).values[4].integer == library.id) out.push_back(function_of(**row));
  }
  return out;
}

Result<std::vector<LibraryRecord>> Writer::libraries() {
  std::vector<LibraryRecord> out;
  auto r = db_->scan(kLibrariesTable, [&](const db::Record& rec) {
    out.push_back(library_of(rec));
    return true;
  });
  if (!r) return std::unexpected(r.error());
  return out;
}

Result<std::vector<FunctionRecord>> Writer::functions() {
  std::vector<FunctionRecord> out;
  auto r = db_->scan(kFunctionsTable, [&](const db::Record& rec) {
    out.push_back(function_of(rec));
    return true;
  });
  if (!r) return std::unexpected(r.error());
  return out;
}

Result<std::optional<std::string>> Writer::string(std::int64_t id) {
  auto row = db_->get(kStringsTable, long_value(id));
  if (!row) return std::unexpected(row.error());
  if (!*row) return std::nullopt;
  return string_of((**row).values[0]);
}

Result<void> Writer::save_raw(const std::filesystem::path& file) {
  if (auto r = commit(); !r) return r;
  std::error_code ec;
  std::filesystem::remove(file, ec);
  return db_->save_copy(file);
}

Result<void> Writer::save_packed(const std::filesystem::path& file) {
  // PackedDatabase.packDatabase: the buffer file whole, packed under the file's name.
  if (auto r = commit(); !r) return r;
  const std::filesystem::path buffers = file.string() + ".geryon-gbf";
  std::error_code ec;
  std::filesystem::remove(buffers, ec);
  auto r = db_->save_copy(buffers);
  if (r) {
    r = db::write_packed(buffers, file, {.item_name = file.filename().string(), .content_type = std::string(kFidContentType), .file_type = 0});
  }
  std::filesystem::remove(buffers, ec);
  return r;
}

}  // namespace geryon::formats::fid
