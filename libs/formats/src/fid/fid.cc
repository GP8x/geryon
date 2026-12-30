// FidDB read-only (its LibrariesTable, StringsTable, FunctionsTable and RelationsTable), the
// records it gives (LibraryRecord, FunctionRecord), FidDBUtils' smashes and FidFilter.

#include <algorithm>
#include <initializer_list>
#include <utility>

#include "geryon/db/database.hh"
#include "geryon/db/packed.hh"
#include "geryon/formats/fid/fid.hh"

namespace geryon::formats::fid {

namespace {

// The tables FidDB opens (LibrariesTable, StringsTable, FunctionsTable, RelationsTable).
constexpr const char* kLibrariesTable = "Libraries Table";
constexpr const char* kStringsTable = "Strings Table";
constexpr const char* kFunctionsTable = "Functions Table";
constexpr const char* kInferiorTable = "Inferior Table";
constexpr const char* kSuperiorTable = "Superior Table";

// FunctionsTable's columns.
constexpr std::size_t kCodeUnitSize = 0, kFullHash = 1, kSpecificAdditional = 2, kSpecificHash = 3, kLibraryId = 4, kNameId = 5,
                      kEntryPoint = 6, kDomainPathId = 7, kFlags = 8;
constexpr int kFullHashColumn = 1;

using db::FieldKind;

db::Value long_value(std::int64_t v) {
  db::Value out;
  out.kind = FieldKind::Long;
  out.integer = v;
  return out;
}

std::optional<std::string> string_of(const db::Value& v) {
  if (v.null) return std::nullopt;
  return v.bytes;
}

// The columns a table must have for its records to read as Java reads them.
bool has_columns(const db::TableInfo& table, std::initializer_list<FieldKind> kinds) {
  if (!table.schema.long_keys() || table.schema.columns.size() != kinds.size()) return false;
  std::size_t i = 0;
  for (const FieldKind k : kinds) {
    if (table.schema.columns[i++].type.kind != k) return false;
  }
  return true;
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
  out.hash.code_unit_size = static_cast<std::int16_t>(r.values[kCodeUnitSize].integer);
  out.hash.full_hash = r.values[kFullHash].integer;
  out.hash.specific_hash_additional_size = static_cast<std::int8_t>(r.values[kSpecificAdditional].integer);
  out.hash.specific_hash = r.values[kSpecificHash].integer;
  out.library_id = r.values[kLibraryId].integer;
  out.name_id = r.values[kNameId].integer;
  out.entry_point = r.values[kEntryPoint].integer;
  out.domain_path_id = r.values[kDomainPathId].integer;
  out.flags = static_cast<std::int8_t>(r.values[kFlags].integer);
  return out;
}

/// String.split("[ ,]+") with the empty strings dropped.
std::set<std::string> split_ids(const std::string& raw) {
  std::set<std::string> out;
  std::string item;
  for (const char c : raw) {
    if (c == ' ' || c == ',') {
      if (!item.empty()) out.insert(std::exchange(item, {}));
    } else {
      item += c;
    }
  }
  if (!item.empty()) out.insert(item);
  return out;
}

}  // namespace

std::optional<std::string> LibraryRecord::compiler_specs() const {
  if (!metadata) return std::nullopt;
  std::string raw = *metadata;
  if (const std::size_t pos = raw.find(':'); pos != std::string::npos) raw.resize(pos);
  if (raw.empty()) return std::nullopt;
  return raw;
}

std::optional<std::string> LibraryRecord::source_languages() const {
  if (!metadata) return std::nullopt;
  const std::size_t pos = metadata->find(':');
  if (pos == std::string::npos) return std::nullopt;
  std::string raw = metadata->substr(pos + 1);
  if (raw.empty()) return std::nullopt;
  return raw;
}

std::string LibraryRecord::str() const {
  return family.value_or("null") + " " + version.value_or("null") + " " + variant.value_or("null");
}

std::int64_t hash_smash(std::int64_t key, std::int64_t full_hash) {
  // Java's long multiplication, wrapping.
  return static_cast<std::int64_t>((static_cast<std::uint64_t>(key) * Fnv1a64::kPrime) ^ static_cast<std::uint64_t>(full_hash));
}

Database::~Database() = default;

Result<std::unique_ptr<Database>> Database::open(const std::filesystem::path& file, bool installed) {
  // An installed file is a raw buffer file (openRawDatabaseFile), any other a packed database
  // (PackedDatabase.getPackedDatabase); neither opens as the other.
  const bool packed = db::read_packed_header(file).has_value();
  if (installed && packed) return fail(Errc::Parse, file.string() + " is a packed database, not a raw database file");
  if (!installed && !packed) return fail(Errc::Parse, file.string() + " is not a packed database");
  auto opened = db::Database::open(file);
  if (!opened) return std::unexpected(opened.error());
  std::unique_ptr<Database> out(new Database);
  out->db_ = std::move(*opened);
  const auto table = [&](const char* name) -> Result<const db::TableInfo*> {
    const db::TableInfo* t = out->db_->find_table(name);
    if (t == nullptr) return fail(Errc::Parse, file.string() + " has no " + name);
    return t;
  };
  const auto libraries = table(kLibrariesTable);
  if (!libraries) return std::unexpected(libraries.error());
  // LibrariesTable.checkVersion.
  if (const int version = (*libraries)->schema.version; version != kLibrariesVersion) {
    return fail(Errc::Unsupported, "Expected version " + std::to_string(kLibrariesVersion) + " for table " + kLibrariesTable + " but got " + std::to_string(version));
  }
  const auto strings = table(kStringsTable);
  const auto functions = table(kFunctionsTable);
  const auto inferior = table(kInferiorTable);
  const auto superior = table(kSuperiorTable);
  for (const auto* r : {&strings, &functions, &inferior, &superior}) {
    if (!*r) return std::unexpected(r->error());
  }
  using K = FieldKind;
  if (!has_columns(**libraries, {K::String, K::String, K::String, K::String, K::String, K::Int, K::Int, K::String}) ||
      !has_columns(**strings, {K::String}) ||
      !has_columns(**functions, {K::Short, K::Long, K::Byte, K::Long, K::Long, K::Long, K::Long, K::Long, K::Byte}) ||
      !has_columns(**inferior, {}) || !has_columns(**superior, {})) {
    return fail(Errc::Parse, file.string() + "'s tables aren't laid out as a Function ID database's");
  }
  out->libraries_ = *libraries;
  out->strings_ = *strings;
  out->functions_ = *functions;
  out->inferior_ = *inferior;
  out->superior_ = *superior;
  return out;
}

Result<std::vector<LibraryRecord>> Database::libraries() const {
  std::vector<LibraryRecord> out;
  auto r = db_->scan(*libraries_, [&](const db::Record& rec) {
    out.push_back(library_of(rec));
    return true;
  });
  if (!r) return std::unexpected(r.error());
  return out;
}

Result<std::optional<LibraryRecord>> Database::library(std::int64_t id) const {
  auto r = db_->get(*libraries_, long_value(id));
  if (!r) return std::unexpected(r.error());
  if (!*r) return std::optional<LibraryRecord>{};
  return std::optional<LibraryRecord>{library_of(**r)};
}

Result<std::vector<FunctionRecord>> Database::functions_by_full_hash(std::int64_t full_hash) const {
  auto keys = db_->keys_where(*functions_, kFullHashColumn, long_value(full_hash));
  if (!keys) return std::unexpected(keys.error());
  std::vector<FunctionRecord> out;
  for (const db::Value& key : *keys) {
    auto record = function(key.integer);
    if (!record) return std::unexpected(record.error());
    if (*record) out.push_back(**record);
  }
  return out;
}

Result<std::optional<FunctionRecord>> Database::function(std::int64_t id) const {
  auto r = db_->get(*functions_, long_value(id));
  if (!r) return std::unexpected(r.error());
  if (!*r) return std::optional<FunctionRecord>{};
  return std::optional<FunctionRecord>{function_of(**r)};
}

Result<std::vector<FunctionRecord>> Database::functions() const {
  std::vector<FunctionRecord> out;
  auto r = db_->scan(*functions_, [&](const db::Record& rec) {
    out.push_back(function_of(rec));
    return true;
  });
  if (!r) return std::unexpected(r.error());
  return out;
}

Result<std::vector<std::int64_t>> Database::relation_keys(bool superior) const {
  std::vector<std::int64_t> out;
  auto r = db_->scan(superior ? *superior_ : *inferior_, [&](const db::Record& rec) {
    out.push_back(rec.key.integer);
    return true;
  });
  if (!r) return std::unexpected(r.error());
  return out;
}

Result<std::optional<std::string>> Database::string(std::int64_t id) const {
  auto r = db_->get(*strings_, long_value(id));
  if (!r) return std::unexpected(r.error());
  if (!*r) return std::optional<std::string>{};
  return string_of((**r).values[0]);
}

Result<bool> Database::superior_relation(const FunctionRecord& superior, std::int64_t inferior_full_hash) const {
  auto r = db_->get(*superior_, long_value(hash_smash(superior.id, inferior_full_hash)));
  if (!r) return std::unexpected(r.error());
  return r->has_value();
}

Result<bool> Database::inferior_relation(std::int64_t superior_full_hash, const FunctionRecord& inferior) const {
  auto r = db_->get(*inferior_, long_value(hash_smash(inferior.id, superior_full_hash)));
  if (!r) return std::unexpected(r.error());
  return r->has_value();
}

Filter::LanguageKey Filter::language_key(const std::string& id) {
  const std::size_t pos = id.rfind(':');
  if (pos == std::string::npos) return {false, id};
  return {true, id.substr(0, pos)};
}

Filter::Filter(const std::vector<LibraryRecord>& libraries) : sources_(std::set<std::string>{}) {
  for (const LibraryRecord& record : libraries) {
    // addLibrary. buildCompilerSpecIDSet never gives null, so a library allowing every spec
    // (an empty set) only does so for the language's first library.
    std::optional<std::set<std::string>> source_set;
    if (const auto raw = record.source_languages()) {
      source_set = split_ids(*raw);
      if (source_set->empty()) source_set.reset();
    }
    if (sources_) {
      if (source_set) {
        sources_->insert(source_set->begin(), source_set->end());
      } else {
        sources_.reset();  // every source language
      }
    }
    // A null language id is Java's NullPointerException in LanguageID's constructor; it's left
    // out here.
    if (!record.language_id) continue;
    const LanguageKey key = language_key(*record.language_id);
    const std::set<std::string> compilers = record.compiler_specs() ? split_ids(*record.compiler_specs()) : std::set<std::string>{};
    const auto it = std::ranges::find_if(languages_, [&](const auto& entry) { return entry.first == key; });
    if (it == languages_.end()) {
      languages_.emplace_back(key, compilers);
    } else if (!it->second.empty()) {
      it->second.insert(compilers.begin(), compilers.end());
    }
  }
}

bool Filter::test(const ProgramId& program) const {
  if (!program.language) return true;  // matches everything
  if (sources_ && program.sources) {
    const bool match = std::ranges::any_of(*program.sources, [&](const std::string& s) { return sources_->contains(s); });
    if (!match) return false;  // there must be one in common
  }
  const LanguageKey key = language_key(*program.language);
  const auto it = std::ranges::find_if(languages_, [&](const auto& entry) { return entry.first == key; });
  if (it == languages_.end()) return false;
  if (it->second.empty()) return true;  // every compiler spec
  if (!program.compiler) return true;   // applied whatever the spec
  return it->second.contains(*program.compiler);
}

}  // namespace geryon::formats::fid
