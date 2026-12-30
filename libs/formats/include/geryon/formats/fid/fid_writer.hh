#pragma once

// Writing Function ID databases: FidDB's write half. A new database has the five
// tables FidDB.createNewFidDatabase makes (Libraries, Strings, Functions, and the Superior and
// Inferior relations), at LibrariesTable.VERSION; records are keyed as Java keys them (random
// universal ids; a relation by its smash of a function's key and the other's full hash). What's
// written is saved as a packed .fidb (PackedDBHandle, content type "Function ID Database") or a
// raw buffer file (.fidbf, saveRawDatabaseFile), either of which Ghidra attaches.

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/formats/fid/fid.hh"

namespace geryon::db {
class Writer;
}

namespace geryon::formats::fid {

/// RelationType.
enum class RelationType : std::uint8_t { DirectCall, IntraLibraryCall, InterLibraryCall };

class Writer {
 public:
  ~Writer();
  Writer(const Writer&) = delete;
  Writer& operator=(const Writer&) = delete;
  Writer(Writer&&) noexcept;
  Writer& operator=(Writer&&) noexcept;

  /// createNewFidDatabase: the empty tables.
  [[nodiscard]] static Result<Writer> create();
  /// An existing .fidb (packed) or .fidbf (raw) opened for update; refused unless its Libraries
  /// Table is at kLibrariesVersion.
  [[nodiscard]] static Result<Writer> open(const std::filesystem::path& file);

  /// createNewLibrary: its metadata "compilerSpecs:sourceLanguages".
  [[nodiscard]] Result<LibraryRecord> add_library(const std::string& family, const std::string& version, const std::string& variant,
                                                  const std::string& ghidra_version, const std::string& language_id, int language_version,
                                                  int language_minor_version, const std::string& compiler_specs, const std::string& source_languages);
  /// createNewFunction: its name and domain path interned in the Strings Table.
  [[nodiscard]] Result<FunctionRecord> add_function(const LibraryRecord& library, const HashQuad& hash, const std::string& name, std::int64_t entry_point,
                                                    const std::string& domain_path, bool has_terminator);
  /// createRelation: the superior smash, and the inferior one unless it's between libraries.
  [[nodiscard]] Result<void> add_relation(const FunctionRecord& superior, const FunctionRecord& inferior, RelationType type);
  /// createInferiorRelation.
  [[nodiscard]] Result<void> add_inferior_relation(const FunctionRecord& superior, const FunctionRecord& inferior);
  /// FunctionsTable.modifyFlags: the mask's bits set or cleared.
  [[nodiscard]] Result<FunctionRecord> set_flags(std::int64_t function, int mask, bool value);
  /// The function records whose full hash it is (the set*ByFullHash family's lookup).
  [[nodiscard]] Result<std::vector<FunctionRecord>> functions_by_full_hash(std::int64_t full_hash);
  /// getFunctionRecordsByLibraryAndName: the library's records of that name, by key.
  [[nodiscard]] Result<std::vector<FunctionRecord>> functions_by_library_and_name(const LibraryRecord& library, const std::string& name);
  [[nodiscard]] Result<std::vector<LibraryRecord>> libraries();
  [[nodiscard]] Result<std::vector<FunctionRecord>> functions();
  [[nodiscard]] Result<std::optional<std::string>> string(std::int64_t id);

  /// Everything written so far kept (a transaction's end).
  [[nodiscard]] Result<void> commit();
  /// PackedDBHandle.saveAs: a packed database named for the file.
  [[nodiscard]] Result<void> save_packed(const std::filesystem::path& file);
  /// saveRawDatabaseFile (Create Read-only Database, RepackFid's form): a buffer file.
  [[nodiscard]] Result<void> save_raw(const std::filesystem::path& file);

 private:
  Writer();
  [[nodiscard]] Result<void> ensure_transaction();
  [[nodiscard]] Result<std::int64_t> intern(const std::string& value);
  std::unique_ptr<db::Writer> db_;
  bool open_ = false;
};

/// The content type a packed Function ID database has.
inline constexpr std::string_view kFidContentType = "Function ID Database";

}  // namespace geryon::formats::fid
