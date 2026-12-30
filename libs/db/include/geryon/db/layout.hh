#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"

namespace geryon::db {

enum class DatabaseKind {
  Program,
  DataTypeArchive,  ///< a project's data type archive (DataTypeArchiveDB)
  DataTypeFile,     ///< a standalone .gdt (FileDataTypeManager)
  Other,            ///< e.g. FunctionID's .fidbf
};

/// What a database holds, from its tables: programs have "Program", project archives
/// "Data Type Archive", standalone archives only the data type manager's tables.
[[nodiscard]] DatabaseKind database_kind(const Database& db);
[[nodiscard]] std::string_view database_kind_name(DatabaseKind kind);

struct LayoutFinding {
  enum class Level { Note, Warning, Error };
  Level level;
  std::string table;
  std::string message;
  bool older = false;  ///< an older schema version, which Ghidra upgrades
};

/// Compares every primary table with the layout a fresh database of `profile`'s release
/// creates (compat/ghidra-<version>/schemas.json).
///   Error:   the same schema version with a different key or columns, or a version
///            newer than the release knows.
///   Warning: an older schema version (Ghidra upgrades those on open), or a table the
///            release creates that is missing.
///   Note:    a table the release creates only on demand (property maps …).
/// Other databases (e.g. FunctionID's .fidbf) have no profile layouts and give no findings.
[[nodiscard]] std::vector<LayoutFinding> check_layouts(const Database& db, const compat::Profile& profile,
                                                       DatabaseKind kind);

/// Whether Geryon may change a database, going by `profile`, the install's release.
struct WriteGate {
  enum class Verdict {
    Writable,
    NeedsUpgrade,  ///< from an older Ghidra: Ghidra upgrades it first
    ReadOnly,      ///< from a newer Ghidra, or laid out in a way this release doesn't know
  };
  Verdict verdict = Verdict::Writable;
  std::string reason;
};
[[nodiscard]] WriteGate write_gate(const Database& db, const compat::Profile& profile);

/// A table as `layout` says this release creates it, ready for Writer::create_table. That's how
/// the writer emits the install's versions: tables come from its profile, not from Geryon's
/// idea of them. Sets `indexed` to the columns to index.
[[nodiscard]] Result<Schema> schema_of(const compat::TableLayout& layout, std::vector<int>& indexed);

/// Ghidra's Field class name for a type ("LongField", "IndexField" …), as profiles record it.
[[nodiscard]] std::string_view java_field_class(const FieldType& type);

}  // namespace geryon::db
