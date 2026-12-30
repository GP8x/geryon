#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/store.hh"
#include "geryon/db/writer.hh"

namespace geryon::edit {

/// What a new program is: its name and its language and compiler spec.
struct ProgramIdentity {
  std::string name;
  std::string language_id;       ///< "x86:LE:64:default"
  std::string language_version;  ///< "major.minor", as the .ldefs gives it
  std::string compiler_spec_id;
};

/// A database holding a new program as `new ProgramDB` makes one: the release's
/// tables in its order, and the records they start with. `now` is the creation time in
/// milliseconds since the epoch. Nothing is saved: the caller opens the store as a Program,
/// edits it, and saves it into a project item.
[[nodiscard]] Result<std::shared_ptr<db::Store>> create_program_database(const ProgramIdentity& identity,
                                                                         const compat::Profile& profile, std::int64_t now);

/// The program architecture a data type archive names: a language and its compiler spec.
struct ArchiveArchitecture {
  std::string language_id;       ///< "x86:LE:64:default"
  std::string language_version;  ///< "major.minor", as the .ldefs gives it; the archive keeps the major
  std::string compiler_spec_id;
};

/// A database holding a new data type archive as FileDataTypeManager.createFileArchive makes one:
/// the release's tables in its order, the archive's own source archive record, and
/// what its DataTypeManager table starts with, the architecture among it when there is one and
/// the data organization as DataOrganizationImpl.save writes it (the default without one). `now`
/// is in milliseconds since the epoch. Nothing is saved.
[[nodiscard]] Result<std::shared_ptr<db::Store>> create_file_archive_database(const std::optional<ArchiveArchitecture>& architecture,
                                                                              const compat::Profile& profile, std::int64_t now);
/// One without an architecture whose data organization is the profile's of that index, stored as
/// DataOrganizationImpl.save stores it (a type editor's private copy of an archive's type).
[[nodiscard]] Result<std::shared_ptr<db::Store>> create_file_archive_database(std::size_t organization, const compat::Profile& profile, std::int64_t now);

/// DataTypeArchiveDB's UPGRADE open of a file archive's database (GdtLoader): its "Data
/// Type Archive" table made where it hasn't one, and this release's DB Version written, so that it
/// keeps as a project archive. One whose data type manager is another release's is refused: Geryon
/// doesn't upgrade what an older Ghidra saved.
[[nodiscard]] Result<void> make_project_archive(db::Writer& writer, const compat::Profile& profile);

/// A database holding a new project data type archive as `new DataTypeArchiveDB` makes one:
/// a file archive's records, with the archive's DB version and the information options
/// its first save keeps. Nothing is saved: the caller makes the project file and saves into it.
[[nodiscard]] Result<std::shared_ptr<db::Store>> create_project_archive_database(const std::optional<ArchiveArchitecture>& architecture,
                                                                                 const compat::Profile& profile, std::int64_t now);
/// Writes a data type archive's latest commit to `file` as FileDataTypeManager.save packs it: a
/// packed database whose item and content type are "Archive". The file is replaced only
/// once the new one is whole.
[[nodiscard]] Result<void> save_file_archive(db::Writer& writer, const std::filesystem::path& file);

}  // namespace geryon::edit
