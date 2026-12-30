#pragma once

// Importing a Ghidra Zip File (GzfLoader): the packed program saved into the project as an
// item of its own, its database as the packed one has it.

#include <filesystem>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/importer/importer.hh"
#include "geryon/db/store.hh"

namespace geryon::compat {
struct Profile;
}
namespace geryon::lang {
class LanguageRegistry;
}
namespace geryon::project {
class Project;
}

namespace geryon::importer {

struct PackedImport {
  std::string path;  ///< the new program's path in the project
  std::string name;
};

/// Whether a file is a packed program (ItemSerializer.isPackedFile, content type Program).
[[nodiscard]] bool is_packed_program(const std::filesystem::path& file);

/// GzfLoader.getPreferredFileName: the file's name less ".gzf", what a packed program is saved as.
/// Geryon also takes one without the extension (Ghidra's importers want it), named for the file.
[[nodiscard]] std::string packed_program_name(const std::filesystem::path& file);

/// Saves the program a .gzf holds into `folder` of the project, named for the file (or `name`),
/// as GzfLoader's Loaded.save does: a name the project has is refused, replaced, or kept
/// beside as "name.0", "name.1" … as `on_conflict` says. A program saved by a newer Ghidra, or one
/// whose language waits for Ghidra's upgrade, is refused, for the headless import to take.
[[nodiscard]] Result<PackedImport> import_packed(project::Project& project, const std::filesystem::path& file, const std::string& folder,
                                                 const lang::LanguageRegistry& languages, const compat::Profile& profile, const db::StoreOptions& store,
                                                 const std::string& name = {},
                                                 ImportRequest::OnConflict on_conflict = ImportRequest::OnConflict::Refuse);

/// Whether a file is a packed data type archive (a .gdt: content type Archive).
[[nodiscard]] bool is_packed_archive(const std::filesystem::path& file);

/// GdtLoader: the data type archive a .gdt holds saved into `folder` as a project archive,
/// named for the file without its extension (or `name`), as DataTypeArchiveDB's upgrade open
/// leaves it (edit::make_project_archive); a name the project has as `on_conflict` says.
[[nodiscard]] Result<PackedImport> import_archive(project::Project& project, const std::filesystem::path& file, const std::string& folder,
                                                  const compat::Profile& profile, const db::StoreOptions& store, const std::string& name = {},
                                                  ImportRequest::OnConflict on_conflict = ImportRequest::OnConflict::Refuse);

/// Save As: a program's database (a buffer file, the one being edited as it is now) saved
/// into the project as `folder`/`name`, which must be free.
[[nodiscard]] Result<PackedImport> save_program_copy(project::Project& project, const std::filesystem::path& database, const std::string& folder, const std::string& name,
                                                     const lang::LanguageRegistry& languages, const compat::Profile& profile, const db::StoreOptions& store);

}  // namespace geryon::importer
