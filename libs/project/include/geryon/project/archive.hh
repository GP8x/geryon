#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/project/project.hh"

namespace geryon::project {

/// A Ghidra project archive (.gar, ArchivePlugin): a JAR holding the project's .gpr marker,
/// the directories of its .rep, and a JAR_FORMAT marker entry.
struct ArchiveInfo {
  std::string project_name;  ///< from the .gpr entry
  std::uint64_t entries = 0;
  std::uint64_t size = 0;      ///< total uncompressed bytes
  std::uint64_t programs = 0;  ///< the programs among the project's files
  /// The sidecar parts a Geryon archive carries under save/geryon/ (by name; "other" for any
  /// entry no part claims).
  std::vector<std::string> sidecar_parts;
};
[[nodiscard]] Result<ArchiveInfo> inspect_archive(const std::filesystem::path& gar);

/// A part of the project's .geryon folder an archive can carry under `save/geryon/`, the root
/// folder Ghidra's restore skips.
struct SidecarPart {
  std::string_view name;   ///< as the setting and the CLI name it
  std::string_view path;   ///< in the sidecar: a folder, a file, or "*.toml" (the settings files)
  std::string_view what;   ///< for the setting's documentation
  bool by_default = false; ///< carried by default: the sidecar's program data
};
/// Every part, in the order they're written.
[[nodiscard]] std::span<const SidecarPart> sidecar_parts();
/// The names of the parts carried by default.
[[nodiscard]] std::vector<std::string> default_sidecar_parts();

struct ArchiveOptions {
  /// The sidecar's parts carried (names from sidecar_parts()); empty: Ghidra's archive alone.
  std::vector<std::string> sidecar_parts = default_sidecar_parts();
  bool overwrite = false;  ///< replace an existing archive (Ghidra's dialog asks)
  /// The caller holds the project's lock (Geryon has it open for writing); otherwise it's taken
  /// for the run, and a project Ghidra holds is refused.
  bool lock_held = false;
  /// Called per file with bytes written and the total; false cancels (nothing is left behind).
  std::function<bool(std::uint64_t done, std::uint64_t total)> progress = {};
};
struct ArchiveSummary {
  std::uint64_t entries = 0;          ///< every entry, the markers included
  std::uint64_t bytes = 0;            ///< uncompressed
  std::uint64_t sidecar_entries = 0;  ///< of them, under save/geryon/
  std::uint64_t archive_size = 0;     ///< the .gar's size
  std::uint64_t programs = 0;         ///< the programs in it
};

/// Archive Project, as Ghidra's ArchiveTask writes one: a JAR commented "Ghidra archive
/// file for <name> project.", the .gpr, the JAR_FORMAT marker, then each folder of the .rep
/// (idata, user, versioned) without its .ulock files, then the chosen sidecar parts under
/// save/geryon/. Written beside `gar` and renamed into place once read back; on any failure
/// nothing is left. The archive may not be inside the project or its sidecar.
[[nodiscard]] Result<ArchiveSummary> archive_project(const Locator& project, const std::filesystem::path& gar, const ArchiveOptions& options = {});

/// Ghidra's suggested archive name, "<name>_yyyy_MM_dd.gar" for today.
[[nodiscard]] std::string default_archive_name(const Locator& project);

struct RestoreOptions {
  std::filesystem::path dir;  ///< where <name>.gpr and <name>.rep are created
  std::string name;           ///< empty: the archived project's name
  std::string owner;          ///< project.prp OWNER; empty: the current user, as Ghidra resets it
  std::uint64_t max_size = std::uint64_t{64} << 30;
  /// The sidecar parts put back from save/geryon/; the rest are skipped.
  std::vector<std::string> sidecar_parts = default_sidecar_parts();
};

/// Restores like Ghidra's RestoreTask: the project's location and name must pass Ghidra's
/// naming rules and not exist yet; JAR_FORMAT, project.prp, projectState, save/,
/// groups/, .properties and .gpr entries are skipped; every name must be one Ghidra
/// accepts (printable ASCII without / \ : | % ?). Then what a Geryon archive carries under
/// save/geryon/ goes back into the new project's sidecar, for the parts asked for, unless a
/// sidecar is already there. On failure nothing is left behind.
[[nodiscard]] Result<Locator> restore_archive(const std::filesystem::path& gar, const RestoreOptions& options);

/// An archive opened read-only in place: restored into a private temporary directory,
/// which is removed when the view is destroyed.
class ArchiveView {
 public:
  ~ArchiveView();
  [[nodiscard]] static Result<std::unique_ptr<ArchiveView>> open(const std::filesystem::path& gar,
                                                                 const std::filesystem::path& scratch_root,
                                                                 std::uint64_t max_size = std::uint64_t{64} << 30);
  [[nodiscard]] const Project& project() const { return *project_; }

 private:
  ArchiveView() = default;
  std::filesystem::path dir_;
  std::unique_ptr<Project> project_;
};

/// True if `path` looks like a project archive (a ZIP with a JAR_FORMAT entry).
[[nodiscard]] bool is_archive(const std::filesystem::path& path);

/// The user name Ghidra records as a project's owner (Java's user.name: the login name).
[[nodiscard]] std::string current_user_name();

}  // namespace geryon::project
