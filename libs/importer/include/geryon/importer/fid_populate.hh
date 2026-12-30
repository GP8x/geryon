#pragma once

// Populating a Function ID database: what IngestTask hands FidServiceLibraryIngest, from a
// project folder as Ghidra does, or, beyond Ghidra, straight from files: objects, static
// libraries and folders of them, each imported and analyzed in memory and let go, nothing saved.

#include <cstddef>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/importer/importer.hh"

namespace geryon::analysis {
class FidIngest;
class Manager;
class Monitor;
}  // namespace geryon::analysis
namespace geryon::loaders {
class Container;
}
namespace geryon::project {
class Project;
}

namespace geryon::importer {

/// A file to populate from, named as a batch import into the project's root would name it.
struct FidSource {
  std::string domain_path;  ///< "/libmingwex.a/lib64_libmingwex_a-fmod.o"
  std::filesystem::path file;  ///< on disk, when not in a container
  std::shared_ptr<const loaders::Container> container;
  std::size_t entry = 0;  ///< the container's entry
};

/// The files under `inputs`: a folder's in the order Ghidra's project lists them (by Java hash
/// bucket, then name; its subfolders' after its own by name, in a folder named for each), a
/// container's files (a static library's members) in a folder named for it, containers in
/// containers too; other files as they are. What can't be read is said in `problems`.
[[nodiscard]] std::vector<FidSource> fid_sources(const std::vector<std::filesystem::path>& inputs, std::vector<std::string>& problems);

/// How a file is analyzed before it's taken in.
struct FidAnalysis {
  /// The Ghidra install's root (the analyzers' data).
  std::filesystem::path install;
  /// Makes a Manager ready as the application does its own (decompiler, overwrite policy …);
  /// before the analyzers are added.
  std::function<void(analysis::Manager&)> configure;
  /// analysis.default_off, and the preparation set (analysis.function_id.populate_off and _on).
  std::vector<std::string> default_off, off, on;
};

/// A program that wasn't taken in, and why.
struct FidSkipped {
  std::string domain_path;
  std::string reason;
};

/// What a populate went through.
struct FidPopulateRun {
  std::size_t total = 0;  ///< programs or files to go through
  std::vector<FidSkipped> skipped;
};

/// Says which item is next (its index and domain path) before it's read.
using FidProgress = std::function<void(std::size_t index, std::size_t total, const std::string& domain_path)>;

/// Populates from files: each imported in memory with its preferred load spec, analyzed with the
/// preparation set, taken in by `ingest`, let go. A file whose spec the library's filter refuses
/// isn't imported. `monitor` cancels.
[[nodiscard]] Result<FidPopulateRun> fid_populate_files(const Importer& importer, analysis::FidIngest& ingest, const std::vector<FidSource>& sources,
                                                        const FidAnalysis& analysis, analysis::Monitor& monitor, const FidProgress& progress = {});

/// IngestTask.findPrograms over a project folder: its programs in GhidraFolder.getFiles' order
/// (a HashMap's), then its subfolders' by name, each opened to read as it's stored and taken in.
[[nodiscard]] Result<FidPopulateRun> fid_populate_project(const project::Project& project, const std::string& folder, const lang::LanguageRegistry& languages,
                                                          const compat::Profile& profile, const std::filesystem::path& install, analysis::FidIngest& ingest,
                                                          analysis::Monitor& monitor, const FidProgress& progress = {});

}  // namespace geryon::importer
