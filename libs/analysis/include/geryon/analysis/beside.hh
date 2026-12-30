#pragma once

// Debug files beside a program imported from inside a container: what a debug file
// search takes as the program's own folder is that folder in the container, not a folder on the
// host named like it.

#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace geryon::analysis {

/// Whether a program's FSRL (Program Information's) names a file inside a container.
[[nodiscard]] bool from_container(std::string_view fsrl);

/// The files of these names (compared ignoring case) beside the file `fsrl` names, in its folder
/// in its container, written to a folder on disk; that folder, or none when the container can't
/// be read.
using BesideInContainer = std::function<std::optional<std::filesystem::path>(const std::string& fsrl, const std::vector<std::string>& names)>;

/// Set by what reads containers (the importer's setup_containers), at a program's start.
void set_beside_in_container(BesideInContainer find);

/// The folder of `names` beside `fsrl`'s file in its container, through what was set; none when
/// nothing was, or the container can't be read.
[[nodiscard]] std::optional<std::filesystem::path> beside_in_container(const std::string& fsrl, const std::vector<std::string>& names);

/// The files of the container holding the file `fsrl` names (the innermost one), wherever they are
/// in it, that `want` picks by their path from its root ("/classes.dex"): each read and handed to
/// `visit` in the container's order. False when nothing was set, `fsrl` isn't in a container, or
/// the container can't be read; a file that won't read is passed over.
using WantFile = std::function<bool(std::string_view path)>;
using VisitFile = std::function<void(std::string_view path, std::span<const std::byte> bytes)>;
using ContainerFiles = std::function<bool(const std::string& fsrl, const WantFile& want, const VisitFile& visit)>;
/// Set by what reads containers, as set_beside_in_container is.
void set_container_files(ContainerFiles files);
[[nodiscard]] bool container_files(const std::string& fsrl, const WantFile& want, const VisitFile& visit);

}  // namespace geryon::analysis
