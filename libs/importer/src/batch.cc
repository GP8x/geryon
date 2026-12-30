// A batch import as analyzeHeadless -import walks one (HeadlessAnalyzer.processWithImport,
// processFS and processAsFS): directories, and with -recursive the containers a native file
// system opens.

#include <filesystem>
#include <optional>
#include <string>
#include <system_error>
#include <vector>

#include "geryon/importer/importer.hh"
#include "geryon/loaders/container.hh"
#include "geryon/loaders/loader.hh"

namespace geryon::importer {

std::optional<char32_t> invalid_name_character(std::string_view name) {
  for (std::size_t i = 0; i < name.size();) {
    const auto b = static_cast<unsigned char>(name[i]);
    const std::size_t n = b < 0x80 ? 1 : b >= 0xf0 ? 4 : b >= 0xe0 ? 3 : 2;
    char32_t c = b < 0x80 ? b : b & (0xffU >> (n + 1));
    for (std::size_t k = 1; k < n && i + k < name.size(); ++k) c = (c << 6) | (static_cast<unsigned char>(name[i + k]) & 0x3fU);
    if (c < U' ' || c > 0xff || std::u32string_view(U"/\\'`\"*:<>?|").find(c) != std::u32string_view::npos) return c;
    i += n;
  }
  return std::nullopt;
}

namespace {

namespace fs = std::filesystem;

std::string with_separator(std::string folder) {
  if (!folder.ends_with('/')) folder += '/';
  return folder;
}

/// processFS's folderPath.replaceAll(":/", "/"): a drive letter's colon out of the path.
std::string without_drive_colons(std::string folder) {
  for (std::size_t at = folder.find(":/"); at != std::string::npos; at = folder.find(":/", at)) folder.erase(at, 1);
  return folder;
}

/// A project folder's path as the project takes it: no slash at the end but the root's.
std::string project_folder(std::string folder) {
  while (folder.size() > 1 && folder.ends_with('/')) folder.pop_back();
  return folder;
}

class Walk {
 public:
  Walk(const Importer& importer, project::Project& project, const ImportRequest& request, const BatchOptions& options)
      : importer_(importer), project_(project), request_(request), options_(options) {}

  /// processWithImport for a local file or directory.
  void local(const fs::path& path, const std::string& folder, std::optional<int> depth, bool first) {
    std::error_code ec;
    const bool directory = fs::is_directory(path, ec);
    if (!depth && first) depth = directory ? 0 : 1;
    if ((options_.recursive || first) && directory) {
      local_directory(path, folder, *depth);
      return;
    }
    if (directory) return;
    // A file on disk, or one inside containers by its FSRL.
    auto provider = open_source(path);
    if (!provider) {
      items_.push_back({path.string(), project_folder(folder), false, std::unexpected(provider.error()), {}});
      return;
    }
    if (options_.recursive && *depth > 0 && as_container(*provider, folder, *depth)) return;
    load(*provider, path.string(), folder, !first);
  }

  std::vector<BatchItem> done() && { return std::move(items_); }

 private:
  /// processFS over a local directory, in the order the directory lists.
  void local_directory(const fs::path& directory, const std::string& folder, int depth) {
    fs::path name = directory.filename();
    if (name.empty()) name = directory.parent_path().filename();  // a path ending in a slash
    const std::string into = without_drive_colons(with_separator(folder) + name.string());
    std::error_code ec;
    for (const fs::directory_entry& e : fs::directory_iterator(directory, ec)) {
      if (canceled()) return;
      const std::string file = e.path().filename().string();
      if (skipped(e.path().string(), file, e.is_directory(ec), into)) continue;
      local(e.path(), into, depth, false);
    }
  }

  /// processAsFS: a file a native file system opens, as its root directory in a folder named for
  /// the file.
  bool as_container(const loaders::ByteProvider& provider, const std::string& folder, int depth) {
    const auto container = loaders::probe_container(provider);
    if (!container) return false;
    container_directory(*container, container->root(), with_separator(folder) + provider.name(), depth - 1);
    return true;
  }

  /// processFS over a container's directory; processWithImport for each of its entries.
  void container_directory(const loaders::Container& c, const loaders::Container::Entry& directory, const std::string& folder, int depth) {
    const std::string into = without_drive_colons(with_separator(folder) + directory.name);
    for (const std::size_t index : directory.listing) {
      if (canceled()) return;
      const loaders::Container::Entry& e = c.entry(index);
      // A link's target is imported as itself; a device or a FIFO has nothing to import.
      if (!e.link.empty() || e.special) {
        const std::string why = e.special ? "a device, a FIFO or a socket" : "a link to " + e.link;
        items_.push_back({c.fsrl(e), project_folder(into), true, fail(Errc::Unsupported, why), {}});
        continue;
      }
      std::optional<loaders::ByteProvider> opened;
      try {
        opened = c.open(e);
      } catch (const loaders::IoError& err) {
        items_.push_back({c.fsrl(e), project_folder(into), false, fail(Errc::Io, err.what()), {}});
        continue;
      } catch (const loaders::ContainerFailure& err) {
        items_.push_back({c.fsrl(e), project_folder(into), false, fail(Errc::Io, err.what()), {}});
        continue;
      }
      const loaders::ByteProvider& member = *opened;
      if (skipped(member.fsrl(), e.name, e.directory, into)) continue;
      if (e.directory) {
        container_directory(c, e, into, depth);
        continue;
      }
      if (options_.recursive && depth > 0 && as_container(member, into, depth)) continue;
      load(member, member.fsrl(), into, true);
    }
  }

  /// What processFS leaves out: names starting with a dot, files with a character a project
  /// can't hold.
  bool skipped(const std::string& source, const std::string& name, bool directory, const std::string& folder) {
    std::optional<std::string> why;
    if (name.starts_with('.')) {
      why = "Ignoring file '" + name + "'.";
    } else if (const auto c = directory ? std::nullopt : invalid_name_character(loaders::file_name_of(name))) {
      std::string shown;
      if (*c < 0x80) shown.push_back(static_cast<char>(*c));
      why = "'" + name + "' contains an invalid character" + (shown.empty() ? std::string() : ": '" + shown + "'") + " and can not be imported";
    }
    if (!why) return false;
    items_.push_back({source, project_folder(folder), true, fail(Errc::Unsupported, *why), {}});
    return true;
  }

  /// The monitor's checkCancelled between files: what's left isn't imported.
  [[nodiscard]] bool canceled() const { return request_.canceled != nullptr && request_.canceled->load(); }

  void load(const loaders::ByteProvider& provider, const std::string& source, const std::string& folder, bool walked) {
    if (canceled()) return;
    ImportRequest r = request_;
    r.folder = project_folder(folder);
    r.name.clear();
    r.walked = walked;
    std::string log_text;
    auto result = importer_.import(project_, r, provider, &log_text);
    items_.push_back({source, r.folder, false, std::move(result), std::move(log_text)});
  }

  const Importer& importer_;
  project::Project& project_;
  const ImportRequest& request_;
  const BatchOptions& options_;
  std::vector<BatchItem> items_;
};

}  // namespace

std::vector<BatchItem> Importer::import_batch(project::Project& project, const ImportRequest& request, const BatchOptions& options) const {
  Walk walk(*this, project, request, options);
  walk.local(request.file, request.folder, options.depth, true);
  return std::move(walk).done();
}

}  // namespace geryon::importer
