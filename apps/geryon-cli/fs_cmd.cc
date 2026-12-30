#include "fs_cmd.hh"

#include <fnmatch.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <set>
#include <sstream>

#include <nlohmann/json.hpp>

#include "geryon/base/hash.hh"
#include "geryon/loaders/container.hh"

namespace geryon::cli {

namespace {

namespace fs = std::filesystem;

int report(const std::string& message) {
  std::fprintf(stderr, "error: %s\n", message.c_str());
  return 1;
}

/// `geryon-cli fs FILE...`: each file's files with their sizes and SHA-256, as
/// tools/oracle/import-check.py --fs and container-check.py read them.
int list_files(const FsArgs& args) {
  int status = 0;
  for (const std::string& file : args.files) {
    auto provider = loaders::ByteProvider::open(file);
    if (!provider) {
      std::fprintf(stderr, "error: %s: %s\n", file.c_str(), provider.error().to_string().c_str());
      status = 1;
      continue;
    }
    // As FileSystemService.probeFileForFilesystem opens it, dyld caches included; a mount that
    // fails is the file's error, as Throwable.toString gives it.
    std::optional<loaders::Container> container;
    std::optional<std::string> failed;
    try {
      container = loaders::mount_dyld_cache(*provider);
      if (!container) container = loaders::probe_container(*provider);
    } catch (const loaders::IoError& e) {
      failed = loaders::java_text(e);
    } catch (const loaders::ContainerFailure& e) {
      failed = e.what();
    }
    nlohmann::ordered_json r;
    r["file"] = file;
    r["type"] = container ? nlohmann::ordered_json(container->type()) : nullptr;
    if (failed) r["error"] = *failed;
    nlohmann::ordered_json entries = nlohmann::ordered_json::array();
    // Each directory's listing in its order, a directory's files after it (OracleFs.java's walk).
    std::function<void(const loaders::Container::Entry&)> walk = [&](const loaders::Container::Entry& dir) {
      for (const std::size_t i : dir.listing) {
        const loaders::Container::Entry& e = container->entry(i);
        nlohmann::ordered_json m;
        m["path"] = e.path;
        m["name"] = e.name;
        m["fsrl"] = container->fsrl(e);
        m["directory"] = e.directory;
        if (!e.directory) {
          try {
            const loaders::ByteProvider bytes = container->open(e);
            m["size"] = bytes.length();
            m["sha256"] = sha256_hex(bytes.bytes());
          } catch (const loaders::IoError& err) {
            m["error"] = loaders::java_text(err);
          } catch (const loaders::ContainerFailure& err) {
            m["error"] = err.what();
          }
        }
        entries.push_back(m);
        if (e.directory) walk(e);
      }
    };
    if (container) walk(container->root());
    r["entries"] = entries;
    if (args.json) {
      std::printf("%s\n", r.dump().c_str());
      continue;
    }
    std::printf("%s: %s\n", file.c_str(), container ? container->type().c_str() : failed ? failed->c_str() : "no file system");
    for (const auto& m : entries) {
      if (m["directory"]) continue;
      if (m.contains("error")) {
        std::printf("  %s  (%s)\n", m["path"].get<std::string>().c_str(), m["error"].get<std::string>().c_str());
      } else {
        std::printf("  %s  %llu  %s\n", m["path"].get<std::string>().c_str(), static_cast<unsigned long long>(m["size"].get<std::uint64_t>()),
                    m["sha256"].get<std::string>().c_str());
      }
    }
  }
  return status;
}

/// The container argument at `path`: a file's path walked into (locate), or an FSRL, then the
/// path walked into the file it names.
Result<loaders::Located> resolve(const FsArgs& args) {
  if (args.container.starts_with("file://")) {
    auto located = loaders::locate_fsrl(args.container);
    if (!located || args.path.empty() || args.path == "/") return located;
    if (!located->file) return fail(Errc::InvalidArgument, "with an FSRL to a directory, name the file in the FSRL");
    auto inner = loaders::locate(*located->file, args.path);
    if (!inner) return inner;
    inner->containers.insert(inner->containers.begin(), located->containers.begin(), located->containers.end());
    return inner;
  }
  auto provider = loaders::ByteProvider::open(args.container);
  if (!provider) return std::unexpected(provider.error());
  return loaders::locate(*provider, args.path);
}

/// A directory to list: the entry, or the root of the container a file is.
std::optional<std::pair<std::shared_ptr<const loaders::Container>, const loaders::Container::Entry*>> as_directory(const loaders::Located& at) {
  if (at.entry != nullptr && at.entry->directory) return std::pair{at.containers.back(), at.entry};
  if (at.file) {
    try {
      if (auto c = loaders::open_container(*at.file)) {
        auto shared = std::make_shared<const loaders::Container>(std::move(*c));
        return std::pair{shared, &shared->root()};
      }
    } catch (const loaders::IoError&) {
    } catch (const loaders::ContainerFailure&) {
    }
  }
  return std::nullopt;
}

std::string mode_text(std::uint32_t mode) {
  if (mode == 0) return "-";
  char buf[8];
  std::snprintf(buf, sizeof buf, "%04o", mode & 07777);
  return buf;
}

nlohmann::ordered_json entry_json(const loaders::Container& c, const loaders::Container::Entry& e) {
  nlohmann::ordered_json m;
  m["path"] = e.path;
  m["name"] = e.name;
  m["kind"] = e.directory ? "directory" : !e.link.empty() ? "link" : e.special ? "special" : "file";
  if (!e.directory) m["size"] = e.size_known ? nlohmann::ordered_json(e.length) : nullptr;
  if (e.mode != 0) m["mode"] = mode_text(e.mode);
  if (!e.link.empty()) m["link"] = e.link;
  if (e.encrypted) m["encrypted"] = true;
  m["fsrl"] = c.fsrl(e);
  return m;
}

int ls(const FsArgs& args, const loaders::Located& at) {
  const auto dir = as_directory(at);
  if (!dir) {
    // A file that isn't a container: itself.
    const nlohmann::ordered_json m = entry_json(*at.containers.back(), *at.entry);
    std::printf("%s\n", args.json ? m.dump().c_str() : at.entry->path.c_str());
    return 0;
  }
  const auto& [container, root] = *dir;
  std::function<void(const loaders::Container::Entry&)> walk = [&](const loaders::Container::Entry& d) {
    for (const std::size_t i : d.listing) {
      const loaders::Container::Entry& e = container->entry(i);
      if (args.json) {
        std::printf("%s\n", entry_json(*container, e).dump().c_str());
      } else {
        const char kind = e.directory ? 'd' : !e.link.empty() ? 'l' : e.special ? 's' : '-';
        const std::string size = e.directory ? std::string("") : e.size_known ? std::to_string(e.length) : std::string("?");
        std::printf("%c %5s %12s  %s%s%s\n", kind, mode_text(e.mode).c_str(), size.c_str(), (args.recursive ? e.path : e.name).c_str(),
                    e.link.empty() ? "" : (" -> " + e.link).c_str(), e.encrypted ? "  (encrypted)" : "");
      }
      if (args.recursive && e.directory) walk(e);
    }
  };
  walk(*root);
  return 0;
}

int cat(const loaders::Located& at) {
  if (!at.file) return report(at.entry->path + " is a directory");
  const auto bytes = at.file->bytes();
  if (std::fwrite(bytes.data(), 1, bytes.size(), stdout) != bytes.size()) return report("couldn't write it out");
  return 0;
}

int extract(const FsArgs& args, const loaders::Located& at) {
  if (args.out.empty()) return report("give --out, the folder to extract into");
  const fs::path out = fs::absolute(args.out);
  std::error_code ec;
  fs::create_directories(out, ec);
  if (ec) return report("can't make " + out.string() + ": " + ec.message());
  int status = 0;
  int written = 0;
  const auto write_file = [&](const fs::path& to, std::span<const std::byte> bytes, std::uint32_t mode) {
    if (fs::exists(fs::symlink_status(to)) && !args.force) {
      std::fprintf(stderr, "skipped %s: it's there already (--force replaces it)\n", to.c_str());
      return;
    }
    fs::remove(to, ec);
    std::ofstream f(to, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    if (!f) {
      std::fprintf(stderr, "error: couldn't write %s\n", to.c_str());
      status = 1;
      return;
    }
    f.close();
    // Its permissions as the archive gives them, set-ID bits left off.
    if (mode != 0) fs::permissions(to, static_cast<fs::perms>(mode & 0777), ec);
    ++written;
  };
  if (at.file && (at.entry == nullptr || !at.entry->directory)) {
    // One file: written by its name.
    write_file(out / fs::path(at.entry != nullptr ? at.entry->name : at.file->name()).filename(), at.file->bytes(), at.entry != nullptr ? at.entry->mode : 0);
    std::printf("extracted %d file(s) into %s\n", written, out.c_str());
    return status;
  }
  const auto dir = as_directory(at);
  if (!dir) return report("nothing to extract");
  const auto& [container, root] = *dir;
  const std::string base = root->path == "/" ? std::string() : root->path;
  std::function<void(const loaders::Container::Entry&)> walk = [&](const loaders::Container::Entry& d) {
    for (const std::size_t i : d.listing) {
      const loaders::Container::Entry& e = container->entry(i);
      const fs::path to = out / fs::path(e.path.substr(base.size())).relative_path();
      if (e.directory) {
        fs::create_directories(to, ec);
        walk(e);
        continue;
      }
      if (e.special) {
        std::fprintf(stderr, "skipped %s: a device, FIFO or socket\n", e.path.c_str());
        continue;
      }
      if (!e.link.empty()) {
        // A link stays a link where its target is in what's extracted; otherwise it's left out.
        const fs::path target = (to.parent_path() / e.link).lexically_normal();
        if (e.link.starts_with('/') || target.string().rfind(out.string(), 0) != 0) {
          std::fprintf(stderr, "skipped %s: it links outside what's extracted (%s)\n", e.path.c_str(), e.link.c_str());
          continue;
        }
        if (fs::exists(fs::symlink_status(to)) && !args.force) {
          std::fprintf(stderr, "skipped %s: it's there already (--force replaces it)\n", to.c_str());
          continue;
        }
        fs::remove(to, ec);
        fs::create_symlink(e.link, to, ec);
        if (!ec) ++written;
        continue;
      }
      try {
        const loaders::ByteProvider bytes = container->open(e);
        write_file(to, bytes.bytes(), e.mode);
      } catch (const loaders::IoError& err) {
        std::fprintf(stderr, "error: %s: %s\n", e.path.c_str(), err.what());
        status = 1;
      }
    }
  };
  walk(*root);
  std::printf("extracted %d file(s) into %s\n", written, out.c_str());
  return status;
}

/// A file's kind and whether it opens as a container, the kinds `find --kind` takes.
std::set<std::string> kinds_wanted(const std::string& list) {
  std::set<std::string> out;
  std::stringstream in(list);
  for (std::string k; std::getline(in, k, ',');) {
    if (k == "program") {
      out.insert({"elf", "pe", "macho", "universal", "java-class", "dex"});
    } else if (k == "container") {
      out.insert({"ar", "zip", "tar", "cpio", "7zip", "gzip", "bzip2", "xz", "zstd"});
    } else if (!k.empty()) {
      out.insert(k);
    }
  }
  return out;
}

int find(const FsArgs& args, const loaders::Located& at) {
  const auto dir = as_directory(at);
  if (!dir) return report("not a directory or a container");
  const std::set<std::string> kinds = kinds_wanted(args.kind);
  std::function<void(const loaders::Container&, const loaders::Container::Entry&, const std::string&, int)> walk =
      [&](const loaders::Container& c, const loaders::Container::Entry& d, const std::string& prefix, int depth) {
        for (const std::size_t i : d.listing) {
          const loaders::Container::Entry& e = c.entry(i);
          const std::string where = prefix + e.path;
          if (e.directory) {
            walk(c, e, prefix, depth);
            continue;
          }
          if (e.special || !e.link.empty()) continue;
          std::optional<loaders::ByteProvider> bytes;
          std::string kind = "?";
          try {
            bytes = c.open(e);
            kind = std::string(loaders::file_kind(bytes->bytes()));
          } catch (const loaders::IoError& err) {
            std::fprintf(stderr, "%s: %s\n", where.c_str(), err.what());
          }
          const bool named = args.name.empty() || fnmatch(args.name.c_str(), e.name.c_str(), 0) == 0;
          if (named && (kinds.empty() || kinds.contains(kind))) {
            if (args.json) {
              nlohmann::ordered_json m = {{"path", where}, {"kind", kind}, {"size", bytes ? nlohmann::ordered_json(bytes->length()) : nullptr},
                                          {"fsrl", bytes ? bytes->qualified_fsrl() : c.fsrl(e)}};
              std::printf("%s\n", m.dump().c_str());
            } else {
              std::printf("%-10s %12s  %s\n", kind.c_str(), bytes ? std::to_string(bytes->length()).c_str() : "?", where.c_str());
            }
          }
          if (bytes && depth > 0) {
            try {
              if (auto nested = loaders::open_container(*bytes)) walk(*nested, nested->root(), where, depth - 1);
            } catch (const loaders::IoError& err) {
              std::fprintf(stderr, "%s: %s\n", where.c_str(), err.what());
            } catch (const loaders::ContainerFailure& err) {
              std::fprintf(stderr, "%s: %s\n", where.c_str(), err.what());
            }
          }
        }
      };
  const auto& [container, root] = *dir;
  const std::string prefix = at.entry != nullptr && !at.entry->directory ? at.entry->path : std::string();
  walk(*container, *root, prefix == "/" ? std::string() : prefix, args.depth);
  return 0;
}

int info(const FsArgs& args, const loaders::Located& at) {
  if (at.entry == nullptr) return report("nothing there");
  nlohmann::ordered_json m = entry_json(*at.containers.back(), *at.entry);
  m["container"] = at.containers.back()->type();
  if (at.file) {
    m["kind"] = loaders::file_kind(at.file->bytes());
    m["size"] = at.file->length();
    m["md5"] = md5_hex(at.file->bytes());
    m["sha256"] = sha256_hex(at.file->bytes());
    m["fsrl"] = at.file->qualified_fsrl();
  }
  if (args.json) {
    std::printf("%s\n", m.dump().c_str());
    return 0;
  }
  for (const auto& [key, value] : m.items()) std::printf("%-10s %s\n", key.c_str(), value.is_string() ? value.get<std::string>().c_str() : value.dump().c_str());
  return 0;
}

}  // namespace

int run_fs(const settings::Store& /*store*/, const FsArgs& args) {
  if (!args.password_file.empty()) {
    std::ifstream in(args.password_file);
    if (!in) return report("can't read " + args.password_file);
    std::vector<std::string> passwords;
    for (std::string line; std::getline(in, line);) {
      if (!line.empty()) passwords.push_back(line);
    }
    loaders::add_container_passwords(passwords);
  }
  if (args.action.empty()) {
    if (args.files.empty()) return report("give the files to list, or one of ls, cat, extract, find, info");
    return list_files(args);
  }
  auto at = resolve(args);
  if (!at) return report(at.error().message);
  if (args.action == "ls") return ls(args, *at);
  if (args.action == "cat") return cat(*at);
  if (args.action == "extract") return extract(args, *at);
  if (args.action == "find") return find(args, *at);
  return info(args, *at);
}

}  // namespace geryon::cli
