#include "resource_files.hh"

#include <QDirIterator>
#include <QFile>
#include <QFileInfo>

#include <algorithm>
#include <fstream>
#include <sstream>

namespace geryon::ui::detail {

std::map<std::string, SourceFile, std::less<>> collect_sources(const QString& resource_dir,
                                                               const std::vector<std::filesystem::path>& user_dirs,
                                                               std::string_view kind, std::vector<std::string>& diagnostics) {
  std::map<std::string, SourceFile, std::less<>> sources;
  QDirIterator it(resource_dir, {"*.toml"}, QDir::Files);
  while (it.hasNext()) {
    const QString path = it.next();
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) continue;
    sources[QFileInfo(path).completeBaseName().toStdString()] = {f.readAll().toStdString(), path.toStdString(), true};
  }
  for (const std::filesystem::path& dir : user_dirs) {
    std::error_code ec;
    std::vector<std::filesystem::path> files;
    for (const auto& e : std::filesystem::directory_iterator(dir, ec)) {
      if (e.path().extension() == ".toml") files.push_back(e.path());
    }
    std::ranges::sort(files);
    for (const std::filesystem::path& file : files) {
      const std::string id = file.stem().string();
      if (auto clash = sources.find(id); clash != sources.end()) {
        diagnostics.push_back(file.string() + ": " + std::string(kind) + " id " + id + " is already " +
                              (clash->second.builtin ? "a built-in " + std::string(kind) +
                                                           "; name the file differently (it can start from the "
                                                           "built-in one with inherits = \"" + id + "\")"
                                                     : "loaded from " + clash->second.origin));
        continue;
      }
      std::ifstream in(file);
      std::stringstream ss;
      ss << in.rdbuf();
      sources[id] = {ss.str(), file.string(), false};
    }
  }
  return sources;
}

}  // namespace geryon::ui::detail
