#include "geryon/analysis/beside.hh"

#include <mutex>
#include <utility>

namespace geryon::analysis {

namespace {

std::mutex beside_lock;
BesideInContainer& beside_hook() {
  static BesideInContainer hook;
  return hook;
}
ContainerFiles& files_hook() {
  static ContainerFiles hook;
  return hook;
}

}  // namespace

bool from_container(std::string_view fsrl) { return fsrl.find('|') != std::string_view::npos; }

void set_beside_in_container(BesideInContainer find) {
  const std::lock_guard lock(beside_lock);
  beside_hook() = std::move(find);
}

std::optional<std::filesystem::path> beside_in_container(const std::string& fsrl, const std::vector<std::string>& names) {
  BesideInContainer find;
  {
    const std::lock_guard lock(beside_lock);
    find = beside_hook();
  }
  if (!find || !from_container(fsrl)) return std::nullopt;
  return find(fsrl, names);
}

void set_container_files(ContainerFiles files) {
  const std::lock_guard lock(beside_lock);
  files_hook() = std::move(files);
}

bool container_files(const std::string& fsrl, const WantFile& want, const VisitFile& visit) {
  ContainerFiles files;
  {
    const std::lock_guard lock(beside_lock);
    files = files_hook();
  }
  if (!files || !from_container(fsrl)) return false;
  return files(fsrl, want, visit);
}

}  // namespace geryon::analysis
