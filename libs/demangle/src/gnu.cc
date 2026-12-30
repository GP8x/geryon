#include "geryon/demangle/gnu.hh"

#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>

#include "geryon/base/process.hh"
#include "geryon/ghidra_env/ghidra_env.hh"

namespace geryon::demangle {

namespace {

constexpr std::string_view kDwarfRef = "DW.ref.";
constexpr std::string_view kGlobalPrefix = "_GLOBAL_";
constexpr std::string_view kReplacementFiles = ".gnu.demangler.replacements.txt";

std::string trim(std::string_view s) {
  while (!s.empty() && static_cast<unsigned char>(s.front()) <= ' ') s.remove_prefix(1);
  while (!s.empty() && static_cast<unsigned char>(s.back()) <= ' ') s.remove_suffix(1);
  return std::string(s);
}

void add_alternate(std::string_view alternate, const std::string& find, const std::string& with, Replacements& out) {
  if (!find.starts_with("std::") || !with.starts_with("std::")) return;
  out.emplace_back(std::string(alternate) + find.substr(5), std::string(alternate) + with.substr(5));
}

void read_replacements(const std::filesystem::path& file, Replacements& out) {
  std::ifstream in(file);
  for (std::string line; std::getline(in, line);) {
    if (line.starts_with("//")) continue;
    line = trim(line);
    const auto split = std::ranges::find_if(line, [](char c) { return c == ' ' || c == '\t'; });
    if (line.empty() || split == line.end()) continue;
    std::string with = trim(std::string_view(line.begin(), split));
    if (with == "\"\"") with.clear();
    const std::string find = trim(std::string_view(split, line.end()));
    out.emplace_back(find, with);
    add_alternate("std::__cxx11::", find, with, out);
    add_alternate("__gnu_cxx::", find, with, out);
  }
}

bool gnu_2_or_3_pattern(std::string_view mangled) {
  return mangled.starts_with("_GLOBAL_.I.") || mangled.starts_with("_GLOBAL_.D.") || mangled.starts_with("_GLOBAL__I__Z") ||
         mangled.starts_with("_GLOBAL__D__Z");
}

bool skip(std::string_view mangled, const GnuOptions& options) {
  const std::size_t at = mangled.find('@');
  if (at != std::string_view::npos && at > 0) return true;  // versioned, and generally a duplicate
  if (mangled.starts_with("___")) return true;
  if (!options.only_known_patterns) return false;
  if (mangled.starts_with(kGlobalPrefix)) {
    const std::size_t index = mangled.find("_Z");
    if (index != std::string_view::npos && index > 0) return false;
  }
  return !mangled.starts_with("_Z") && !mangled.starts_with("__Z") && !mangled.starts_with("h__") && !mangled.starts_with("?") &&
         !gnu_2_or_3_pattern(mangled);
}

// Text like text__moretext: the demangler answers with something that still has the leading text.
bool invalid_double_underscore(std::string_view mangled, std::string_view demangled) {
  const std::size_t index = mangled.find("__");
  return index != std::string_view::npos && demangled.find(mangled.substr(0, index)) != std::string_view::npos;
}

}  // namespace

Replacements load_replacements(const std::filesystem::path& install) {
  std::vector<std::filesystem::path> files;
  std::error_code ec;
  for (const auto& group : std::filesystem::directory_iterator(install / "Ghidra", ec)) {
    for (const auto& module : std::filesystem::directory_iterator(group.path(), ec)) {
      for (const auto& file : std::filesystem::directory_iterator(module.path() / "data", ec)) {
        if (file.path().filename().string().ends_with(kReplacementFiles)) files.push_back(file.path());
      }
    }
  }
  std::ranges::sort(files, {}, [](const std::filesystem::path& p) { return p.filename().string(); });
  Replacements out;
  for (const std::filesystem::path& file : files) read_replacements(file, out);
  return out;
}

std::string gnu_request(std::string_view mangled, const GnuOptions& options) {
  if (skip(mangled, options)) return {};
  std::string_view request = mangled;
  if (request.starts_with(kGlobalPrefix)) {
    const std::size_t index = request.find("_Z");
    if (index != std::string_view::npos && index > 0) request.remove_prefix(index);
  } else if (request.starts_with("__Z")) {
    request.remove_prefix(1);
  }
  if (request.starts_with(kDwarfRef)) request.remove_prefix(kDwarfRef.size());
  return std::string(request);
}

NodePtr finish_gnu(std::string_view mangled, std::string output, const GnuOptions& options, const Replacements& replacements) {
  const std::string request = gnu_request(mangled, options);
  const std::string demangled = trim(output);
  if (demangled.empty() || request == demangled) return nullptr;
  if (options.only_known_patterns && invalid_double_underscore(mangled, demangled)) return nullptr;
  NodePtr object = parse_gnu(mangled, demangled, options.standard_replacements, replacements);
  if (object == nullptr) return nullptr;
  if (mangled.starts_with(kGlobalPrefix)) {
    const std::size_t index = mangled.find("_Z");
    if (index != std::string_view::npos && index > 0) {
      NodePtr function = make_node(Kind::Function, mangled, demangled, std::string(mangled.substr(0, index)) + object->name());
      function->ns = object->ns;
      object = function;
    }
  }
  std::string_view dropped = mangled;
  if (dropped.starts_with("__Z")) dropped.remove_prefix(1);
  if (dropped.starts_with(kDwarfRef)) {
    NodePtr table = make_node(Kind::AddressTable, mangled, demangled, std::nullopt);
    table->special_prefix = "DWARF Debug ";
    table->set_name(object->name());
    table->ns = object->ns;
    return table;
  }
  return object;
}

GnuProcess::GnuProcess(std::filesystem::path install, GnuOptions options) : install_(std::move(install)), options_(std::move(options)) {}

GnuProcess::~GnuProcess() { stop(); }

Result<std::filesystem::path> GnuProcess::executable() const {
  const std::string name = options_.deprecated ? "demangler_gnu_v2_24" : "demangler_gnu_v2_41";
  const std::filesystem::path module = install_ / "GPL" / "DemanglerGnu";
  for (const std::filesystem::path& dir : {module / "os", module / "build" / "os"}) {
    const std::filesystem::path path = dir / ghidra_env::platform_name() / name;
    if (::access(path.c_str(), X_OK) == 0) return path;
  }
  return fail(Errc::NotFound, "no " + name + " in " + module.string());
}

Result<void> GnuProcess::start() {
  auto path = executable();
  if (!path) return std::unexpected(path.error());
  int sockets[2];
  if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) != 0) return fail(Errc::Io, std::string("socketpair: ") + std::strerror(errno));
  std::vector<std::string> args = {path->string()};
  if (!options_.format.empty()) {
    args.emplace_back("-s");
    args.push_back(options_.format);
  }
  auto spawned = spawn(args, sockets[1], sockets[1]);
  ::close(sockets[1]);
  if (!spawned) {
    ::close(sockets[0]);
    return std::unexpected(spawned.error());
  }
  pid_ = *spawned;
  in_ = out_ = sockets[0];
  return {};
}

void GnuProcess::stop() {
  if (in_ >= 0) ::close(in_);
  in_ = out_ = -1;
  if (pid_ > 0) {
    ::kill(pid_, SIGKILL);
    ::waitpid(pid_, nullptr, 0);
  }
  pid_ = -1;
}

Result<std::vector<std::optional<std::string>>> GnuProcess::demangle(const std::vector<std::string>& names) {
  std::vector<std::optional<std::string>> out(names.size());
  std::size_t written = 0, answered = 0;
  std::string line;
  bool restarted = false;  // once for a name, as doDemangle does
  std::string buffer;
  std::size_t buffered = 0;
  const auto give_up = [&](bool retry) {
    stop();
    if (!retry) ++answered;
    written = answered;
    buffer.clear();
    buffered = 0;
    line.clear();
    restarted = retry;
  };
  while (answered < names.size()) {
    if (names[answered].find('\n') != std::string::npos) {
      // A second line would put every answer after it out of step.
      give_up(false);
      continue;
    }
    if (pid_ < 0) {
      if (auto r = start(); !r) return std::unexpected(r.error());
    }
    if (buffered == buffer.size() && written < names.size() && written - answered < 4096) {
      buffer.clear();
      buffered = 0;
      while (written < names.size() && buffer.size() < 65536 && written - answered < 4096 && names[written].find('\n') == std::string::npos) {
        buffer += names[written++];
        buffer += '\n';
      }
    }
    pollfd fd{in_, POLLIN, 0};
    if (buffered < buffer.size()) fd.events |= POLLOUT;
    const int ready = ::poll(&fd, 1, options_.timeout_seconds * 1000);
    if (ready < 0 && errno == EINTR) continue;
    if (ready <= 0) {
      give_up(false);
      continue;
    }
    if ((fd.revents & POLLOUT) != 0) {
      const ssize_t n = ::send(in_, buffer.data() + buffered, buffer.size() - buffered, MSG_NOSIGNAL | MSG_DONTWAIT);
      if (n > 0) {
        buffered += static_cast<std::size_t>(n);
      } else if (n < 0 && errno != EAGAIN && errno != EINTR) {
        give_up(!restarted);
        continue;
      }
    }
    if ((fd.revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
      char chunk[65536];
      const ssize_t n = ::recv(in_, chunk, sizeof chunk, MSG_DONTWAIT);
      if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
        give_up(!restarted);
        continue;
      }
      for (ssize_t i = 0; i < n; ++i) {
        if (chunk[i] != '\n') {
          line += chunk[i];
          continue;
        }
        out[answered++] = std::move(line);
        line.clear();
        restarted = false;
      }
    }
  }
  return out;
}

}  // namespace geryon::demangle
