#include "geryon/base/file.hh"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <sstream>

namespace geryon {

namespace {

Errc errc_from_errno(int err) {
  switch (err) {
    case ENOENT: return Errc::NotFound;
    case EACCES:
    case EPERM:
    case EROFS: return Errc::PermissionDenied;
    default: return Errc::Io;
  }
}

std::unexpected<Error> errno_error(const std::string& what, const std::filesystem::path& path) {
  const int err = errno;
  return fail(errc_from_errno(err), what + " " + path.string() + ": " + std::strerror(err));
}

}  // namespace

Result<std::string> read_text_file(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return errno_error("cannot open", path);
  std::ostringstream buf;
  buf << in.rdbuf();
  if (in.bad()) return errno_error("cannot read", path);
  return std::move(buf).str();
}

Result<void> write_file_atomic(const std::filesystem::path& path, std::string_view content) {
  std::error_code ec;
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) {
      return fail(Errc::Io, "cannot create " + path.parent_path().string() + ": " + ec.message());
    }
  }

  std::string tmpl = path.string() + ".XXXXXX";
  const int fd = ::mkstemp(tmpl.data());
  if (fd < 0) return errno_error("cannot create temporary file for", path);

  auto cleanup = [&] {
    ::close(fd);
    ::unlink(tmpl.c_str());
  };

  const char* data = content.data();
  std::size_t left = content.size();
  while (left > 0) {
    const ssize_t n = ::write(fd, data, left);
    if (n < 0) {
      if (errno == EINTR) continue;
      auto err = errno_error("cannot write", tmpl);
      cleanup();
      return err;
    }
    data += n;
    left -= static_cast<std::size_t>(n);
  }
  if (::fchmod(fd, 0644) != 0 || ::fsync(fd) != 0) {
    auto err = errno_error("cannot finish", tmpl);
    cleanup();
    return err;
  }
  ::close(fd);
  if (::rename(tmpl.c_str(), path.c_str()) != 0) {
    auto err = errno_error("cannot replace", path);
    ::unlink(tmpl.c_str());
    return err;
  }
  return {};
}

}  // namespace geryon
