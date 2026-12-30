#include "geryon/base/mapped_file.hh"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

namespace geryon {

MappedFile::~MappedFile() {
  if (data_ != nullptr) ::munmap(const_cast<std::byte*>(data_), size_);
}

Result<std::unique_ptr<MappedFile>> MappedFile::open(const std::filesystem::path& path) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return fail(errno == ENOENT ? Errc::NotFound : Errc::Io, "cannot open " + path.string() + ": " + std::strerror(errno));
  }
  std::unique_ptr<MappedFile> m(new MappedFile);
  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    const int e = errno;
    ::close(fd);
    return fail(Errc::Io, path.string() + ": " + std::strerror(e));
  }
  if (st.st_size > 0) {
    void* p = ::mmap(nullptr, static_cast<std::size_t>(st.st_size), PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) {
      const int e = errno;
      ::close(fd);
      return fail(Errc::Io, "cannot map " + path.string() + ": " + std::strerror(e));
    }
    m->data_ = static_cast<const std::byte*>(p);
    m->size_ = static_cast<std::size_t>(st.st_size);
  }
  ::close(fd);
  return m;
}

}  // namespace geryon
