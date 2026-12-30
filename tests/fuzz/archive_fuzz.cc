// libFuzzer harness for the native archive file system and the common containers:
// what it lists of an input that looks like an archive, every member opened and read, and
// every file's kind told from its first bytes. Built as dyld_fuzz too, for
// the dyld shared cache's: a one-file cache, as a library search path opens it.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <vector>

#include "geryon/loaders/bytes.hh"
#include "geryon/loaders/container.hh"

using namespace geryon::loaders;

#ifndef GERYON_FUZZ_DYLD
#define GERYON_FUZZ_DYLD false
#endif

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  std::vector<std::byte> bytes(size);
  if (size != 0) std::memcpy(bytes.data(), data, size);
  const ByteProvider provider = ByteProvider::from_bytes(std::move(bytes), "fuzz.a");
  std::optional<Container> container;
  try {
    container = probe_container(provider, GERYON_FUZZ_DYLD);
  } catch (const IoError&) {
    return 0;
  } catch (const ContainerFailure&) {
    return 0;  // a RuntimeException out of the mount, which ends Java's import
  }
  if (!container) return 0;
  std::function<void(const Container::Entry&, int)> visit = [&](const Container::Entry& directory, int depth) {
    if (depth > 64) return;
    for (const std::size_t index : directory.listing) {
      const Container::Entry& e = container->entry(index);
      if (e.directory) {
        visit(e, depth + 1);
        continue;
      }
      ByteProvider member;
      try {
        member = container->open(e);
      } catch (const IoError&) {
        continue;  // a dylib or mapping that can't be extracted (getByteProvider's IOException)
      } catch (const ContainerFailure&) {
        continue;
      }
      volatile std::size_t sum = 0;
      for (const std::byte b : member.bytes()) sum = sum + static_cast<std::size_t>(b);
      (void)container->lookup(e.path, [](std::string_view a, std::string_view b) { return a.compare(b); });
    }
  };
  visit(container->root(), 0);
  // The Container tab's kinds: every file's first bytes in one pass, and what they're told as.
  try {
    for (const std::vector<std::byte>& first : container->peek_all(512)) (void)file_kind(first);
  } catch (const IoError&) {
  } catch (const ContainerFailure&) {
  }
  return 0;
}
