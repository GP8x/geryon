// The applications' operator new (libs/base/src/allocator.cc), linked in as the applications have
// it. Sanitizer builds use their own allocator, which keeps what's freed in a quarantine: there's
// nothing of Geryon's to measure.

#include <doctest/doctest.h>
#include <unistd.h>

#include <fstream>
#include <new>
#include <thread>
#include <vector>

namespace {

long resident_bytes() {
  std::ifstream statm("/proc/self/statm");
  long size = 0, resident = 0;
  statm >> size >> resident;
  return resident * sysconf(_SC_PAGESIZE);
}

}  // namespace

#ifdef GERYON_SYSTEM_ALLOCATOR
constexpr bool kSystemAllocator = true;
#else
constexpr bool kSystemAllocator = false;
#endif

TEST_CASE("what one thread frees of what threads now gone made is made again" * doctest::skip(kSystemAllocator)) {
  // As the decompiler analyzers' threads make results the main thread frees, a run after a run:
  // without the shared lists each run's thread took new pages, the main thread's lists grew and
  // a static library's FID populate ran out of memory.
  constexpr int kRounds = 200;
  std::vector<void*> made(20000);
  const auto round = [&] {
    std::thread worker([&] {
      for (void*& p : made) p = ::operator new(64);
    });
    worker.join();
    for (void* p : made) ::operator delete(p);
  };
  round();
  const long before = resident_bytes();
  for (int i = 0; i < kRounds; ++i) round();
  const long grown = resident_bytes() - before;
  INFO("grew " << (grown >> 20) << " MB over " << kRounds << " rounds of 1.25 MB");
  CHECK(grown < (long{32} << 20));
}
