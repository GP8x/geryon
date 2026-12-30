// operator new for the applications: analysis makes and frees small objects by the billion, and a
// fifth of its time went to malloc. Each thread keeps a free list per size, and pages of one size
// come from one reserved range, which is how a delete knows what it has. Memory goes back to the
// lists, not to the system. A thread's list holds a megabyte of a size at most; past that a batch
// goes to lists all threads share, which a thread takes from before it takes a new page: what one
// thread frees of what others made (the decompiler analyzers' threads, gone when their run ends)
// is made again, not left on its lists. GERYON_ALLOCATOR=system leaves it all to malloc.

#include <sys/mman.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>

namespace {

constexpr std::size_t kRegion = std::size_t{1} << 36;
constexpr std::size_t kPage = std::size_t{1} << 16;
constexpr std::size_t kLargest = 1024;
constexpr std::size_t kStep = 16;  // the alignment operator new promises
constexpr std::size_t kClasses = kLargest / kStep + 1;
constexpr std::size_t kKeepBytes = std::size_t{1} << 20;   // a thread's free list of a size, at most
constexpr std::size_t kBatchBytes = std::size_t{1} << 18;  // given to or taken from the shared lists at once

constexpr std::size_t keep_of(std::size_t c) { return kKeepBytes / (c * kStep); }
constexpr std::size_t batch_of(std::size_t c) { return kBatchBytes / (c * kStep); }

struct FreeBlock {
  FreeBlock* next;
};

char* region = nullptr;
unsigned char* page_sizes = nullptr;  // by page, its size class
std::atomic<std::size_t> next_page{0};
std::once_flag reserved;

// What threads leave behind.
std::mutex orphans_mutex;
std::array<FreeBlock*, kClasses> orphans{};

void reserve() {
  if (const char* choice = std::getenv("GERYON_ALLOCATOR"); choice != nullptr && std::strcmp(choice, "system") == 0) return;
  void* blocks = mmap(nullptr, kRegion, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  void* sizes = mmap(nullptr, kRegion / kPage, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (blocks == MAP_FAILED || sizes == MAP_FAILED) return;  // a limit on address space: malloc it is
  page_sizes = static_cast<unsigned char*>(sizes);
  region = static_cast<char*>(blocks);
}

struct ThreadBlocks {
  std::array<FreeBlock*, kClasses> free{};
  std::array<std::size_t, kClasses> count{};  // on each free list
  std::array<char*, kClasses> bump{};
  std::array<char*, kClasses> bump_end{};

  ThreadBlocks() = default;
  ThreadBlocks(const ThreadBlocks&) = delete;
  ThreadBlocks& operator=(const ThreadBlocks&) = delete;
  ~ThreadBlocks() {
    const std::scoped_lock lock(orphans_mutex);
    for (std::size_t c = 1; c < kClasses; ++c) {
      const std::size_t size = c * kStep;
      for (; bump[c] != nullptr && bump[c] + size <= bump_end[c]; bump[c] += size) {
        auto* block = reinterpret_cast<FreeBlock*>(bump[c]);
        block->next = free[c];
        free[c] = block;
      }
      bump[c] = nullptr;
      count[c] = 0;
      while (free[c] != nullptr) {
        FreeBlock* block = free[c];
        free[c] = block->next;
        block->next = orphans[c];
        orphans[c] = block;
      }
    }
  }
};

thread_local ThreadBlocks blocks;

void* fall_back(std::size_t size) {
  void* out = std::malloc(size == 0 ? 1 : size);
  if (out == nullptr) throw std::bad_alloc();
  return out;
}

/// The first `n` blocks of a thread's free list of a size, to the shared list.
void give_back(ThreadBlocks& local, std::size_t c, std::size_t n) {
  FreeBlock* head = local.free[c];
  FreeBlock* tail = head;
  std::size_t moved = 1;
  for (; moved < n && tail->next != nullptr; ++moved) tail = tail->next;
  local.free[c] = tail->next;
  local.count[c] -= moved;
  const std::scoped_lock lock(orphans_mutex);
  tail->next = orphans[c];
  orphans[c] = head;
}

void* refill(ThreadBlocks& local, std::size_t c) {
  std::call_once(reserved, reserve);
  if (region == nullptr) return fall_back(c * kStep);
  const std::size_t size = c * kStep;
  if (local.bump[c] == nullptr || local.bump[c] + size > local.bump_end[c]) {
    {
      // A batch from the shared list, one returned and the rest kept.
      const std::scoped_lock lock(orphans_mutex);
      if (FreeBlock* block = orphans[c]) {
        FreeBlock* tail = block;
        std::size_t taken = 1;
        for (const std::size_t n = batch_of(c); taken < n && tail->next != nullptr; ++taken) tail = tail->next;
        orphans[c] = tail->next;
        tail->next = nullptr;
        local.free[c] = block->next;
        local.count[c] = taken - 1;
        return block;
      }
    }
    const std::size_t page = next_page.fetch_add(1, std::memory_order_relaxed);
    if (page >= kRegion / kPage) return fall_back(size);
    page_sizes[page] = static_cast<unsigned char>(c);
    local.bump[c] = region + page * kPage;
    local.bump_end[c] = local.bump[c] + kPage;
  }
  void* out = local.bump[c];
  local.bump[c] += size;
  return out;
}

void* allocate(std::size_t size) {
  if (size > kLargest) return fall_back(size);
  const std::size_t c = size == 0 ? 1 : (size + kStep - 1) / kStep;
  ThreadBlocks& local = blocks;
  if (FreeBlock* block = local.free[c]) {
    local.free[c] = block->next;
    --local.count[c];
    return block;
  }
  return refill(local, c);
}

void release(void* pointer) noexcept {
  if (pointer == nullptr) return;
  const auto offset = reinterpret_cast<std::uintptr_t>(pointer) - reinterpret_cast<std::uintptr_t>(region);
  if (region == nullptr || offset >= kRegion) {
    std::free(pointer);
    return;
  }
  const unsigned c = page_sizes[offset / kPage];
  ThreadBlocks& local = blocks;
  auto* block = static_cast<FreeBlock*>(pointer);
  block->next = local.free[c];
  local.free[c] = block;
  if (++local.count[c] > keep_of(c)) give_back(local, c, batch_of(c));
}

}  // namespace

void* operator new(std::size_t size) { return allocate(size); }
void* operator new[](std::size_t size) { return allocate(size); }
void operator delete(void* pointer) noexcept { release(pointer); }
void operator delete[](void* pointer) noexcept { release(pointer); }
void operator delete(void* pointer, std::size_t) noexcept { release(pointer); }
void operator delete[](void* pointer, std::size_t) noexcept { release(pointer); }
