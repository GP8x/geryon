#include "geryon/db/store.hh"

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <functional>
#include <limits>
#include <optional>
#include <random>

#include "geryon/base/paths.hh"

namespace geryon::db {

namespace detail {

namespace {
constexpr int kFanBits = 8;
constexpr int kFan = 1 << kFanBits;
constexpr int kLevels = 4;  // 32 bits of buffer index; level 0 holds the leaves
constexpr std::uint32_t kEmptyCell = 0xffffffffU;
constexpr int kPinShards = 16;
}  // namespace

// A radix tree node. Once reachable from a published version it never changes; a node
// stamped with the running transaction is still that transaction's to change.
struct PageNode {
  std::uint32_t refs = 1;
  std::uint64_t stamp = 0;
  union {
    std::array<PageNode*, kFan> children;
    std::array<std::uint32_t, kFan> cells;  // 0: the base file's buffer, else slot + 1
  };
  PageNode() : children{} {}
};

struct alignas(64) PinCount {
  std::atomic<std::int64_t> count{0};
};

struct Version {
  std::uint64_t number = 0;
  PageNode* root = nullptr;
  std::shared_ptr<const BufferFile> base;
  int buffer_count = 0;
  std::shared_ptr<const std::vector<int>> free;  // a stack: the last is next
  std::shared_ptr<const std::map<std::string, std::int32_t>> parameters;
  int holders = 0;               // current, undo and redo; the writer's alone
  std::uint64_t retired_at = 0;
  std::array<PinCount, kPinShards> pins;
};

namespace {

inline const PageNode* leaf_of(const PageNode* root, int index) {
  const auto i = static_cast<std::uint32_t>(index);
  const PageNode* n = root;
  for (int level = kLevels - 1; level > 0 && n != nullptr; --level) {
    n = n->children[(i >> (level * kFanBits)) & (kFan - 1)];
  }
  return n;
}

inline std::uint32_t cell_of(const PageNode* root, int index) {
  const PageNode* leaf = leaf_of(root, index);
  return leaf == nullptr ? 0 : leaf->cells[static_cast<std::uint32_t>(index) & (kFan - 1)];
}

// Epochs. A reader marks its thread with the global epoch for the moment it takes to pin the
// current version; a version retired at epoch e can gain no new pins once no thread is
// marked with anything older. The sequentially consistent operations are what make that
// true: a reader that writes its mark after a scan saw it unmarked must see the new version.
struct alignas(64) EpochSlot {
  std::atomic<std::uint64_t> active{0};
  std::atomic<bool> taken{false};
};

constexpr int kEpochSlots = 4096;
std::array<EpochSlot, kEpochSlots> g_slots;
std::atomic<int> g_slots_used{0};
std::atomic<std::uint64_t> g_epoch{1};

struct ThreadSlot {
  int index = -1;
  ThreadSlot() {
    for (int i = 0; i < kEpochSlots; ++i) {
      bool expected = false;
      if (g_slots[static_cast<std::size_t>(i)].taken.compare_exchange_strong(expected, true)) {
        index = i;
        int used = g_slots_used.load();
        while (used < i + 1 && !g_slots_used.compare_exchange_weak(used, i + 1)) {
        }
        return;
      }
    }
  }
  ~ThreadSlot() {
    if (index >= 0) g_slots[static_cast<std::size_t>(index)].taken.store(false);
  }
};

// More threads than slots share the last one, one at a time.
std::mutex g_overflow;

class EpochGuard {
 public:
  EpochGuard() {
    thread_local const ThreadSlot slot;
    index_ = slot.index;
    if (index_ < 0) {
      g_overflow.lock();
      index_ = kEpochSlots - 1;
      overflow_ = true;
    }
    g_slots[static_cast<std::size_t>(index_)].active.store(g_epoch.load(), std::memory_order_seq_cst);
  }
  ~EpochGuard() {
    g_slots[static_cast<std::size_t>(index_)].active.store(0, std::memory_order_release);
    if (overflow_) g_overflow.unlock();
  }
  EpochGuard(const EpochGuard&) = delete;
  EpochGuard& operator=(const EpochGuard&) = delete;
  [[nodiscard]] int shard() const { return index_ % kPinShards; }

 private:
  int index_ = 0;
  bool overflow_ = false;
};

bool epoch_passed(std::uint64_t retired_at) {
  const int used = std::max(g_slots_used.load(), 1);
  for (int i = 0; i < used; ++i) {
    const std::uint64_t active = g_slots[static_cast<std::size_t>(i)].active.load(std::memory_order_seq_cst);
    if (active != 0 && active < retired_at) return false;
  }
  const std::uint64_t last = g_slots[kEpochSlots - 1].active.load(std::memory_order_seq_cst);
  return last == 0 || last >= retired_at;
}

int thread_shard() {
  EpochGuard guard;
  return guard.shard();
}

std::int64_t pin_total(const Version& v) {
  std::int64_t total = 0;
  for (const PinCount& p : v.pins) total += p.count.load(std::memory_order_acquire);
  return total;
}

std::unexpected<Error> out_of_range(const Version& v, int index) {
  return fail(Errc::Parse, (v.base ? v.base->description() : std::string("new database")) + ": buffer " +
                               std::to_string(index) + " out of range");
}

std::unexpected<Error> is_free(const Version& v, int index) {
  return fail(Errc::Parse, (v.base ? v.base->description() : std::string("new database")) + ": buffer " +
                               std::to_string(index) + " is free");
}

}  // namespace
}  // namespace detail

using detail::cell_of;
using detail::kEmptyCell;
using detail::kFan;
using detail::kFanBits;
using detail::kLevels;
using detail::PageNode;
using detail::Version;

Snapshot::Snapshot(const Snapshot& other) : version_(other.version_), store_(other.store_) {
  // The original's pin keeps the version from going, so no epoch is needed.
  if (version_ != nullptr) {
    const_cast<Version*>(version_)->pins[static_cast<std::size_t>(detail::thread_shard())].count.fetch_add(1, std::memory_order_relaxed);
  }
}

Snapshot::Snapshot(Snapshot&& other) noexcept : version_(other.version_), store_(other.store_) {
  other.version_ = nullptr;
  other.store_ = nullptr;
}

Snapshot& Snapshot::operator=(Snapshot other) noexcept {
  std::swap(version_, other.version_);
  std::swap(store_, other.store_);
  return *this;
}

Snapshot::~Snapshot() {
  if (version_ != nullptr) {
    const_cast<Version*>(version_)->pins[static_cast<std::size_t>(detail::thread_shard())].count.fetch_sub(1, std::memory_order_release);
  }
}

const std::string& Snapshot::description() const {
  static const std::string kNew = "new database";
  return version_->base ? version_->base->description() : kNew;
}

std::int64_t Snapshot::file_id() const { return version_->base ? version_->base->file_id() : 0; }
int Snapshot::block_size() const { return store_->block_size(); }
int Snapshot::buffer_size() const { return store_->buffer_size(); }
int Snapshot::buffer_count() const { return version_->buffer_count; }
std::uint64_t Snapshot::commit() const { return version_->number; }
const std::map<std::string, std::int32_t>& Snapshot::parameters() const { return *version_->parameters; }

std::vector<int> Snapshot::free_buffers() const {
  std::vector<int> sorted = *version_->free;
  std::ranges::sort(sorted);
  return sorted;
}

Result<bool> Snapshot::is_empty(int index) const {
  const Version& v = *version_;
  if (index < 0 || index >= v.buffer_count) return detail::out_of_range(v, index);
  const std::uint32_t cell = cell_of(v.root, index);
  if (cell != 0) return cell == kEmptyCell;
  if (!v.base || index >= v.base->buffer_count()) return true;
  return v.base->is_empty(index);
}

Result<std::span<const std::byte>> Snapshot::buffer(int index) const {
  return store_->read_at(*version_, version_->root, version_->buffer_count, index);
}

Result<std::span<const std::byte>> Store::read_at(const Version& version, const PageNode* root, int count, int index) const {
  if (index < 0 || index >= count) return detail::out_of_range(version, index);
  const std::uint32_t cell = cell_of(root, index);
  if (cell == 0) {
    if (!version.base || index >= version.base->buffer_count()) return detail::is_free(version, index);
    return version.base->buffer(index);
  }
  if (cell == kEmptyCell) return detail::is_free(version, index);
  return std::span<const std::byte>(slot_data(cell), static_cast<std::size_t>(buffer_size()));
}

Store::Store(StoreOptions options) : options_(std::move(options)) {}

Result<std::shared_ptr<Store>> Store::open(std::unique_ptr<BufferFile> file, StoreOptions options) {
  std::shared_ptr<Store> s(new Store(std::move(options)));
  s->block_size_ = file->block_size();
  auto* v = new Version;
  v->number = s->next_number_++;
  v->buffer_count = file->buffer_count();
  v->free = std::make_shared<const std::vector<int>>(file->free_buffers());
  v->parameters = std::make_shared<const std::map<std::string, std::int32_t>>(file->parameters());
  v->base = std::shared_ptr<const BufferFile>(std::move(file));
  v->holders = 1;
  s->current_.store(v);
  s->saved_ = v;
  return s;
}

Result<std::shared_ptr<Store>> Store::create(int block_size, StoreOptions options) {
  std::shared_ptr<Store> s(new Store(std::move(options)));
  s->block_size_ = block_size;
  auto* v = new Version;
  v->number = s->next_number_++;
  v->free = std::make_shared<const std::vector<int>>();
  v->parameters = std::make_shared<const std::map<std::string, std::int32_t>>();
  v->holders = 1;
  s->current_.store(v);
  return s;  // saved_ stays null: a new database is unsaved, even empty
}

Store::~Store() {
  if (in_transaction_) abort();
  const auto destroy = [this](Version* v) {
    assert(detail::pin_total(*v) == 0);
    unref_node(v->root, kLevels - 1);
    delete v;
  };
  // A version can be in history once; current is not in either list.
  for (Version* v : undo_) destroy(v);
  for (Version* v : redo_) destroy(v);
  for (Version* v : retired_) destroy(v);
  destroy(current_.load());
  if (spill_base_ != nullptr) ::munmap(spill_base_, spill_reserved_);
  if (spill_fd_ >= 0) ::close(spill_fd_);
}

Snapshot Store::snapshot() const {
  detail::EpochGuard guard;
  Version* v = current_.load(std::memory_order_seq_cst);
  v->pins[static_cast<std::size_t>(guard.shard())].count.fetch_add(1, std::memory_order_relaxed);
  return Snapshot(v, this);
}

Result<void> Store::prepare_spill() {
  if (spill_base_ != nullptr) return {};
  std::filesystem::path dir = options_.spill_dir.empty() ? paths::user_cache_dir() / "tmp" : options_.spill_dir;
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  int fd = ::open(dir.c_str(), O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
  if (fd < 0) fd = ::memfd_create("geryon-db-spill", MFD_CLOEXEC);  // no such directory, or no support
  if (fd < 0) return fail(Errc::Io, "no file for changed buffers in " + dir.string() + ": " + std::strerror(errno));
  // A range of addresses is set aside at once, so slots never move under readers.
  void* base = MAP_FAILED;
  std::size_t reserve = std::size_t{1} << 40;
  for (; reserve >= (std::size_t{1} << 30); reserve >>= 1) {
    base = ::mmap(nullptr, reserve, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (base != MAP_FAILED) break;
  }
  if (base == MAP_FAILED) {
    ::close(fd);
    return fail(Errc::Io, std::string("no address space for changed buffers: ") + std::strerror(errno));
  }
  spill_fd_ = fd;
  spill_reserved_ = reserve;
  spill_base_ = static_cast<std::byte*>(base);
  return {};
}

Result<std::uint32_t> Store::take_slot() {
  std::uint32_t slot = 0;
  if (!spill_free_.empty()) {
    slot = spill_free_.back();
    spill_free_.pop_back();
  } else {
    constexpr std::size_t kChunk = std::size_t{16} << 20;
    const std::size_t end = (static_cast<std::size_t>(spill_next_) + 1) * static_cast<std::size_t>(block_size_);
    if (end > spill_mapped_) {
      const std::size_t grown = spill_mapped_ + std::max(kChunk, static_cast<std::size_t>(block_size_));
      if (grown > spill_reserved_) return fail(Errc::Io, "too many changed buffers");
      if (::ftruncate(spill_fd_, static_cast<off_t>(grown)) != 0) {
        return fail(Errc::Io, std::string("no room for changed buffers: ") + std::strerror(errno));
      }
      if (::mmap(spill_base_ + spill_mapped_, grown - spill_mapped_, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, spill_fd_,
                 static_cast<off_t>(spill_mapped_)) == MAP_FAILED) {
        return fail(Errc::Io, std::string("can't map changed buffers: ") + std::strerror(errno));
      }
      spill_mapped_ = grown;
    }
    slot = spill_next_++;
    slot_refs_.push_back(0);
    slot_stamps_.push_back(0);
  }
  slot_refs_[slot] = 1;
  slot_stamps_[slot] = stamp_;
  return slot + 1;
}

void Store::drop_slot(std::uint32_t cell) {
  if (cell == 0 || cell == kEmptyCell) return;
  const std::uint32_t slot = cell - 1;
  if (--slot_refs_[slot] == 0) spill_free_.push_back(slot);
}

std::byte* Store::slot_data(std::uint32_t cell) const {
  return spill_base_ + static_cast<std::size_t>(cell - 1) * static_cast<std::size_t>(block_size_);
}

PageNode* Store::new_node() {
  auto* n = new PageNode;
  n->stamp = stamp_;
  return n;
}

PageNode* Store::clone_node(const PageNode* node, int level) {
  PageNode* n = new_node();
  n->children = node->children;
  if (level == 0) {
    for (std::uint32_t cell : n->cells) {
      if (cell != 0 && cell != kEmptyCell) ++slot_refs_[cell - 1];
    }
  } else {
    for (PageNode* child : n->children) ref_node(child);
  }
  return n;
}

void Store::ref_node(PageNode* node) {
  if (node != nullptr) ++node->refs;
}

void Store::unref_node(PageNode* node, int level) {
  if (node == nullptr || --node->refs != 0) return;
  if (level == 0) {
    for (std::uint32_t cell : node->cells) drop_slot(cell);
  } else {
    for (PageNode* child : node->children) unref_node(child, level - 1);
  }
  delete node;
}

Result<PageNode*> Store::writable_leaf(int index) {
  const auto i = static_cast<std::uint32_t>(index);
  PageNode** link = &working_;
  for (int level = kLevels - 1; level >= 0; --level) {
    PageNode* n = *link;
    if (n == nullptr) {
      n = new_node();
      *link = n;
    } else if (n->stamp != stamp_) {
      PageNode* copy = clone_node(n, level);
      unref_node(n, level);
      *link = copy;
      n = copy;
    }
    if (level == 0) return n;
    link = &n->children[(i >> (level * kFanBits)) & (kFan - 1)];
  }
  return nullptr;
}

Result<void> Store::begin() {
  if (in_transaction_) return fail(Errc::InvalidArgument, "a transaction is already running");
  if (auto r = prepare_spill(); !r) return r;
  reclaim();
  const Version* v = current_.load(std::memory_order_relaxed);
  in_transaction_ = true;
  touched_ = false;
  ++stamp_;
  working_ = v->root;
  ref_node(working_);
  working_count_ = v->buffer_count;
  working_free_ = v->free;
  working_free_owned_ = false;
  return {};
}

Result<std::span<const std::byte>> Store::read(int index) const {
  const Version* v = current_.load(std::memory_order_relaxed);
  if (in_transaction_) return read_at(*v, working_, working_count_, index);
  return read_at(*v, v->root, v->buffer_count, index);
}

Result<bool> Store::is_empty(int index) const {
  const Version* v = current_.load(std::memory_order_relaxed);
  const PageNode* root = in_transaction_ ? working_ : v->root;
  const int count = in_transaction_ ? working_count_ : v->buffer_count;
  if (index < 0 || index >= count) return detail::out_of_range(*v, index);
  const std::uint32_t cell = cell_of(root, index);
  if (cell != 0) return cell == kEmptyCell;
  if (!v->base || index >= v->base->buffer_count()) return true;
  return v->base->is_empty(index);
}

int Store::buffer_count() const {
  return in_transaction_ ? working_count_ : current_.load(std::memory_order_relaxed)->buffer_count;
}

Result<std::span<std::byte>> Store::edit(int index) {
  if (!in_transaction_) return fail(Errc::InvalidArgument, "no transaction is running");
  auto source = read(index);
  if (!source) return std::unexpected(source.error());
  auto leaf = writable_leaf(index);
  if (!leaf) return std::unexpected(leaf.error());
  touched_ = true;
  std::uint32_t& cell = (*leaf)->cells[static_cast<std::uint32_t>(index) & (kFan - 1)];
  const auto size = static_cast<std::size_t>(buffer_size());
  if (cell != 0 && slot_stamps_[cell - 1] == stamp_) return std::span<std::byte>(slot_data(cell), size);
  auto fresh = take_slot();
  if (!fresh) return std::unexpected(fresh.error());
  std::memcpy(slot_data(*fresh), source->data(), size);
  drop_slot(cell);
  cell = *fresh;
  return std::span<std::byte>(slot_data(cell), size);
}

Result<Store::NewBuffer> Store::allocate() {
  if (!in_transaction_) return fail(Errc::InvalidArgument, "no transaction is running");
  int index = 0;
  if (working_free_->empty()) {
    if (working_count_ == std::numeric_limits<int>::max()) return fail(Errc::Io, "database is full");
    index = working_count_++;
  } else {
    if (!working_free_owned_) {
      working_free_ = std::make_shared<const std::vector<int>>(*working_free_);
      working_free_owned_ = true;
    }
    index = working_free_->back();
    const_cast<std::vector<int>&>(*working_free_).pop_back();
  }
  auto leaf = writable_leaf(index);
  if (!leaf) return std::unexpected(leaf.error());
  touched_ = true;
  auto fresh = take_slot();
  if (!fresh) return std::unexpected(fresh.error());
  std::uint32_t& cell = (*leaf)->cells[static_cast<std::uint32_t>(index) & (kFan - 1)];
  drop_slot(cell);
  cell = *fresh;
  const auto size = static_cast<std::size_t>(buffer_size());
  std::memset(slot_data(cell), 0, size);
  return NewBuffer{index, std::span<std::byte>(slot_data(cell), size)};
}

Result<void> Store::release(int index) {
  if (!in_transaction_) return fail(Errc::InvalidArgument, "no transaction is running");
  auto empty = is_empty(index);
  if (!empty) return std::unexpected(empty.error());
  if (*empty) return fail(Errc::InvalidArgument, "buffer " + std::to_string(index) + " is already free");
  auto leaf = writable_leaf(index);
  if (!leaf) return std::unexpected(leaf.error());
  touched_ = true;
  std::uint32_t& cell = (*leaf)->cells[static_cast<std::uint32_t>(index) & (kFan - 1)];
  drop_slot(cell);
  cell = kEmptyCell;
  if (!working_free_owned_) {
    working_free_ = std::make_shared<const std::vector<int>>(*working_free_);
    working_free_owned_ = true;
  }
  const_cast<std::vector<int>&>(*working_free_).push_back(index);
  return {};
}

Version* Store::make_version(PageNode* root) {
  auto* v = new Version;
  v->number = next_number_++;
  v->root = root;
  return v;
}

void Store::publish(Version* version) { current_.store(version, std::memory_order_seq_cst); }

void Store::hold(Version* version) { ++version->holders; }

void Store::let_go(Version* version) {
  if (--version->holders != 0) return;
  version->retired_at = detail::g_epoch.fetch_add(1) + 1;
  retired_.push_back(version);
}

void Store::push_undo(Version* version) {
  undo_.push_back(version);
  while (static_cast<int>(undo_.size()) > options_.max_undos) {
    Version* oldest = undo_.front();
    undo_.erase(undo_.begin());
    let_go(oldest);
  }
}

bool Store::commit(bool merge) {
  if (!in_transaction_) return false;
  in_transaction_ = false;
  if (!touched_) {
    unref_node(working_, kLevels - 1);
    working_ = nullptr;
    return false;
  }
  Version* old = current_.load(std::memory_order_relaxed);
  Version* v = make_version(working_);
  v->base = old->base;
  v->buffer_count = working_count_;
  v->free = std::move(working_free_);
  v->parameters = old->parameters;
  v->holders = 1;
  working_ = nullptr;
  publish(v);
  for (Version* r : redo_) let_go(r);
  redo_.clear();
  if (merge && !undo_.empty()) {
    let_go(old);
  } else {
    push_undo(old);  // its hold moves from current to the history
  }
  reclaim();
  return true;
}

void Store::abort() {
  if (!in_transaction_) return;
  in_transaction_ = false;
  unref_node(working_, kLevels - 1);
  working_ = nullptr;
  working_free_.reset();
}

bool Store::undo() {
  if (!can_undo()) return false;
  Version* old = current_.load(std::memory_order_relaxed);
  Version* v = undo_.back();
  undo_.pop_back();
  publish(v);
  redo_.push_back(old);
  return true;
}

bool Store::redo() {
  if (!can_redo()) return false;
  Version* old = current_.load(std::memory_order_relaxed);
  Version* v = redo_.back();
  redo_.pop_back();
  publish(v);
  undo_.push_back(old);
  return true;
}

void Store::set_max_undos(int count) {
  options_.max_undos = std::max(count, 0);
  while (static_cast<int>(undo_.size()) > options_.max_undos) {
    Version* oldest = undo_.front();
    undo_.erase(undo_.begin());
    let_go(oldest);
  }
}

void Store::discard_redo() {
  if (redo_.empty()) return;
  let_go(redo_.back());
  redo_.pop_back();
}

void Store::clear_history() {
  for (Version* v : undo_) let_go(v);
  for (Version* v : redo_) let_go(v);
  undo_.clear();
  redo_.clear();
}

bool Store::changed() const { return current_.load(std::memory_order_relaxed) != saved_; }

std::optional<int> Store::unsaved_steps() const {
  if (current_.load(std::memory_order_relaxed) == saved_) return 0;
  if (saved_ == nullptr) return std::nullopt;
  // Both lists have the nearest version last.
  for (const std::vector<Version*>* list : {&undo_, &redo_}) {
    if (const auto it = std::ranges::find(*list, saved_); it != list->end()) return static_cast<int>(list->end() - it);
  }
  return std::nullopt;
}

void Store::mark_saved() { saved_ = current_.load(std::memory_order_relaxed); }

void Store::rebase(std::unique_ptr<BufferFile> file) {
  Version* old = current_.load(std::memory_order_relaxed);
  Version* v = make_version(nullptr);
  v->buffer_count = file->buffer_count();
  v->free = old->free;
  v->parameters = std::make_shared<const std::map<std::string, std::int32_t>>(file->parameters());
  v->base = std::shared_ptr<const BufferFile>(std::move(file));
  v->holders = 1;
  publish(v);
  saved_ = v;
  let_go(old);
  reclaim();
}

void Store::reclaim() {
  std::erase_if(retired_, [this](Version* v) {
    if (!detail::epoch_passed(v->retired_at) || detail::pin_total(*v) != 0) return false;
    unref_node(v->root, kLevels - 1);
    if (saved_ == v) saved_ = nullptr;
    delete v;
    return true;
  });
}

std::size_t Store::spilled_buffers() const { return spill_next_ - spill_free_.size(); }

namespace {

constexpr std::uint64_t kBufferFileMagic = BufferFile::kMagic;
constexpr int kHeaderFormat = 1;
constexpr std::byte kEmptyFlag{1};

std::int64_t random_id() {
  std::random_device random;
  return static_cast<std::int64_t>((static_cast<std::uint64_t>(random()) << 32) | random());
}

void put_int(std::byte* out, std::uint64_t v, int n) {
  for (int i = n - 1; i >= 0; --i) *out++ = static_cast<std::byte>(v >> (i * 8));
}

Result<void> write_at(int fd, const void* data, std::size_t size, std::size_t offset, const std::string& what) {
  const auto* p = static_cast<const std::byte*>(data);
  while (size > 0) {
    const ssize_t n = ::pwrite(fd, p, size, static_cast<off_t>(offset));
    if (n < 0) {
      if (errno == EINTR) continue;
      return fail(Errc::Io, "writing " + what + ": " + std::strerror(errno));
    }
    p += n;
    size -= static_cast<std::size_t>(n);
    offset += static_cast<std::size_t>(n);
  }
  return {};
}

Result<void> write_header(int fd, int block_size, std::int64_t file_id, int first_free, const std::map<std::string, std::int32_t>& parameters,
                          const std::string& what) {
  std::vector<std::byte> block(static_cast<std::size_t>(block_size));
  put_int(block.data(), kBufferFileMagic, 8);
  put_int(block.data() + 8, static_cast<std::uint64_t>(file_id), 8);
  put_int(block.data() + 16, kHeaderFormat, 4);
  put_int(block.data() + 20, static_cast<std::uint32_t>(block_size), 4);
  put_int(block.data() + 24, static_cast<std::uint32_t>(first_free), 4);
  put_int(block.data() + 28, parameters.size(), 4);
  std::size_t at = 32;
  for (const auto& [name, value] : parameters) {
    if (at + 8 + name.size() > block.size()) return fail(Errc::Io, "too many header parameters for " + what);
    put_int(block.data() + at, name.size(), 4);
    if (!name.empty()) std::memcpy(block.data() + at + 4, name.data(), name.size());
    put_int(block.data() + at + 4 + name.size(), static_cast<std::uint32_t>(value), 4);
    at += 8 + name.size();
  }
  return write_at(fd, block.data(), block.size(), 0, what);
}

class DescriptorGuard {
 public:
  explicit DescriptorGuard(int fd) : fd_(fd) {}
  ~DescriptorGuard() {
    if (fd_ >= 0) ::close(fd_);
  }
  DescriptorGuard(const DescriptorGuard&) = delete;
  DescriptorGuard& operator=(const DescriptorGuard&) = delete;

 private:
  int fd_;
};

// Moves a finished file into place and makes the move stick.
Result<void> publish_file(const std::filesystem::path& from, const std::filesystem::path& to) {
  std::error_code ec;
  std::filesystem::rename(from, to, ec);
  if (ec) return fail(Errc::Io, "can't replace " + to.string() + ": " + ec.message());
  const int dir = ::open(to.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dir >= 0) {
    ::fsync(dir);
    ::close(dir);
  }
  return {};
}

const std::array<const char*, 2> kSnapshotFiles = {"snapshotA.grf", "snapshotB.grf"};
const std::array<const char*, 2> kChangeFiles = {"changeA.grf", "changeB.grf"};

constexpr std::int32_t kRecoveryMagic = 0x38DE7654;
constexpr int kRecoveryValid = 1;
const std::string kMagicParm = "~RF.VersionFile";
const std::string kSourceHighParm = "~RF.SrcIdHi";
const std::string kSourceLowParm = "~RF.SrcIdLow";
const std::string kValidParm = "~RF.OrigBufCnt";
const std::string kTimeHighParm = "~RF.TimestampHi";
const std::string kTimeLowParm = "~RF.TimestampLow";
const std::string kMapParm = "~RF.MapIndex";
const std::string kFreeListParm = "~RF.FreeListIndex";
const std::string kFreeSizeParm = "~RF.FreeListSize";
const std::string kCountParm = "~RF.BufferCount";
const std::string kChangeSetParm;  // Ghidra's name for it is the empty string

struct RecoveryContents {
  std::unique_ptr<BufferFile> file;
  std::int64_t time = 0;
  int count = 0;
  std::vector<std::pair<int, int>> map;  // real index, recovery file index
  std::vector<int> free;
};

std::optional<std::int32_t> parm(const BufferFile& f, const std::string& name) {
  const auto found = f.parameters().find(name);
  if (found == f.parameters().end()) return std::nullopt;
  return found->second;
}

std::int32_t read_i32(std::span<const std::byte> b, int offset) {
  std::uint32_t v = 0;
  for (int i = 0; i < 4; ++i) v = (v << 8) | static_cast<std::uint8_t>(b[static_cast<std::size_t>(offset + i)]);
  return static_cast<std::int32_t>(v);
}

// One recovery snapshot, if it's whole and belongs to `source`.
std::optional<RecoveryContents> read_recovery(const std::filesystem::path& path, std::int64_t source) {
  auto file = BufferFile::open(path);
  if (!file) return std::nullopt;
  const BufferFile& f = **file;
  const auto magic = parm(f, kMagicParm);
  const auto valid = parm(f, kValidParm);
  const auto high = parm(f, kSourceHighParm);
  const auto low = parm(f, kSourceLowParm);
  const auto map_index = parm(f, kMapParm);
  const auto free_index = parm(f, kFreeListParm);
  const auto free_size = parm(f, kFreeSizeParm);
  const auto count = parm(f, kCountParm);
  if (!magic || !valid || !high || !low || !map_index || !free_index || !free_size || !count) return std::nullopt;
  if (*magic != kRecoveryMagic || *valid != kRecoveryValid) return std::nullopt;
  const auto id = static_cast<std::int64_t>((static_cast<std::uint64_t>(static_cast<std::uint32_t>(*high)) << 32) | static_cast<std::uint32_t>(*low));
  if (id != source || *count < 0 || *free_size < 0) return std::nullopt;
  RecoveryContents out;
  out.count = *count;
  const auto time_high = parm(f, kTimeHighParm);
  const auto time_low = parm(f, kTimeLowParm);
  if (time_high && time_low) {
    out.time = static_cast<std::int64_t>((static_cast<std::uint64_t>(static_cast<std::uint32_t>(*time_high)) << 32) | static_cast<std::uint32_t>(*time_low));
  }
  // Both lists run through chained buffers: next(4), then entries to a -1.
  const auto walk = [&](int first, int entry_size, int max_offset, const std::function<bool(std::span<const std::byte>, int)>& take) {
    int index = first;
    int hops = 0;
    auto buffer = f.buffer(index);
    int offset = 4;
    while (true) {
      if (!buffer) return false;
      if (offset > max_offset) {
        if (++hops > f.buffer_count()) return false;
        index = read_i32(*buffer, 0);
        buffer = f.buffer(index);
        offset = 4;
        continue;
      }
      if (read_i32(*buffer, offset) < 0) return true;
      if (!take(*buffer, offset)) return false;
      offset += entry_size;
    }
  };
  const int size = f.buffer_size();
  if (!walk(*map_index, 8, (size - 8) & ~7, [&](std::span<const std::byte> b, int at) {
        out.map.emplace_back(read_i32(b, at), read_i32(b, at + 4));
        return out.map.back().first < out.count && out.map.back().second >= 0 && out.map.back().second < f.buffer_count();
      })) {
    return std::nullopt;
  }
  if (!walk(*free_index, 4, (size - 4) & ~3, [&](std::span<const std::byte> b, int at) {
        out.free.push_back(read_i32(b, at));
        return out.free.back() < out.count;
      })) {
    return std::nullopt;
  }
  if (static_cast<int>(out.free.size()) != *free_size) return std::nullopt;
  out.file = std::move(*file);
  return out;
}

std::optional<RecoveryContents> newest_recovery(const std::filesystem::path& directory, std::int64_t source) {
  std::optional<RecoveryContents> best;
  for (std::size_t i = 0; i < kSnapshotFiles.size(); ++i) {
    auto contents = read_recovery(directory / kSnapshotFiles[i], source);
    if (!contents) continue;
    const auto needs_changes = parm(*contents->file, kChangeSetParm);
    if (needs_changes && *needs_changes != 0) {
      std::error_code ec;
      if (!std::filesystem::exists(directory / kChangeFiles[i], ec)) continue;
    }
    if (!best || contents->time > best->time) best = std::move(contents);
  }
  return best;
}

}  // namespace

Result<void> Store::write_file(const Snapshot& view, int fd) const {
  const Version& v = *view.version_;
  const std::string what = "the new buffer file";
  const auto block = static_cast<std::size_t>(block_size_);
  const auto size = static_cast<std::size_t>(buffer_size());
  const auto count = static_cast<std::size_t>(v.buffer_count);
  if (::ftruncate(fd, static_cast<off_t>((count + 1) * block)) != 0) {
    return fail(Errc::Io, "no room for " + what + ": " + std::strerror(errno));
  }
  const auto free = view.free_buffers();
  std::vector<bool> is_free(count, false);
  for (int index : free) is_free[static_cast<std::size_t>(index)] = true;
  std::size_t run = 0;  // first of the unchanged buffers waiting to be copied
  const auto copy_run = [&](std::size_t end) -> Result<void> {
    std::size_t at = run;
    if (v.base) {
      off_t from = static_cast<off_t>((at + 1) * block);
      off_t to = from;
      std::size_t left = (end - at) * block;
      while (left > 0) {
        const ssize_t n = ::copy_file_range(v.base->descriptor(), &from, fd, &to, left, 0);
        if (n <= 0) break;
        left -= static_cast<std::size_t>(n);
      }
      if (left == 0) return {};
      at = end - left / block;  // a partly copied block is written whole below
    }
    for (; at < end; ++at) {
      auto data = v.base->buffer(static_cast<int>(at));
      if (!data) return std::unexpected(data.error());
      std::byte prefix[kBufferPrefixSize]{};
      put_int(prefix + 1, at, 4);
      if (auto r = write_at(fd, prefix, sizeof prefix, (at + 1) * block, what); !r) return r;
      if (auto r = write_at(fd, data->data(), size, (at + 1) * block + kBufferPrefixSize, what); !r) return r;
    }
    return {};
  };
  for (std::size_t i = 0; i < count; ++i) {
    const std::uint32_t cell = cell_of(v.root, static_cast<int>(i));
    const bool unchanged = cell == 0 && !is_free[i] && v.base && static_cast<int>(i) < v.base->buffer_count();
    if (unchanged) continue;
    if (run < i) {
      if (auto r = copy_run(i); !r) return r;
    }
    run = i + 1;
    if (is_free[i] || cell == 0 || cell == kEmptyCell) continue;
    std::byte prefix[kBufferPrefixSize]{};
    put_int(prefix + 1, i, 4);
    if (auto r = write_at(fd, prefix, sizeof prefix, (i + 1) * block, what); !r) return r;
    if (auto r = write_at(fd, slot_data(cell), size, (i + 1) * block + kBufferPrefixSize, what); !r) return r;
  }
  if (run < count) {
    if (auto r = copy_run(count); !r) return r;
  }
  // The free list, chained through the empty buffers from the highest down, as Ghidra writes it.
  int previous = -1;
  for (int index : free) {
    std::byte prefix[kBufferPrefixSize]{};
    prefix[0] = kEmptyFlag;
    put_int(prefix + 1, static_cast<std::uint32_t>(previous), 4);
    if (auto r = write_at(fd, prefix, sizeof prefix, (static_cast<std::size_t>(index) + 1) * block, what); !r) return r;
    previous = index;
  }
  if (auto r = write_header(fd, block_size_, random_id(), previous, *v.parameters, what); !r) return r;
  if (::fsync(fd) != 0) return fail(Errc::Io, "flushing " + what + ": " + std::strerror(errno));
  return {};
}

Result<void> Store::write_recovery(const Snapshot& view, const std::filesystem::path& directory) {
  const Version& v = *view.version_;
  if (!v.base) return fail(Errc::InvalidArgument, "a database that was never saved has nothing to recover to");
  const int turn = recovery_turn_.fetch_add(1) % 2;
  const std::filesystem::path target = directory / kSnapshotFiles[static_cast<std::size_t>(turn)];
  const std::filesystem::path temporary = target.string() + ".tmp";
  const std::string what = temporary.string();
  const int fd = ::open(temporary.c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0600);
  if (fd < 0) return fail(Errc::Io, "can't write " + what + ": " + std::strerror(errno));
  const DescriptorGuard guard(fd);
  const auto block = static_cast<std::size_t>(block_size_);
  const int size = buffer_size();
  int next = 0;
  std::vector<std::pair<int, int>> map;
  for (int i = 0; i < v.buffer_count; ++i) {
    const std::uint32_t cell = cell_of(v.root, i);
    if (cell == 0 || cell == kEmptyCell) continue;
    const int at = next++;
    std::byte prefix[kBufferPrefixSize]{};
    put_int(prefix + 1, static_cast<std::uint32_t>(i), 4);
    if (auto r = write_at(fd, prefix, sizeof prefix, (static_cast<std::size_t>(at) + 1) * block, what); !r) return r;
    if (auto r = write_at(fd, slot_data(cell), static_cast<std::size_t>(size), (static_cast<std::size_t>(at) + 1) * block + kBufferPrefixSize, what); !r) return r;
    map.emplace_back(i, at);
  }
  // A list of entries in buffers of its own: next(4), entries, -1.
  const auto write_list = [&](int entry_size, int max_offset, std::size_t entries, const std::function<void(std::size_t, std::byte*)>& fill) -> Result<int> {
    const int first = next++;
    int here = first;
    std::vector<std::byte> buffer(static_cast<std::size_t>(size));
    put_int(buffer.data(), 0xffffffffU, 4);
    int offset = 4;
    const auto flush = [&]() -> Result<void> {
      std::byte prefix[kBufferPrefixSize]{};
      put_int(prefix + 1, static_cast<std::uint32_t>(here), 4);
      if (auto r = write_at(fd, prefix, sizeof prefix, (static_cast<std::size_t>(here) + 1) * block, what); !r) return r;
      return write_at(fd, buffer.data(), buffer.size(), (static_cast<std::size_t>(here) + 1) * block + kBufferPrefixSize, what);
    };
    for (std::size_t i = 0; i <= entries; ++i) {
      if (offset > max_offset) {
        const int following = next++;
        put_int(buffer.data(), static_cast<std::uint32_t>(following), 4);
        if (auto r = flush(); !r) return std::unexpected(r.error());
        here = following;
        std::ranges::fill(buffer, std::byte{0});
        put_int(buffer.data(), 0xffffffffU, 4);
        offset = 4;
      }
      if (i == entries) {
        put_int(buffer.data() + offset, 0xffffffffU, 4);
      } else {
        fill(i, buffer.data() + offset);
        offset += entry_size;
      }
    }
    if (auto r = flush(); !r) return std::unexpected(r.error());
    return first;
  };
  auto map_index = write_list(8, (size - 8) & ~7, map.size(), [&](std::size_t i, std::byte* out) {
    put_int(out, static_cast<std::uint32_t>(map[i].first), 4);
    put_int(out + 4, static_cast<std::uint32_t>(map[i].second), 4);
  });
  if (!map_index) return std::unexpected(map_index.error());
  const std::vector<int> free = view.free_buffers();
  auto free_index = write_list(4, (size - 4) & ~3, free.size(), [&](std::size_t i, std::byte* out) { put_int(out, static_cast<std::uint32_t>(free[i]), 4); });
  if (!free_index) return std::unexpected(free_index.error());

  // Ghidra's newest snapshot is the one with the later time, and two the same are unusable.
  const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  std::int64_t time = recovery_time_.load();
  std::int64_t stamped = 0;
  do {
    stamped = std::max<std::int64_t>(now, time + 1);
  } while (!recovery_time_.compare_exchange_weak(time, stamped));
  const auto source = static_cast<std::uint64_t>(v.base->file_id());
  std::map<std::string, std::int32_t> parameters;
  parameters[kMagicParm] = kRecoveryMagic;
  parameters[kValidParm] = kRecoveryValid;
  parameters[kSourceHighParm] = static_cast<std::int32_t>(source >> 32);
  parameters[kSourceLowParm] = static_cast<std::int32_t>(source);
  parameters[kTimeHighParm] = static_cast<std::int32_t>(static_cast<std::uint64_t>(stamped) >> 32);
  parameters[kTimeLowParm] = static_cast<std::int32_t>(stamped);
  parameters[kMapParm] = *map_index;
  parameters[kFreeListParm] = *free_index;
  parameters[kFreeSizeParm] = static_cast<std::int32_t>(free.size());
  parameters[kCountParm] = v.buffer_count;
  parameters[kChangeSetParm] = 0;
  if (auto r = write_header(fd, block_size_, random_id(), -1, parameters, what); !r) return r;
  if (::ftruncate(fd, static_cast<off_t>((static_cast<std::size_t>(next) + 1) * block)) != 0) return fail(Errc::Io, "can't size " + what);
  if (::fsync(fd) != 0) return fail(Errc::Io, "flushing " + what + ": " + std::strerror(errno));
  return publish_file(temporary, target);
}

bool Store::can_recover(const std::filesystem::path& directory) const {
  const Version* v = current_.load(std::memory_order_relaxed);
  return v->base && newest_recovery(directory, v->base->file_id()).has_value();
}

Result<bool> Store::recover(const std::filesystem::path& directory) {
  if (in_transaction_) return fail(Errc::InvalidArgument, "a transaction is running");
  const Version* v = current_.load(std::memory_order_relaxed);
  if (!v->base) return false;
  auto contents = newest_recovery(directory, v->base->file_id());
  if (!contents) return false;
  if (auto r = begin(); !r) return std::unexpected(r.error());
  const auto size = static_cast<std::size_t>(buffer_size());
  for (const auto& [real, in_file] : contents->map) {
    auto data = contents->file->buffer(in_file);
    if (!data) {
      abort();
      return std::unexpected(data.error());
    }
    auto leaf = writable_leaf(real);
    auto fresh = take_slot();
    if (!leaf || !fresh) {
      abort();
      return fail(Errc::Io, "no room for the recovered buffers");
    }
    std::memcpy(slot_data(*fresh), data->data(), size);
    std::uint32_t& cell = (*leaf)->cells[static_cast<std::uint32_t>(real) & (kFan - 1)];
    drop_slot(cell);
    cell = *fresh;
  }
  for (int index : contents->free) {
    auto leaf = writable_leaf(index);
    if (!leaf) {
      abort();
      return std::unexpected(leaf.error());
    }
    std::uint32_t& cell = (*leaf)->cells[static_cast<std::uint32_t>(index) & (kFan - 1)];
    drop_slot(cell);
    cell = kEmptyCell;
  }
  working_count_ = contents->count;
  working_free_ = std::make_shared<const std::vector<int>>(std::move(contents->free));
  working_free_owned_ = true;
  touched_ = true;
  commit();
  clear_history();
  return true;
}

void Store::clear_recovery(const std::filesystem::path& directory) {
  std::error_code ec;
  for (const char* name : kSnapshotFiles) std::filesystem::remove(directory / name, ec);
  for (const char* name : kChangeFiles) std::filesystem::remove(directory / name, ec);
}

}  // namespace geryon::db
