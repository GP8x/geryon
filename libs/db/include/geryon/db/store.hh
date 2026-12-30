#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <mutex>
#include <span>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/db/buffer_file.hh"

namespace geryon::db {

class Store;

namespace detail {
struct Version;
struct PageNode;
}  // namespace detail

/// Somewhere buffers can be read from: a commit, or a running transaction.
class BufferSource {
 public:
  virtual ~BufferSource() = default;
  [[nodiscard]] virtual int buffer_size() const = 0;
  [[nodiscard]] virtual int buffer_count() const = 0;
  /// True if buffer `index` is free.
  [[nodiscard]] virtual Result<bool> is_empty(int index) const = 0;
  /// The data of buffer `index`; an error for free or out-of-range buffers.
  [[nodiscard]] virtual Result<std::span<const std::byte>> buffer(int index) const = 0;
};

/// One commit of a database's buffers, unchanging for as long as it's held, whatever is
/// committed meanwhile. Taking and reading one takes no locks, so any number of threads can
/// read while one writes. A Snapshot must not outlive its Store: a Database keeps its Store
/// alive for the Snapshots it hands out.
class Snapshot final : public BufferSource {
 public:
  Snapshot() = default;
  Snapshot(const Snapshot& other);
  Snapshot(Snapshot&& other) noexcept;
  Snapshot& operator=(Snapshot other) noexcept;
  ~Snapshot() override;

  [[nodiscard]] explicit operator bool() const { return version_ != nullptr; }
  [[nodiscard]] const std::string& description() const;
  [[nodiscard]] std::int64_t file_id() const;
  [[nodiscard]] int block_size() const;
  [[nodiscard]] int buffer_size() const override;
  [[nodiscard]] int buffer_count() const override;
  /// The buffers on the free list, sorted.
  [[nodiscard]] std::vector<int> free_buffers() const;
  /// User-defined header parameters (name -> value).
  [[nodiscard]] const std::map<std::string, std::int32_t>& parameters() const;
  /// Rises with every commit; undo returns to an earlier number.
  [[nodiscard]] std::uint64_t commit() const;

  [[nodiscard]] Result<bool> is_empty(int index) const override;
  [[nodiscard]] Result<std::span<const std::byte>> buffer(int index) const override;

 private:
  friend class Store;
  Snapshot(const detail::Version* version, const Store* store) : version_(version), store_(store) {}

  const detail::Version* version_ = nullptr;
  const Store* store_ = nullptr;
};

struct StoreOptions {
  /// Where changed buffers are kept, in an unnamed file. Use a disk: on a RAM-backed
  /// directory they'd be held in memory. Empty means the tmp directory in Geryon's cache.
  std::filesystem::path spill_dir;
  int max_undos = 50;  ///< As Ghidra's DomainObjectAdapterDB.NUM_UNDOS.
};

/// A database's buffers, versioned copy-on-write.
///
/// A version is a persistent radix tree from buffer index to changed buffer. Buffers not in
/// the tree are still those of the version's base file, so an unchanged database costs
/// nothing to read and a commit costs what it touched. Changed buffers live in an unnamed,
/// memory-mapped file, so the kernel's page cache keeps the hot ones in memory (as it does
/// for the files read) and a huge transaction is written out rather than filling memory.
///
/// Readers pin a version through an epoch, so publishing a commit waits for nobody, and a
/// version's memory is reclaimed once it's left history and nobody holds it. Undo and redo
/// make an earlier version current again, without copying.
///
/// One thread at a time may call the writing functions (everything but snapshot() and the
/// Snapshots it gives). Writer serializes them.
class Store final : public BufferSource {
 public:
  /// A database over `file`, which is immutable from here on.
  [[nodiscard]] static Result<std::shared_ptr<Store>> open(std::unique_ptr<BufferFile> file,
                                                           StoreOptions options = {});
  /// An empty database of no buffers, with no file behind it yet.
  [[nodiscard]] static Result<std::shared_ptr<Store>> create(int block_size, StoreOptions options = {});

  ~Store() override;
  Store(const Store&) = delete;
  Store& operator=(const Store&) = delete;

  /// The latest commit. Safe from any thread at any time.
  [[nodiscard]] Snapshot snapshot() const;

  [[nodiscard]] int block_size() const { return block_size_; }
  [[nodiscard]] int buffer_size() const override { return block_size_ - kBufferPrefixSize; }

  /// Starts a transaction. What it does is seen only through read() until commit().
  [[nodiscard]] Result<void> begin();
  [[nodiscard]] bool in_transaction() const { return in_transaction_; }
  /// Publishes the transaction as a new version. False if it changed nothing, which adds
  /// nothing to the history. With `merge`, undo goes back past it and the commit before as one.
  bool commit(bool merge = false);
  /// Forgets the transaction.
  void abort();

  /// Buffer `index` as this transaction sees it, or the latest commit outside one.
  [[nodiscard]] Result<std::span<const std::byte>> buffer(int index) const override { return read(index); }
  [[nodiscard]] Result<std::span<const std::byte>> read(int index) const;
  [[nodiscard]] Result<bool> is_empty(int index) const override;
  /// Buffer `index` for changing; valid until the transaction ends.
  [[nodiscard]] Result<std::span<std::byte>> edit(int index);
  struct NewBuffer {
    int index;
    std::span<std::byte> data;  ///< zeroed
  };
  /// A free buffer, the most recently freed first, as IndexProvider.
  [[nodiscard]] Result<NewBuffer> allocate();
  [[nodiscard]] Result<void> release(int index);
  /// The number of buffers as this transaction sees it.
  [[nodiscard]] int buffer_count() const override;

  [[nodiscard]] bool can_undo() const { return !in_transaction_ && !undo_.empty(); }
  [[nodiscard]] bool can_redo() const { return !in_transaction_ && !redo_.empty(); }
  [[nodiscard]] int undo_count() const { return static_cast<int>(undo_.size()); }
  [[nodiscard]] int redo_count() const { return static_cast<int>(redo_.size()); }
  bool undo();
  bool redo();
  void set_max_undos(int count);
  [[nodiscard]] int max_undos() const { return options_.max_undos; }
  /// Sets where changed buffers go, for a store that hasn't been written to yet.
  void set_spill_dir(std::filesystem::path dir) { options_.spill_dir = std::move(dir); }
  /// Drops the history, as Ghidra's clearUndo.
  void clear_history();
  /// Forgets the version redo would bring back next: a step undone for good, as Ghidra's
  /// aborted transaction leaves nothing to redo.
  void discard_redo();

  /// True if the current version isn't what's on disk. Undoing back to it clears this.
  [[nodiscard]] bool changed() const;
  /// How many steps of undo, or of redo, take the current version back to what's on disk: 0 if
  /// it is that; nothing if neither can, the version on disk being out of their reach.
  [[nodiscard]] std::optional<int> unsaved_steps() const;
  /// What's current has been written out whole elsewhere (a file archive packed from a copy):
  /// it's what's on disk from now on, as far as changed() says.
  void mark_saved();
  /// `file` now holds exactly what's current. It becomes the current version's base, and
  /// undo and redo carry on across it.
  void rebase(std::unique_ptr<BufferFile> file);

  /// Writes `view` as a complete buffer file on `fd`, an empty file, and flushes it to disk.
  /// Buffers still in the base file are copied by the file system where it can.
  [[nodiscard]] Result<void> write_file(const Snapshot& view, int fd) const;

  /// Writes the changes in `view` as Ghidra's recovery snapshot of its base file:
  /// `snapshotA.grf` or `snapshotB.grf` in `directory`, taking turns so one is always whole.
  /// Safe from any thread, while the writer works. Refused without a base file.
  [[nodiscard]] Result<void> write_recovery(const Snapshot& view, const std::filesystem::path& directory);
  /// True if `directory` holds a recovery snapshot of the current base file.
  [[nodiscard]] bool can_recover(const std::filesystem::path& directory) const;
  /// Replaces the current state by the newest recovery snapshot in `directory`, whichever tool
  /// wrote it, leaving it changed and unsaved. False if there's none.
  [[nodiscard]] Result<bool> recover(const std::filesystem::path& directory);
  /// Removes recovery files from `directory`.
  static void clear_recovery(const std::filesystem::path& directory);

  /// Frees what's left history and that no reader holds any more.
  void reclaim();

  [[nodiscard]] std::size_t spilled_buffers() const;

 private:
  friend class Snapshot;

  explicit Store(StoreOptions options);
  [[nodiscard]] Result<void> prepare_spill();
  [[nodiscard]] Result<std::uint32_t> take_slot();
  void drop_slot(std::uint32_t cell);
  [[nodiscard]] std::byte* slot_data(std::uint32_t cell) const;
  [[nodiscard]] detail::PageNode* new_node();
  [[nodiscard]] detail::PageNode* clone_node(const detail::PageNode* node, int level);
  void ref_node(detail::PageNode* node);
  void unref_node(detail::PageNode* node, int level);
  [[nodiscard]] Result<detail::PageNode*> writable_leaf(int index);
  void set_cell(detail::PageNode* leaf, int index, std::uint32_t cell);
  [[nodiscard]] Result<std::span<const std::byte>> read_at(const detail::Version& version, const detail::PageNode* root,
                                                           int count, int index) const;
  [[nodiscard]] detail::Version* make_version(detail::PageNode* root);
  void publish(detail::Version* version);
  void hold(detail::Version* version);
  void let_go(detail::Version* version);
  void push_undo(detail::Version* version);

  static constexpr int kBufferPrefixSize = 5;

  StoreOptions options_;
  int block_size_ = 0;
  std::atomic<detail::Version*> current_{nullptr};
  detail::Version* saved_ = nullptr;  // what's on disk; compared, never read
  std::uint64_t next_number_ = 1;

  // The transaction.
  bool in_transaction_ = false;
  bool touched_ = false;
  std::uint64_t stamp_ = 0;
  detail::PageNode* working_ = nullptr;
  int working_count_ = 0;
  std::shared_ptr<const std::vector<int>> working_free_;
  bool working_free_owned_ = false;

  std::vector<detail::Version*> undo_;
  std::vector<detail::Version*> redo_;
  std::vector<detail::Version*> retired_;

  // Changed buffers: slot n is at spill_base_ + n * block_size_.
  int spill_fd_ = -1;
  std::byte* spill_base_ = nullptr;
  std::size_t spill_reserved_ = 0;
  std::size_t spill_mapped_ = 0;
  std::uint32_t spill_next_ = 0;
  std::vector<std::uint32_t> spill_free_;
  std::atomic<int> recovery_turn_{0};
  std::atomic<std::int64_t> recovery_time_{0};
  std::vector<std::uint32_t> slot_refs_;
  std::vector<std::uint64_t> slot_stamps_;
};

}  // namespace geryon::db
