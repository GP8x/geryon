#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/db/schema.hh"
#include "geryon/db/store.hh"

namespace geryon::db::detail {

/// How the write path gives up. It's thrown only within the path, which is as deep and as
/// tangled as Ghidra's and has an error at every buffer access, and Writer turns it back into
/// a Result, leaving the transaction to be aborted.
struct WriteFailure {
  Error error;
};

[[noreturn]] void write_failure(Errc code, std::string message);

/// A chained buffer (ChainedBuffer.java) being changed. See read_chained for the layout.
class ChainedEditor {
 public:
  /// A new chained buffer of `size` bytes, zeroed.
  ChainedEditor(Store& store, int size, bool masked);
  /// Whether a chained buffer of `size` bytes is a single data buffer rather than indexed.
  [[nodiscard]] static bool single(const Store& store, int size);
  ChainedEditor(Store& store, int first_id);

  [[nodiscard]] int id() const { return first_id_; }
  [[nodiscard]] int size() const { return size_; }
  void set_size(int size, bool preserve);
  void put(int offset, std::span<const std::byte> data, ChainedEditor* shadow = nullptr);
  void get(int offset, std::span<std::byte> out);
  /// Moves everything from `offset` on to a new chained buffer, returned.
  [[nodiscard]] ChainedEditor split(int offset);
  /// Takes on the end of `other`, which is deleted.
  void append(ChainedEditor& other);
  /// Frees every buffer.
  void erase();

 private:
  void create_index(int index_id);
  void load_index();
  void grow(int size, bool preserve);
  void clear_range(int from, int to);
  void shrink(int size, bool preserve);
  bool shrink_to_single(bool preserve);
  int append_index_buffer(int after_id);
  void add_data_buffer(int index, int id);
  int data_buffer(int index, ChainedEditor* shadow = nullptr);
  void set_length();
  [[nodiscard]] std::int32_t length_field() const;

  Store& store_;
  int first_id_ = -1;
  int size_ = 0;
  bool masked_ = false;
  int data_base_ = 0;
  int data_space_ = 0;
  int indexes_per_buffer_ = 0;
  std::vector<int> index_ids_;  // empty for a single buffer
  std::vector<int> data_ids_;
};

/// One table's B-tree being changed: the nodes of LongKey*, FixedKey* and VarKey* in Ghidra's
/// db package as one set of operations. Keys and records arrive encoded. The Tree follows
/// Ghidra's rules for splitting and balancing, so it builds the trees Ghidra's would. It
/// checks every access against its buffer, because the tree came from a file.
class Tree {
 public:
  Tree(Store& store, const Schema& schema, int root);
  /// One that only reads: find, at_or_after, after and before, from any commit's buffers.
  Tree(const BufferSource& source, const Schema& schema, int root);
  ~Tree();
  Tree(const Tree&) = delete;
  Tree& operator=(const Tree&) = delete;

  [[nodiscard]] int root() const { return root_; }

  /// Adds or replaces a record. True if it's new.
  bool put(const std::string& key, std::span<const std::byte> record);
  /// Removes a record. True if there was one.
  bool erase(const std::string& key);
  /// The stored record at `key`.
  [[nodiscard]] std::optional<std::string> find(const std::string& key);
  /// The smallest key at or after `key`.
  [[nodiscard]] std::optional<std::string> at_or_after(const std::string& key);
  /// The smallest key after `key`.
  [[nodiscard]] std::optional<std::string> after(const std::string& key);
  /// The greatest key before `key`.
  [[nodiscard]] std::optional<std::string> before(const std::string& key);
  /// The keys from where a search for `start` lands, in leaf order through each leaf's next
  /// link, until `visit` returns false: Ghidra's key iterators (FieldKeyIterator), which search
  /// once and then walk. In a tree Ghidra wrote that's key order; in a damaged one it's what
  /// Java's iterator meets, but a walk that comes round to a key it read is corrupt, where Java's
  /// would go round for ever.
  void walk_keys(const std::string& start, const std::function<bool(const std::string&)>& visit);
  /// Frees every node, leaving an empty tree.
  void clear();

  /// Walks the tree as Ghidra's isConsistent does, and counts its records.
  [[nodiscard]] Result<std::int64_t> check();

 private:
  struct Node;
  enum class Family { LongKey, FixedKey, VarKey };

  // Buffers.
  [[nodiscard]] Node* load(int id);
  [[nodiscard]] Node* create(std::uint8_t type);
  void remove_node(Node* n);
  void forget_nodes();
  [[nodiscard]] std::byte* writable(Node* n);
  [[noreturn]] void corrupt(const Node* n, const std::string& why) const;
  void check_range(const Node* n, std::int64_t offset, std::int64_t length) const {
    if (offset < 0 || length < 0 || offset + length > buffer_size_) [[unlikely]] out_of_range(n, offset, length);
  }
  [[noreturn]] void out_of_range(const Node* n, std::int64_t offset, std::int64_t length) const;
  [[nodiscard]] std::uint8_t u8(const Node* n, int offset) const;
  [[nodiscard]] std::int32_t i32(const Node* n, int offset) const;
  void put_u8(Node* n, int offset, std::uint8_t v);
  void put_i32(Node* n, int offset, std::int32_t v);
  void put_bytes(Node* n, int offset, std::span<const std::byte> data);
  void move(Node* n, int from, int to, int length);
  void copy(Node* to, int to_offset, const Node* from, int from_offset, int length);
  void set_key_count(Node* n, int count);
  [[nodiscard]] int buffer_length() const { return buffer_size_; }

  // Shape.
  [[nodiscard]] bool is_var_key(const Node* n) const;
  [[nodiscard]] bool is_interior(const Node* n) const;
  [[nodiscard]] bool has_fixed_records(const Node* n) const;
  [[nodiscard]] int header(const Node* n) const;
  [[nodiscard]] int entry_size(const Node* n) const;
  [[nodiscard]] int next_id(const Node* n) const;
  [[nodiscard]] int prev_id(const Node* n) const;
  void set_next(Node* n, int id);
  void set_prev(Node* n, int id);
  [[nodiscard]] std::uint8_t leaf_type() const;
  [[nodiscard]] std::uint8_t interior_type() const;

  // Keys.
  [[nodiscard]] std::span<const std::byte> key_at(const Node* n, int index) const;
  [[nodiscard]] std::string key_copy(const Node* n, int index) const;
  [[nodiscard]] int compare_key(const std::string& key, const Node* n, int index) const;
  [[nodiscard]] int key_index(const Node* n, const std::string& key) const;
  [[nodiscard]] int id_index(const Node* n, const std::string& key) const;
  [[nodiscard]] int child_at(const Node* n, int index) const;
  [[nodiscard]] Node* root_of(Node* n) const;
  [[nodiscard]] Node* leaf_for(Node* n, const std::string& key, int depth = 0);

  // Interior nodes with keys in the entries.
  [[nodiscard]] int max_entries() const;
  void put_entry(Node* n, int index, const std::string& key, int id);
  void insert_entry(Node* n, int index, const std::string& key, int id);
  void delete_entry(Node* n, int index);
  void move_right(Node* left, Node* right, int count);
  void move_left(Node* left, Node* right, int count);
  [[nodiscard]] Node* new_interior(const std::string& key1, int id1, const std::string& key2, int id2);
  [[nodiscard]] Node* insert_child(Node* n, int id, const std::string& key);
  [[nodiscard]] Node* split_interior(Node* n, const std::string& key, int id);
  [[nodiscard]] Node* delete_child(Node* n, const std::string& key);
  [[nodiscard]] Node* balance_child(Node* n, Node* child);
  [[nodiscard]] Node* balance_pair(Node* n, Node* left, Node* right);

  // Interior nodes with keys at the end of the buffer.
  [[nodiscard]] int var_free_space(const Node* n) const;
  [[nodiscard]] int offset_index(const Node* n, int offset) const;
  [[nodiscard]] int max_key_length() const;
  [[nodiscard]] int key_length_at(const Node* n, int index) const;
  void var_insert_entry(Node* n, int index, const std::string& key, int id);
  void var_update_key(Node* n, int index, const std::string& key);
  void var_delete_entry(Node* n, int index);
  [[nodiscard]] int move_keys(Node* n, int index, int shift);
  bool var_move_right(Node* left, Node* right, int count);
  bool var_move_left(Node* left, Node* right, int count);
  [[nodiscard]] Node* new_var_interior(const std::string& key1, int id1, const std::string& key2, int id2);
  [[nodiscard]] Node* var_insert(Node* n, Node* child);
  [[nodiscard]] Node* var_insert_at(Node* n, int id, const std::string& key, Node* child);
  [[nodiscard]] Node* var_split(Node* n, const std::string& key, int id, Node* child);
  void var_split_for_key(Node* n, int index, const std::string& old_key, const std::string& new_key, Node* child);
  [[nodiscard]] Node* var_balance_child(Node* n, Node* child);
  [[nodiscard]] Node* var_balance_pair(Node* n, Node* left, Node* right);

  void key_changed(Node* n, const std::string& old_key, const std::string& new_key, Node* child);

  // Leaves.
  [[nodiscard]] int offset_at(const Node* n, int index) const;
  void put_offset(Node* n, int index, int offset);
  [[nodiscard]] bool indirect_at(const Node* n, int index) const;
  void set_indirect(Node* n, int index, bool on);
  [[nodiscard]] int record_offset(const Node* n, int index) const;
  [[nodiscard]] int free_space(const Node* n) const;
  [[nodiscard]] int blob_length(const Node* n, int index) const;
  [[nodiscard]] int move_records(Node* n, int index, int shift);
  [[nodiscard]] int split_index(const Node* n) const;
  [[nodiscard]] int max_record_length(const std::string& key) const;
  void split_data(Node* left, Node* right);
  [[nodiscard]] bool insert_record(Node* n, int index, const std::string& key, std::span<const std::byte> record);
  [[nodiscard]] Node* update_record(Node* n, int index, const std::string& key, std::span<const std::byte> record);
  void remove_at(Node* n, int index);
  [[nodiscard]] Node* put_in_leaf(Node* n, const std::string& key, std::span<const std::byte> record, bool& inserted, int depth = 0);
  [[nodiscard]] Node* delete_in_leaf(Node* n, const std::string& key, bool& removed);
  [[nodiscard]] Node* split_leaf(Node* n);
  [[nodiscard]] Node* append_leaf(Node* n, Node* leaf);
  [[nodiscard]] Node* remove_leaf(Node* n);
  void set_root(Node* root);
  void delete_subtree(Node* n, int depth);
  [[nodiscard]] std::int64_t check_node(Node* n, Node* parent, int depth, std::string& problem,
                                        std::optional<std::string>& last_key);

  /// The store changes go to; none for a tree that only reads.
  [[nodiscard]] Store& writable_store() {
    if (store_ == nullptr) write_failure(Errc::InvalidArgument, "this table is open only for reading");
    return *store_;
  }

  Store* store_ = nullptr;
  const BufferSource& source_;
  const Schema& schema_;
  Family family_ = Family::LongKey;
  FieldType key_type_;
  int key_length_ = 0;
  int record_length_ = 0;
  int buffer_size_ = 0;
  int root_ = -1;
  std::unordered_map<int, std::unique_ptr<Node>> nodes_;
  std::vector<std::unique_ptr<Node>> gone_;
};

}  // namespace geryon::db::detail
