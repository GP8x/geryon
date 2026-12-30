#include "tree.hh"

#include <algorithm>
#include <cstring>
#include <map>

#include "chained.hh"
#include "codec.hh"

namespace geryon::db::detail {

namespace {

enum NodeType : std::uint8_t {
  kLongKeyInterior = 0,
  kLongKeyVarRec = 1,
  kLongKeyFixedRec = 2,
  kVarKeyInterior = 3,
  kVarKeyRec = 4,
  kFixedKeyInterior = 5,
  kFixedKeyVarRec = 6,
  kFixedKeyFixedRec = 7,
};

constexpr int kCountOffset = 1;         // LongKey and FixedKey nodes
constexpr int kVarKeyTypeOffset = 1;    // VarKey nodes name their key type here...
constexpr int kVarCountOffset = 2;      // ...and so have their count one byte on
constexpr int kKeyedHeader = 5;
constexpr int kKeyedLeafHeader = 13;
constexpr int kVarHeader = 6;
constexpr int kVarLeafHeader = 14;
constexpr int kIdSize = 4;
constexpr int kOffsetSize = 4;
constexpr int kIndirectSize = 1;
constexpr int kVarInteriorEntry = kOffsetSize + kIdSize;
constexpr int kVarLeafEntry = kOffsetSize + kIndirectSize;
constexpr int kMaxDepth = 64;
constexpr int kVarMinKeyCapacity = 8;   // VarKeyInteriorNode.MIN_KEY_CAPACITY

std::int32_t get_i32(const std::byte* p) {
  return static_cast<std::int32_t>((static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
                                   (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]));
}

void set_i32(std::byte* p, std::int32_t v) {
  const auto u = static_cast<std::uint32_t>(v);
  p[0] = static_cast<std::byte>(u >> 24);
  p[1] = static_cast<std::byte>(u >> 16);
  p[2] = static_cast<std::byte>(u >> 8);
  p[3] = static_cast<std::byte>(u);
}

std::span<const std::byte> bytes_of(const std::string& s) { return std::as_bytes(std::span(s)); }

}  // namespace

void write_failure(Errc code, std::string message) { throw WriteFailure{Error{code, std::move(message)}}; }

#include "xor_mask.inc"

namespace {
constexpr std::uint8_t kChainedIndexNode = 8;
constexpr std::uint8_t kChainedDataNode = 9;
constexpr int kChainedLengthOffset = 1;
constexpr int kChainedNextOffset = 5;
constexpr int kChainedIndexBase = 9;
constexpr int kChainedSingleBase = 5;
constexpr int kChainedIndexedBase = 1;

std::span<std::byte> edit_buffer(Store& store, int id) {
  auto b = store.edit(id);
  if (!b) throw WriteFailure{b.error()};
  return *b;
}

std::span<const std::byte> read_buffer(const BufferSource& source, int id) {
  auto b = source.buffer(id);
  if (!b) throw WriteFailure{b.error()};
  return *b;
}

Store::NewBuffer new_buffer(Store& store) {
  auto b = store.allocate();
  if (!b) throw WriteFailure{b.error()};
  return *b;
}

void free_buffer(Store& store, int id) {
  if (auto r = store.release(id); !r) throw WriteFailure{r.error()};
}

void mask(std::byte* data, int position, int length) {
  for (int i = 0; i < length; ++i) {
    data[i] ^= static_cast<std::byte>(kXorMask[static_cast<std::size_t>(position + i) % kXorMask.size()]);
  }
}
}  // namespace

ChainedEditor::ChainedEditor(Store& store, int size, bool masked) : store_(store), size_(size), masked_(masked) {
  if (size <= 0) write_failure(Errc::InvalidArgument, "a chained buffer needs a size");
  const Store::NewBuffer first = new_buffer(store_);
  first_id_ = first.index;
  data_base_ = kChainedSingleBase;
  data_space_ = store_.buffer_size() - data_base_;
  if (size <= data_space_) {
    data_ids_ = {first_id_};
    if (masked_) mask(first.data.data() + data_base_, 0, std::min(size, data_space_));
    first.data[0] = static_cast<std::byte>(kChainedDataNode);
    set_i32(first.data.data() + kChainedLengthOffset, length_field());
  } else {
    create_index(first_id_);
  }
}

bool ChainedEditor::single(const Store& store, int size) { return size <= store.buffer_size() - kChainedSingleBase; }

ChainedEditor::ChainedEditor(Store& store, int first_id) : store_(store), first_id_(first_id) {
  const auto first = read_buffer(store_, first_id);
  const std::int32_t length = get_i32(first.data() + kChainedLengthOffset);
  masked_ = length < 0;
  size_ = length & 0x7fffffff;
  const auto type = static_cast<std::uint8_t>(first[0]);
  if (type == kChainedIndexNode) {
    load_index();
  } else if (type == kChainedDataNode) {
    data_base_ = kChainedSingleBase;
    data_space_ = store_.buffer_size() - data_base_;
    if (size_ > data_space_) write_failure(Errc::Parse, "chained buffer larger than its one buffer");
    data_ids_ = {first_id};
  } else {
    write_failure(Errc::Parse, "buffer " + std::to_string(first_id) + " is not a chained buffer");
  }
}

std::int32_t ChainedEditor::length_field() const {
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(size_) | (masked_ ? 0x80000000U : 0U));
}

void ChainedEditor::set_length() {
  set_i32(edit_buffer(store_, first_id_).data() + kChainedLengthOffset, length_field());
}

void ChainedEditor::create_index(int index_id) {
  auto first = edit_buffer(store_, index_id);
  first[0] = static_cast<std::byte>(kChainedIndexNode);
  set_i32(first.data() + kChainedLengthOffset, length_field());
  set_i32(first.data() + kChainedNextOffset, -1);
  data_base_ = kChainedIndexedBase;
  data_space_ = store_.buffer_size() - data_base_;
  indexes_per_buffer_ = (store_.buffer_size() - kChainedIndexBase) / kIdSize;
  const int count = ((size_ - 1) / data_space_) + 1;
  data_ids_.assign(static_cast<std::size_t>(count), -1);
  const int index_buffers = ((count - 1) / indexes_per_buffer_) + 1;
  index_ids_.assign(static_cast<std::size_t>(index_buffers), -1);
  index_ids_[0] = index_id;
  std::memset(first.data() + kChainedIndexBase, 0xff, static_cast<std::size_t>(indexes_per_buffer_) * kIdSize);
  int last = index_id;
  for (int i = 1; i < index_buffers; ++i) {
    last = append_index_buffer(last);
    index_ids_[static_cast<std::size_t>(i)] = last;
  }
}

int ChainedEditor::append_index_buffer(int after_id) {
  const Store::NewBuffer next = new_buffer(store_);
  next.data[0] = static_cast<std::byte>(kChainedIndexNode);
  set_i32(next.data.data() + kChainedLengthOffset, -1);  // only the first holds the length
  set_i32(next.data.data() + kChainedNextOffset, -1);
  std::memset(next.data.data() + kChainedIndexBase, 0xff, static_cast<std::size_t>(indexes_per_buffer_) * kIdSize);
  set_i32(edit_buffer(store_, after_id).data() + kChainedNextOffset, next.index);
  return next.index;
}

void ChainedEditor::load_index() {
  data_base_ = kChainedIndexedBase;
  data_space_ = store_.buffer_size() - data_base_;
  indexes_per_buffer_ = (store_.buffer_size() - kChainedIndexBase) / kIdSize;
  if (size_ <= 0) write_failure(Errc::Parse, "chained buffer without a size");
  const int count = ((size_ - 1) / data_space_) + 1;
  if ((count - 1) / indexes_per_buffer_ >= store_.buffer_count()) write_failure(Errc::Parse, "chained buffer index larger than the file");
  data_ids_.resize(static_cast<std::size_t>(count));
  int id = first_id_;
  int done = 0;
  int hops = 0;
  while (true) {
    if (++hops > store_.buffer_count()) write_failure(Errc::Parse, "chained buffer index loops");
    index_ids_.push_back(id);
    const auto b = read_buffer(store_, id);
    const int here = std::min(count - done, indexes_per_buffer_);
    for (int i = 0; i < here; ++i) {
      data_ids_[static_cast<std::size_t>(done + i)] = get_i32(b.data() + kChainedIndexBase + i * kIdSize);
    }
    done += here;
    if (done == count) break;
    id = get_i32(b.data() + kChainedNextOffset);
  }
}

void ChainedEditor::add_data_buffer(int index, int id) {
  data_ids_[static_cast<std::size_t>(index)] = id;
  const int holder = index_ids_.at(static_cast<std::size_t>(index / indexes_per_buffer_));
  set_i32(edit_buffer(store_, holder).data() + kChainedIndexBase + (index % indexes_per_buffer_) * kIdSize, id);
}

int ChainedEditor::data_buffer(int index, ChainedEditor* shadow) {
  int id = data_ids_.at(static_cast<std::size_t>(index));
  if (id >= 0) return id;
  const Store::NewBuffer fresh = new_buffer(store_);
  fresh.data[0] = static_cast<std::byte>(kChainedDataNode);
  if (shadow != nullptr) {
    const int from = index * data_space_;
    const int length = std::min(std::min(size_, shadow->size_) - from, data_space_);
    if (length > 0) shadow->get(from, fresh.data.subspan(static_cast<std::size_t>(data_base_), static_cast<std::size_t>(length)));
  }
  if (masked_) {
    const int len = std::min(size_ - index * data_space_, data_space_);
    mask(fresh.data.data() + data_base_, 0, len);
  }
  add_data_buffer(index, fresh.index);
  return fresh.index;
}

void ChainedEditor::put(int offset, std::span<const std::byte> data, ChainedEditor* shadow) {
  if (offset < 0 || static_cast<std::int64_t>(offset) + static_cast<std::int64_t>(data.size()) > size_) {
    write_failure(Errc::InvalidArgument, "write past the end of a chained buffer");
  }
  std::size_t done = 0;
  while (done < data.size()) {
    const int position = offset + static_cast<int>(done);
    const int index = position / data_space_;
    const int in_buffer = position % data_space_;
    const int n = std::min(data_space_ - in_buffer, static_cast<int>(data.size() - done));
    const int id = data_buffer(index, shadow);
    std::byte* to = edit_buffer(store_, id).data() + data_base_ + in_buffer;
    std::memcpy(to, data.data() + done, static_cast<std::size_t>(n));
    if (masked_) mask(to, in_buffer, n);
    done += static_cast<std::size_t>(n);
  }
}

void ChainedEditor::get(int offset, std::span<std::byte> out) {
  if (offset < 0 || static_cast<std::int64_t>(offset) + static_cast<std::int64_t>(out.size()) > size_) {
    write_failure(Errc::InvalidArgument, "read past the end of a chained buffer");
  }
  std::size_t done = 0;
  while (done < out.size()) {
    const int position = offset + static_cast<int>(done);
    const int index = position / data_space_;
    const int in_buffer = position % data_space_;
    const int n = std::min(data_space_ - in_buffer, static_cast<int>(out.size() - done));
    const int id = data_ids_.at(static_cast<std::size_t>(index));
    if (id < 0) {
      std::memset(out.data() + done, 0, static_cast<std::size_t>(n));
    } else {
      const auto from = read_buffer(store_, id);
      std::memcpy(out.data() + done, from.data() + data_base_ + in_buffer, static_cast<std::size_t>(n));
      if (masked_) mask(out.data() + done, in_buffer, n);
    }
    done += static_cast<std::size_t>(n);
  }
}

void ChainedEditor::set_size(int size, bool preserve) {
  if (size <= 0) write_failure(Errc::InvalidArgument, "a chained buffer needs a size");
  if (size > size_) {
    grow(size, preserve);
  } else {
    shrink(size, preserve);
  }
}

void ChainedEditor::grow(int size, bool preserve) {
  const int old_size = size_;
  size_ = size;
  if (data_ids_.size() == 1 && index_ids_.empty()) {
    if (size <= data_space_) {
      set_length();
      if (preserve) clear_range(old_size, size);
      return;
    }
    // One buffer becomes an index over data buffers, the old data moving to the first.
    std::vector<std::byte> old(static_cast<std::size_t>(old_size));
    if (preserve) {
      const auto first = read_buffer(store_, first_id_);
      std::memcpy(old.data(), first.data() + kChainedSingleBase, old.size());
      if (masked_) mask(old.data(), 0, old_size);
    }
    data_ids_.clear();
    create_index(first_id_);
    if (preserve) put(0, old);
    return;
  }
  const int count = ((size - 1) / data_space_) + 1;
  const int index_buffers = ((count - 1) / indexes_per_buffer_) + 1;
  const int old_count = static_cast<int>(data_ids_.size());
  data_ids_.resize(static_cast<std::size_t>(count), -1);
  const auto old_index_buffers = static_cast<int>(index_ids_.size());
  if (old_index_buffers < index_buffers) {
    int last = index_ids_.back();
    for (int i = old_index_buffers; i < index_buffers; ++i) {
      last = append_index_buffer(last);
      index_ids_.push_back(last);
    }
  }
  // A shrink leaves old ids in the index, and they must not come back to life here.
  for (int i = old_count; i < count; ++i) {
    const int holder = index_ids_[static_cast<std::size_t>(i / indexes_per_buffer_)];
    if (i / indexes_per_buffer_ < old_index_buffers) {
      set_i32(edit_buffer(store_, holder).data() + kChainedIndexBase + (i % indexes_per_buffer_) * kIdSize, -1);
    }
  }
  set_length();
  if (preserve && old_size % data_space_ != 0) {
    clear_range(old_size, std::min(size, (old_size / data_space_ + 1) * data_space_));
  }
}

// What a shrink left beyond the end comes back into view when growing again.
void ChainedEditor::clear_range(int from, int to) {
  if (from >= to) return;
  const std::vector<std::byte> zeros(static_cast<std::size_t>(to - from));
  if (data_ids_[static_cast<std::size_t>(from / data_space_)] >= 0) put(from, zeros);
}

bool ChainedEditor::shrink_to_single(bool preserve) {
  const int single_space = store_.buffer_size() - kChainedSingleBase;
  if (size_ > single_space) return false;
  std::vector<std::byte> kept(static_cast<std::size_t>(size_));
  if (preserve) get(0, kept);
  for (int id : data_ids_) {
    if (id >= 0) free_buffer(store_, id);
  }
  for (std::size_t i = 1; i < index_ids_.size(); ++i) free_buffer(store_, index_ids_[i]);
  index_ids_.clear();
  data_base_ = kChainedSingleBase;
  data_space_ = single_space;
  data_ids_ = {first_id_};
  auto first = edit_buffer(store_, first_id_);
  first[0] = static_cast<std::byte>(kChainedDataNode);
  set_i32(first.data() + kChainedLengthOffset, length_field());
  std::memset(first.data() + data_base_, 0, static_cast<std::size_t>(data_space_));
  if (preserve) {
    std::memcpy(first.data() + data_base_, kept.data(), kept.size());
    if (masked_) mask(first.data() + data_base_, 0, size_);
  }
  return true;
}

void ChainedEditor::shrink(int size, bool preserve) {
  size_ = size;
  if (index_ids_.empty()) {
    set_length();
    return;
  }
  if (shrink_to_single(preserve)) return;
  const int count = ((size - 1) / data_space_) + 1;
  const int index_buffers = ((count - 1) / indexes_per_buffer_) + 1;
  for (std::size_t i = static_cast<std::size_t>(count); i < data_ids_.size(); ++i) {
    if (data_ids_[i] >= 0) free_buffer(store_, data_ids_[i]);
  }
  data_ids_.resize(static_cast<std::size_t>(count));
  for (std::size_t i = static_cast<std::size_t>(index_buffers); i < index_ids_.size(); ++i) free_buffer(store_, index_ids_[i]);
  if (index_ids_.size() > static_cast<std::size_t>(index_buffers)) {
    index_ids_.resize(static_cast<std::size_t>(index_buffers));
    set_i32(edit_buffer(store_, index_ids_.back()).data() + kChainedNextOffset, -1);
  }
  set_length();
}

ChainedEditor ChainedEditor::split(int offset) {
  if (offset <= 0 || offset >= size_) write_failure(Errc::InvalidArgument, "split outside a chained buffer");
  const int count = size_ - offset;
  ChainedEditor tail(store_, count, masked_);
  std::vector<std::byte> data(static_cast<std::size_t>(count));
  get(offset, data);
  tail.put(0, data);
  shrink(offset, true);
  return tail;
}

void ChainedEditor::append(ChainedEditor& other) {
  if (other.first_id_ < 0 || other.first_id_ == first_id_) write_failure(Errc::InvalidArgument, "can't append that chained buffer");
  std::vector<std::byte> data(static_cast<std::size_t>(other.size_));
  other.get(0, data);
  other.erase();
  const int offset = size_;
  grow(offset + static_cast<int>(data.size()), true);
  put(offset, data);
}

void ChainedEditor::erase() {
  if (index_ids_.empty()) {
    free_buffer(store_, first_id_);
  } else {
    for (int id : data_ids_) {
      if (id >= 0) free_buffer(store_, id);
    }
    for (int id : index_ids_) free_buffer(store_, id);
  }
  data_ids_.clear();
  index_ids_.clear();
  first_id_ = -1;
  size_ = 0;
}

struct Tree::Node {
  int id = -1;
  std::uint8_t type = 0;
  int key_count = 0;
  Node* parent = nullptr;
  const std::byte* data = nullptr;
  bool editable = false;
};

Tree::Tree(Store& store, const Schema& schema, int root) : Tree(static_cast<const BufferSource&>(store), schema, root) { store_ = &store; }

Tree::Tree(const BufferSource& source, const Schema& schema, int root) : source_(source), schema_(schema), key_type_(schema.key), root_(root) {
  buffer_size_ = source.buffer_size();
  key_length_ = key_type_.fixed_length();
  constexpr std::uint8_t kLegacyLongKey = 8;
  const bool legacy = key_type_.kind == FieldKind::Index && (key_type_.code >> 4) == kLegacyLongKey;
  if (key_type_.kind == FieldKind::Long) {
    family_ = Family::LongKey;
  } else if (key_length_ == 0 || legacy) {
    family_ = Family::VarKey;
  } else {
    family_ = Family::FixedKey;
  }
  record_length_ = schema.variable_length ? -1 : schema.fixed_length;
  // Older databases keep some fixed keys in VarKey nodes (TableRecord.forceUseOfVariableLengthKeyNodes).
  if (root >= 0 && family_ == Family::FixedKey && key_type_.kind != FieldKind::Index && key_type_.kind != FieldKind::Fixed10) {
    const auto type = static_cast<std::uint8_t>(read_buffer(source_, root)[0]);
    if (type == kVarKeyInterior || type == kVarKeyRec) family_ = Family::VarKey;
  }
}

Tree::~Tree() = default;

void Tree::corrupt(const Node* n, const std::string& why) const {
  write_failure(Errc::Parse, "table node " + std::to_string(n->id) + ": " + why);
}

void Tree::out_of_range(const Node* n, std::int64_t offset, std::int64_t length) const {
  corrupt(n, "access of " + std::to_string(length) + " bytes at " + std::to_string(offset) + " leaves the buffer");
}

std::uint8_t Tree::u8(const Node* n, int offset) const {
  check_range(n, offset, 1);
  return static_cast<std::uint8_t>(n->data[offset]);
}

std::int32_t Tree::i32(const Node* n, int offset) const {
  check_range(n, offset, 4);
  return get_i32(n->data + offset);
}

std::byte* Tree::writable(Node* n) {
  if (!n->editable) {
    n->data = edit_buffer(writable_store(), n->id).data();
    n->editable = true;
  }
  return const_cast<std::byte*>(n->data);
}

void Tree::put_u8(Node* n, int offset, std::uint8_t v) {
  check_range(n, offset, 1);
  writable(n)[offset] = static_cast<std::byte>(v);
}

void Tree::put_i32(Node* n, int offset, std::int32_t v) {
  check_range(n, offset, 4);
  set_i32(writable(n) + offset, v);
}

void Tree::put_bytes(Node* n, int offset, std::span<const std::byte> data) {
  check_range(n, offset, static_cast<std::int64_t>(data.size()));
  if (!data.empty()) std::memcpy(writable(n) + offset, data.data(), data.size());
}

void Tree::move(Node* n, int from, int to, int length) {
  check_range(n, from, length);
  check_range(n, to, length);
  if (length > 0) std::memmove(writable(n) + to, writable(n) + from, static_cast<std::size_t>(length));
}

void Tree::copy(Node* to, int to_offset, const Node* from, int from_offset, int length) {
  check_range(from, from_offset, length);
  check_range(to, to_offset, length);
  if (length > 0) std::memcpy(writable(to) + to_offset, from->data + from_offset, static_cast<std::size_t>(length));
}

void Tree::set_key_count(Node* n, int count) {
  n->key_count = count;
  put_i32(n, is_var_key(n) ? kVarCountOffset : kCountOffset, count);
}

bool Tree::is_var_key(const Node* n) const { return n->type == kVarKeyInterior || n->type == kVarKeyRec; }

bool Tree::is_interior(const Node* n) const {
  return n->type == kLongKeyInterior || n->type == kVarKeyInterior || n->type == kFixedKeyInterior;
}

bool Tree::has_fixed_records(const Node* n) const { return n->type == kLongKeyFixedRec || n->type == kFixedKeyFixedRec; }

int Tree::header(const Node* n) const {
  if (is_var_key(n)) return is_interior(n) ? kVarHeader : kVarLeafHeader;
  return is_interior(n) ? kKeyedHeader : kKeyedLeafHeader;
}

int Tree::entry_size(const Node* n) const {
  switch (n->type) {
    case kLongKeyInterior:
    case kFixedKeyInterior: return key_length_ + kIdSize;
    case kVarKeyInterior: return kVarInteriorEntry;
    case kVarKeyRec: return kVarLeafEntry;
    case kLongKeyFixedRec:
    case kFixedKeyFixedRec: return key_length_ + record_length_;
    default: return key_length_ + kOffsetSize + kIndirectSize;
  }
}

int Tree::prev_id(const Node* n) const { return i32(n, is_var_key(n) ? kVarHeader : kKeyedHeader); }
int Tree::next_id(const Node* n) const { return i32(n, (is_var_key(n) ? kVarHeader : kKeyedHeader) + kIdSize); }
void Tree::set_prev(Node* n, int id) { put_i32(n, is_var_key(n) ? kVarHeader : kKeyedHeader, id); }
void Tree::set_next(Node* n, int id) { put_i32(n, (is_var_key(n) ? kVarHeader : kKeyedHeader) + kIdSize, id); }

std::uint8_t Tree::leaf_type() const {
  switch (family_) {
    case Family::LongKey: return record_length_ < 0 ? kLongKeyVarRec : kLongKeyFixedRec;
    case Family::FixedKey: return record_length_ < 0 ? kFixedKeyVarRec : kFixedKeyFixedRec;
    case Family::VarKey: break;
  }
  return kVarKeyRec;
}

std::uint8_t Tree::interior_type() const {
  switch (family_) {
    case Family::LongKey: return kLongKeyInterior;
    case Family::FixedKey: return kFixedKeyInterior;
    case Family::VarKey: break;
  }
  return kVarKeyInterior;
}

Tree::Node* Tree::load(int id) {
  const auto found = nodes_.find(id);
  if (found != nodes_.end()) return found->second.get();
  auto node = std::make_unique<Node>();
  node->id = id;
  node->data = read_buffer(source_, id).data();
  node->type = static_cast<std::uint8_t>(node->data[0]);
  Node* n = node.get();
  // A leaf's layout is the node's own: a fixed-length table can hold variable-record leaves.
  const bool fits = n->type == interior_type() || n->type == leaf_type() ||
                    (n->type == kLongKeyVarRec && family_ == Family::LongKey) ||
                    (n->type == kFixedKeyVarRec && family_ == Family::FixedKey);
  if (!fits) corrupt(n, "node type " + std::to_string(n->type) + " doesn't suit the table");
  n->key_count = i32(n, is_var_key(n) ? kVarCountOffset : kCountOffset);
  if (is_var_key(n) && static_cast<std::uint8_t>(n->data[kVarKeyTypeOffset]) != key_type_.code) corrupt(n, "its key type isn't the table's");
  const std::int64_t space = static_cast<std::int64_t>(n->key_count) * std::max(entry_size(n), 1);
  if (n->key_count < 0 || header(n) + space > buffer_size_) corrupt(n, "key count doesn't fit the node");
  // Everything after this does sums on these offsets, so they're proved sound here.
  if (is_var_key(n) || n->type == kLongKeyVarRec || n->type == kFixedKeyVarRec) {
    // Each entry's offset (offset_at) read straight from the node: the entries were proved above
    // to lie in it, and a writer's every put loads its nodes afresh.
    const int stride = entry_size(n);
    const int first = n->type == kVarKeyInterior ? kVarHeader : n->type == kVarKeyRec ? kVarLeafHeader : kKeyedLeafHeader + key_length_;
    const int floor = header(n) + n->key_count * stride;
    int ceiling = buffer_size_;
    const std::byte* at = n->data + first;
    for (int i = 0; i < n->key_count; ++i, at += stride) {
      const int offset = get_i32(at);
      if (offset < floor || offset > ceiling) corrupt(n, "record offset out of place");
      ceiling = offset;
    }
  }
  return nodes_.emplace(id, std::move(node)).first->second.get();
}

Tree::Node* Tree::create(std::uint8_t type) {
  const Store::NewBuffer fresh = new_buffer(writable_store());
  auto node = std::make_unique<Node>();
  node->id = fresh.index;
  node->type = type;
  node->data = fresh.data.data();
  node->editable = true;
  Node* n = node.get();
  fresh.data[0] = static_cast<std::byte>(type);
  if (is_var_key(n)) fresh.data[kVarKeyTypeOffset] = static_cast<std::byte>(key_type_.code);
  if (!is_interior(n)) {
    set_prev(n, -1);
    set_next(n, -1);
  }
  // A buffer freed earlier in this operation may come back as this node.
  const auto found = nodes_.find(n->id);
  if (found != nodes_.end()) {
    gone_.push_back(std::move(found->second));
    found->second = std::move(node);
    return n;
  }
  nodes_.emplace(n->id, std::move(node));
  return n;
}

void Tree::remove_node(Node* n) {
  free_buffer(writable_store(), n->id);
  const auto found = nodes_.find(n->id);
  if (found != nodes_.end() && found->second.get() == n) {
    gone_.push_back(std::move(found->second));
    nodes_.erase(found);
  }
}

void Tree::forget_nodes() {
  nodes_.clear();
  gone_.clear();
}

std::span<const std::byte> Tree::key_at(const Node* n, int index) const {
  if (index < 0 || index >= n->key_count) corrupt(n, "key index out of range");
  const int offset = is_var_key(n) ? i32(n, header(n) + index * entry_size(n)) : header(n) + index * entry_size(n);
  if (!is_var_key(n)) {
    check_range(n, offset, key_length_);
    return {n->data + offset, static_cast<std::size_t>(key_length_)};
  }
  if (offset < 0 || offset >= buffer_size_) corrupt(n, "key offset out of range");
  auto length = stored_length(key_type_, {n->data + offset, static_cast<std::size_t>(buffer_size_ - offset)});
  if (!length) corrupt(n, length.error().message);
  return {n->data + offset, static_cast<std::size_t>(*length)};
}

std::string Tree::key_copy(const Node* n, int index) const {
  const auto k = key_at(n, index);
  return {reinterpret_cast<const char*>(k.data()), k.size()};
}

int Tree::compare_key(const std::string& key, const Node* n, int index) const {
  return compare_stored(key_type_, bytes_of(key), key_at(n, index));
}

int Tree::key_index(const Node* n, const std::string& key) const {
  int min = 0;
  int max = n->key_count - 1;
  while (min <= max) {
    const int i = (min + max) / 2;
    const int c = compare_key(key, n, i);
    if (c == 0) return i;
    if (c > 0) {
      min = i + 1;
    } else {
      max = i - 1;
    }
  }
  return -(min + 1);
}

int Tree::id_index(const Node* n, const std::string& key) const {
  int min = 1;
  int max = n->key_count - 1;
  while (min <= max) {
    const int i = (min + max) / 2;
    const int c = compare_key(key, n, i);
    if (c == 0) return i;
    if (c > 0) {
      min = i + 1;
    } else {
      max = i - 1;
    }
  }
  return max;
}

int Tree::child_at(const Node* n, int index) const {
  if (index < 0 || index >= n->key_count) corrupt(n, "child index out of range");
  if (n->type == kVarKeyInterior) return i32(n, kVarHeader + index * kVarInteriorEntry + kOffsetSize);
  return i32(n, kKeyedHeader + index * entry_size(n) + key_length_);
}

Tree::Node* Tree::root_of(Node* n) const {
  int hops = 0;
  while (n->parent != nullptr) {
    if (++hops > kMaxDepth) corrupt(n, "tree too deep");
    n = n->parent;
  }
  return n;
}

Tree::Node* Tree::leaf_for(Node* n, const std::string& key, int depth) {
  if (depth > kMaxDepth) corrupt(n, "tree too deep");
  if (!is_interior(n)) return n;
  Node* child = load(child_at(n, id_index(n, key)));
  child->parent = n;
  return leaf_for(child, key, depth + 1);
}

int Tree::max_entries() const { return (buffer_size_ - kKeyedHeader) / (key_length_ + kIdSize); }

void Tree::put_entry(Node* n, int index, const std::string& key, int id) {
  const int offset = kKeyedHeader + index * entry_size(n);
  put_bytes(n, offset, bytes_of(key));
  put_i32(n, offset + key_length_, id);
}

void Tree::insert_entry(Node* n, int index, const std::string& key, int id) {
  const int start = kKeyedHeader + index * entry_size(n);
  const int end = kKeyedHeader + n->key_count * entry_size(n);
  move(n, start, start + entry_size(n), end - start);
  put_entry(n, index, key, id);
  set_key_count(n, n->key_count + 1);
}

void Tree::delete_entry(Node* n, int index) {
  if (n->key_count < 3 || index >= n->key_count) corrupt(n, "interior node too small to lose an entry");
  const int moved = index + 1;
  if (moved < n->key_count) {
    const int start = kKeyedHeader + moved * entry_size(n);
    const int end = kKeyedHeader + n->key_count * entry_size(n);
    move(n, start, start - entry_size(n), end - start);
  }
  set_key_count(n, n->key_count - 1);
}

void Tree::move_right(Node* left, Node* right, int count) {
  const int entry = entry_size(left);
  const int left_count = left->key_count;
  const int right_count = right->key_count;
  const int left_offset = kKeyedHeader + (left_count - count) * entry;
  const int length = count * entry;
  move(right, kKeyedHeader, kKeyedHeader + length, right_count * entry);
  copy(right, kKeyedHeader, left, left_offset, length);
  set_key_count(left, left_count - count);
  set_key_count(right, right_count + count);
}

void Tree::move_left(Node* left, Node* right, int count) {
  const int entry = entry_size(left);
  const int left_count = left->key_count;
  const int right_count = right->key_count;
  const int length = count * entry;
  copy(left, kKeyedHeader + left_count * entry, right, kKeyedHeader, length);
  set_key_count(left, left_count + count);
  if (count < right_count) {
    move(right, kKeyedHeader + length, kKeyedHeader, (right_count - count) * entry);
    set_key_count(right, right_count - count);
  }
}

Tree::Node* Tree::new_interior(const std::string& key1, int id1, const std::string& key2, int id2) {
  Node* n = create(interior_type());
  set_key_count(n, 2);
  put_entry(n, 0, key1, id1);
  put_entry(n, 1, key2, id2);
  return n;
}

Tree::Node* Tree::insert_child(Node* n, int id, const std::string& key) {
  if (n->key_count == max_entries()) return split_interior(n, key, id);
  const int index = -(key_index(n, key) + 1);
  if (index < 0) corrupt(n, "key already in the node");
  insert_entry(n, index, key, id);
  if (index == 0 && n->parent != nullptr) key_changed(n->parent, key_copy(n, 1), key, n);
  return root_of(n);
}

Tree::Node* Tree::split_interior(Node* n, const std::string& key, int id) {
  Node* right = create(interior_type());
  move_right(n, right, n->key_count / 2);
  const std::string right_key = key_copy(right, 0);
  if (compare_stored(key_type_, bytes_of(key), bytes_of(right_key)) < 0) {
    (void)insert_child(n, id, key);
  } else {
    (void)insert_child(right, id, key);
  }
  if (n->parent != nullptr) return insert_child(n->parent, right->id, right_key);
  return new_interior(key_copy(n, 0), n->id, right_key, right->id);
}

Tree::Node* Tree::delete_child(Node* n, const std::string& key) {
  const int index = key_index(n, key);
  if (index < 0) corrupt(n, "no child to delete");
  if (n->key_count == 2) {
    if (n->parent != nullptr) corrupt(n, "interior node too small");
    Node* root = load(child_at(n, 1 - index));
    root->parent = nullptr;
    remove_node(n);
    return root;
  }
  const bool var_key = is_var_key(n);
  if (var_key) {
    var_delete_entry(n, index);
  } else {
    delete_entry(n, index);
  }
  if (index == 0 && n->parent != nullptr) key_changed(n->parent, key, key_copy(n, 0), n);
  if (n->parent == nullptr) return n;
  return var_key ? var_balance_child(n->parent, n) : balance_child(n->parent, n);
}

Tree::Node* Tree::balance_child(Node* n, Node* child) {
  if (child->key_count > max_entries() / 2) return root_of(n);
  const int index = id_index(n, key_copy(child, 0));
  if (index == n->key_count - 1) {
    Node* left = load(child_at(n, index - 1));
    left->parent = n;
    return balance_pair(n, left, child);
  }
  Node* right = load(child_at(n, index + 1));
  right->parent = n;
  return balance_pair(n, child, right);
}

Tree::Node* Tree::balance_pair(Node* n, Node* left, Node* right) {
  const std::string right_key = key_copy(right, 0);
  const int left_count = left->key_count;
  const int right_count = right->key_count;
  int new_left = left_count + right_count;
  if (new_left <= max_entries()) {
    move_left(left, right, right_count);
    remove_node(right);
    return delete_child(n, right_key);
  }
  new_left /= 2;
  if (new_left < left_count) {
    move_right(left, right, left_count - new_left);
  } else if (new_left > left_count) {
    move_left(left, right, new_left - left_count);
  }
  key_changed(n, right_key, key_copy(right, 0), right);
  return root_of(n);
}

int Tree::var_free_space(const Node* n) const {
  return (n->key_count == 0 ? buffer_size_ : offset_at(n, n->key_count - 1)) - n->key_count * kVarInteriorEntry - kVarHeader;
}

int Tree::offset_index(const Node* n, int offset) const {
  int min = 0;
  int max = n->key_count - 1;
  while (min <= max) {
    const int i = (min + max) / 2;
    const int at = offset_at(n, i);
    if (at == offset) return i;
    if (at < offset) {
      max = i - 1;
    } else {
      min = i + 1;
    }
  }
  return min;
}

int Tree::max_key_length() const {
  return (buffer_size_ - kVarHeader) / kVarMinKeyCapacity - kVarInteriorEntry;
}

int Tree::key_length_at(const Node* n, int index) const { return static_cast<int>(key_at(n, index).size()); }

int Tree::move_keys(Node* n, int index, int shift) {
  // The same layout as a leaf's records: this is moveRecords for interior nodes.
  return move_records(n, index, shift);
}

void Tree::var_insert_entry(Node* n, int index, const std::string& key, int id) {
  const int offset = move_keys(n, index, -static_cast<int>(key.size()));
  const int start = kVarHeader + index * kVarInteriorEntry;
  const int end = kVarHeader + n->key_count * kVarInteriorEntry;
  move(n, start, start + kVarInteriorEntry, end - start);
  put_i32(n, start, offset);
  put_i32(n, start + kOffsetSize, id);
  put_bytes(n, offset, bytes_of(key));
  set_key_count(n, n->key_count + 1);
}

void Tree::var_update_key(Node* n, int index, const std::string& key) {
  const int offset = move_keys(n, index + 1, key_length_at(n, index) - static_cast<int>(key.size()));
  put_bytes(n, offset, bytes_of(key));
  put_offset(n, index, offset);
}

void Tree::var_delete_entry(Node* n, int index) {
  if (n->key_count < 3 || index >= n->key_count) corrupt(n, "interior node too small to lose an entry");
  const int moved = index + 1;
  if (moved < n->key_count) {
    (void)move_keys(n, moved, key_length_at(n, index));
    const int start = kVarHeader + moved * kVarInteriorEntry;
    const int end = kVarHeader + n->key_count * kVarInteriorEntry;
    move(n, start, start - kVarInteriorEntry, end - start);
  }
  set_key_count(n, n->key_count - 1);
}

bool Tree::var_move_right(Node* left, Node* right, int count) {
  if (count <= 0) return false;
  const int left_count = left->key_count;
  const int right_count = right->key_count;
  int left_offset = offset_at(left, left_count - 1);
  int length = offset_at(left, left_count - count - 1) - left_offset;
  const int right_offset = move_keys(right, 0, -length);
  const int correction = right_offset - left_offset;
  copy(right, right_offset, left, left_offset, length);
  left_offset = kVarHeader + (left_count - count) * kVarInteriorEntry;
  length = count * kVarInteriorEntry;
  move(right, kVarHeader, kVarHeader + length, right_count * kVarInteriorEntry);
  copy(right, kVarHeader, left, left_offset, length);
  for (int i = 0; i < count; ++i) put_offset(right, i, offset_at(right, i) + correction);
  set_key_count(left, left_count - count);
  set_key_count(right, right_count + count);
  return true;
}

bool Tree::var_move_left(Node* left, Node* right, int count) {
  if (count <= 0) return false;
  const int left_count = left->key_count;
  const int right_count = right->key_count;
  const int right_offset = offset_at(right, count - 1);
  const int length = buffer_size_ - right_offset;
  const int left_offset = offset_at(left, left_count - 1) - length;
  copy(left, left_offset, right, right_offset, length);
  const int entries = count * kVarInteriorEntry;
  copy(left, kVarHeader + left_count * kVarInteriorEntry, right, kVarHeader, entries);
  const int correction = left_offset - right_offset;
  for (int i = left_count; i < left_count + count; ++i) put_offset(left, i, offset_at(left, i) + correction);
  set_key_count(left, left_count + count);
  if (count < right_count) {
    (void)move_keys(right, count, length);
    move(right, kVarHeader + entries, kVarHeader, (right_count - count) * kVarInteriorEntry);
    set_key_count(right, right_count - count);
  }
  return true;
}

Tree::Node* Tree::new_var_interior(const std::string& key1, int id1, const std::string& key2, int id2) {
  Node* n = create(kVarKeyInterior);
  var_insert_entry(n, 0, key1, id1);
  var_insert_entry(n, 1, key2, id2);
  return n;
}

Tree::Node* Tree::var_insert(Node* n, Node* child) {
  const std::string key = key_copy(child, 0);
  if (static_cast<int>(key.size()) + kVarInteriorEntry > var_free_space(n)) return var_split(n, key, child->id, child);
  return var_insert_at(n, child->id, key, child);
}

Tree::Node* Tree::var_insert_at(Node* n, int id, const std::string& key, Node* child) {
  const int index = -(key_index(n, key) + 1);
  if (index < 0) corrupt(n, "key already in the node");
  var_insert_entry(n, index, key, id);
  child->parent = n;
  if (index == 0 && n->parent != nullptr) key_changed(n->parent, key_copy(n, 1), key, n);
  return root_of(n);
}

Tree::Node* Tree::var_split(Node* n, const std::string& key, int id, Node* child) {
  Node* right = create(kVarKeyInterior);
  const int halfway = ((n->key_count == 0 ? buffer_size_ : offset_at(n, n->key_count - 1)) + buffer_size_) / 2;
  (void)var_move_right(n, right, n->key_count - offset_index(n, halfway));
  const std::string right_key = key_copy(right, 0);
  if (compare_stored(key_type_, bytes_of(key), bytes_of(right_key)) < 0) {
    (void)var_insert_at(n, id, key, child);
  } else {
    (void)var_insert_at(right, id, key, child);
  }
  if (n->parent != nullptr) {
    Node* root = var_insert(n->parent, right);
    if (right->parent != n->parent && key_index(n->parent, key_copy(n, 0)) < 0) n->parent = right->parent;
    return root;
  }
  n->parent = new_var_interior(key_copy(n, 0), n->id, right_key, right->id);
  right->parent = n->parent;
  return n->parent;
}

void Tree::var_split_for_key(Node* n, int index, const std::string& old_key, const std::string& new_key, Node* child) {
  Node* right = create(kVarKeyInterior);
  const int halfway = ((n->key_count == 0 ? buffer_size_ : offset_at(n, n->key_count - 1)) + buffer_size_) / 2;
  const int split = offset_index(n, halfway);
  (void)var_move_right(n, right, n->key_count - split);
  if (split > index) {
    var_update_key(n, index, new_key);
    if (index == 0 && n->parent != nullptr) key_changed(n->parent, old_key, new_key, n);
  } else {
    var_update_key(right, index - n->key_count, new_key);
    child->parent = right;
  }
  if (n->parent != nullptr) {
    (void)var_insert(n->parent, right);
    if (right->parent != n->parent && key_index(n->parent, key_copy(n, 0)) < 0) n->parent = right->parent;
    return;
  }
  n->parent = new_var_interior(key_copy(n, 0), n->id, key_copy(right, 0), right->id);
  right->parent = n->parent;
}

Tree::Node* Tree::var_balance_child(Node* n, Node* child) {
  const int max_key = max_key_length();
  if (var_free_space(child) < (kVarMinKeyCapacity / 2) * (max_key + kVarInteriorEntry)) return root_of(n);
  const int index = id_index(n, key_copy(child, 0));
  if (index == n->key_count - 1) {
    Node* left = load(child_at(n, index - 1));
    left->parent = n;
    return var_balance_pair(n, left, child);
  }
  Node* right = load(child_at(n, index + 1));
  right->parent = n;
  return var_balance_pair(n, child, right);
}

Tree::Node* Tree::var_balance_pair(Node* n, Node* left, Node* right) {
  const int left_count = left->key_count;
  const int right_count = right->key_count;
  const int left_space = buffer_size_ - offset_at(left, left_count - 1);
  const int right_space = buffer_size_ - offset_at(right, right_count - 1);
  const std::string right_key = key_copy(right, 0);
  if (right_space + right_count * kVarInteriorEntry <= buffer_size_ - kVarHeader - left_space - left_count * kVarInteriorEntry) {
    (void)var_move_left(left, right, right_count);
    remove_node(right);
    return delete_child(n, right_key);
  }
  bool balanced = false;
  const int half = (left_space + right_space) / 2;
  if (half < left_space) {
    const int index = offset_index(left, buffer_size_ - half);
    balanced = var_move_right(left, right, left_count - index - 1);
  } else {
    const int index = offset_index(right, buffer_size_ - half);
    balanced = var_move_left(left, right, right_count - index - 1);
  }
  if (balanced) key_changed(n, right_key, key_copy(right, 0), right);
  return root_of(n);
}

void Tree::key_changed(Node* n, const std::string& old_key, const std::string& new_key, Node* child) {
  const int index = key_index(n, old_key);
  if (index < 0) corrupt(n, "parent has no entry for the changed key");
  if (n->type != kVarKeyInterior) {
    put_bytes(n, kKeyedHeader + index * entry_size(n), bytes_of(new_key));
    if (index == 0 && n->parent != nullptr) key_changed(n->parent, old_key, new_key, n);
    return;
  }
  const int growth = static_cast<int>(new_key.size()) - static_cast<int>(old_key.size());
  if (growth > 0 && growth > var_free_space(n)) {
    var_split_for_key(n, index, old_key, new_key, child);
    return;
  }
  var_update_key(n, index, new_key);
  if (index == 0 && n->parent != nullptr) key_changed(n->parent, old_key, new_key, n);
}

int Tree::offset_at(const Node* n, int index) const {
  switch (n->type) {
    case kVarKeyInterior: return i32(n, kVarHeader + index * kVarInteriorEntry);
    case kVarKeyRec: return i32(n, kVarLeafHeader + index * kVarLeafEntry);
    default: return i32(n, kKeyedLeafHeader + index * entry_size(n) + key_length_);
  }
}

void Tree::put_offset(Node* n, int index, int offset) {
  switch (n->type) {
    case kVarKeyInterior: put_i32(n, kVarHeader + index * kVarInteriorEntry, offset); break;
    case kVarKeyRec: put_i32(n, kVarLeafHeader + index * kVarLeafEntry, offset); break;
    default: put_i32(n, kKeyedLeafHeader + index * entry_size(n) + key_length_, offset); break;
  }
}

bool Tree::indirect_at(const Node* n, int index) const {
  if (n->type == kVarKeyRec) return u8(n, kVarLeafHeader + index * kVarLeafEntry + kOffsetSize) != 0;
  return u8(n, kKeyedLeafHeader + index * entry_size(n) + key_length_ + kOffsetSize) != 0;
}

void Tree::set_indirect(Node* n, int index, bool on) {
  const int at = n->type == kVarKeyRec ? kVarLeafHeader + index * kVarLeafEntry + kOffsetSize
                                       : kKeyedLeafHeader + index * entry_size(n) + key_length_ + kOffsetSize;
  put_u8(n, at, on ? 1 : 0);
}

int Tree::record_offset(const Node* n, int index) const {
  return n->type == kVarKeyRec ? offset_at(n, index) + static_cast<int>(key_at(n, index).size()) : offset_at(n, index);
}

int Tree::free_space(const Node* n) const {
  return (n->key_count == 0 ? buffer_size_ : offset_at(n, n->key_count - 1)) - n->key_count * entry_size(n) - header(n);
}

int Tree::blob_length(const Node* n, int index) const {
  return (index == 0 ? buffer_size_ : offset_at(n, index - 1)) - offset_at(n, index);
}

int Tree::move_records(Node* n, int index, int shift) {
  const int last = n->key_count - 1;
  if (index == n->key_count) {
    if (index == 0) return buffer_size_ + shift;
    return offset_at(n, last) + shift;
  }
  const int start = offset_at(n, last);
  const int end = index == 0 ? buffer_size_ : offset_at(n, index - 1);
  move(n, start, start + shift, end - start);
  for (int i = index; i < n->key_count; ++i) put_offset(n, i, offset_at(n, i) + shift);
  return end + shift;
}

int Tree::split_index(const Node* n) const {
  const int halfway = ((n->key_count == 0 ? buffer_size_ : offset_at(n, n->key_count - 1)) + buffer_size_) / 2;
  if (n->type == kVarKeyRec) return offset_index(n, halfway);
  int min = 1;
  int max = n->key_count - 1;
  while (min < max) {
    const int i = (min + max) / 2;
    const int offset = offset_at(n, i);
    if (offset == halfway) return i;
    if (offset < halfway) {
      max = i - 1;
    } else {
      min = i + 1;
    }
  }
  return min;
}

void Tree::split_data(Node* left, Node* right) {
  if (has_fixed_records(left)) {
    const int split = left->key_count / 2;
    const int count = left->key_count - split;
    const int entry = entry_size(left);
    copy(right, kKeyedLeafHeader, left, kKeyedLeafHeader + split * entry, count * entry);
    set_key_count(left, left->key_count - count);
    set_key_count(right, count);
    return;
  }
  const int split = split_index(left);
  const int count = left->key_count - split;
  const int entry = entry_size(left);
  const int base = header(left);
  const int start = offset_at(left, left->key_count - 1);
  const int end = offset_at(left, split - 1);
  const int length = end - start;
  copy(right, buffer_size_ - length, left, start, length);
  copy(right, base, left, base + split * entry, count * entry);
  const int correction = buffer_size_ - end;
  for (int i = 0; i < count; ++i) put_offset(right, i, offset_at(right, i) + correction);
  set_key_count(left, left->key_count - count);
  set_key_count(right, count);
}

int Tree::max_record_length(const std::string& key) const {
  // Room for at least four records a node.
  if (family_ == Family::VarKey) {
    return ((buffer_size_ - kVarLeafHeader) >> 2) - kVarLeafEntry - static_cast<int>(key.size());
  }
  return ((buffer_size_ - kKeyedLeafHeader) >> 2) - (key_length_ + kOffsetSize + kIndirectSize);
}

bool Tree::insert_record(Node* n, int index, const std::string& key, std::span<const std::byte> record) {
  if (has_fixed_records(n)) {
    const int entry = entry_size(n);
    if (n->key_count == (buffer_size_ - kKeyedLeafHeader) / std::max(entry, 1)) return false;
    const int start = kKeyedLeafHeader + index * entry;
    const int end = kKeyedLeafHeader + n->key_count * entry;
    if (index != n->key_count) move(n, start, start + entry, end - start);
    put_bytes(n, start, bytes_of(key));
    put_bytes(n, start + key_length_, record);
    set_key_count(n, n->key_count + 1);
    return true;
  }
  const bool var_key = n->type == kVarKeyRec;
  const int key_size = var_key ? static_cast<int>(key.size()) : 0;
  if (var_key) {
    const int max_key = max_key_length();
    if (key_size > max_key) write_failure(Errc::InvalidArgument, "key longer than the " + std::to_string(max_key) + " bytes allowed");
  }
  const bool indirect = static_cast<int>(record.size()) > max_record_length(key);
  const int stored = indirect ? 4 : static_cast<int>(record.size());
  const int entry = entry_size(n);
  if (stored + key_size + entry > free_space(n)) return false;
  const int offset = move_records(n, index, -(stored + key_size));
  const int start = header(n) + index * entry;
  move(n, start, start + entry, (n->key_count - index) * entry);
  if (var_key) {
    put_i32(n, start, offset);
    set_key_count(n, n->key_count + 1);
    put_bytes(n, offset, bytes_of(key));
  } else {
    put_bytes(n, start, bytes_of(key));
    put_i32(n, start + key_length_, offset);
    set_key_count(n, n->key_count + 1);
  }
  if (indirect) {
    ChainedEditor chained(writable_store(), static_cast<int>(record.size()), false);
    put_i32(n, offset + key_size, chained.id());
    chained.put(0, record);
  } else {
    put_bytes(n, offset + key_size, record);
  }
  set_indirect(n, index, indirect);
  return true;
}

Tree::Node* Tree::update_record(Node* n, int index, const std::string& key, std::span<const std::byte> record) {
  if (has_fixed_records(n)) {
    put_bytes(n, kKeyedLeafHeader + index * entry_size(n) + key_length_, record);
    return root_of(n);
  }
  const bool var_key = n->type == kVarKeyRec;
  const int key_size = var_key ? static_cast<int>(key.size()) : 0;
  int offset = offset_at(n, index);
  const int old_length = blob_length(n, index) - key_size;
  if (old_length < 0) corrupt(n, "record shorter than its key");
  const bool was_indirect = indirect_at(n, index);
  const bool indirect = static_cast<int>(record.size()) > max_record_length(key);
  int length = indirect ? 4 : static_cast<int>(record.size());
  int chained_id = -1;
  if (indirect) {
    if (was_indirect) {
      ChainedEditor chained(writable_store(), i32(n, offset + key_size));
      chained.set_size(static_cast<int>(record.size()), false);
      chained.put(0, record);
      chained_id = chained.id();
    } else {
      ChainedEditor chained(writable_store(), static_cast<int>(record.size()), false);
      chained.put(0, record);
      chained_id = chained.id();
      set_indirect(n, index, true);
    }
  } else if (was_indirect) {
    ChainedEditor chained(writable_store(), i32(n, offset + key_size));
    chained.erase();
    set_indirect(n, index, false);
  }
  if (indirect || length <= free_space(n) + old_length) {
    const int shift = old_length - length;
    if (shift != 0) {
      offset = move_records(n, index + 1, shift);
      put_offset(n, index, offset);
      if (var_key) put_bytes(n, offset, bytes_of(key));
    }
    if (indirect) {
      // Ghidra stores the id before moving, which needs the old record to be 4 bytes or more.
      put_i32(n, offset + key_size, chained_id);
    } else {
      put_bytes(n, offset + key_size, record);
    }
    return root_of(n);
  }
  bool removed = false;
  Node* root = delete_in_leaf(n, key, removed);
  if (root == nullptr) corrupt(n, "lost the tree while moving a record");
  Node* leaf = leaf_for(root, key);
  bool inserted = false;
  return put_in_leaf(leaf, key, record, inserted);
}

void Tree::remove_at(Node* n, int index) {
  if (index < 0 || index >= n->key_count) corrupt(n, "record index out of range");
  if (has_fixed_records(n)) {
    const int entry = entry_size(n);
    const int start = kKeyedLeafHeader + (index + 1) * entry;
    const int end = kKeyedLeafHeader + n->key_count * entry;
    if (index + 1 != n->key_count) move(n, start, start - entry, end - start);
    set_key_count(n, n->key_count - 1);
    return;
  }
  if (indirect_at(n, index)) {
    ChainedEditor chained(writable_store(), i32(n, record_offset(n, index)));
    chained.erase();
    set_indirect(n, index, false);
  }
  (void)move_records(n, index + 1, blob_length(n, index));
  const int entry = entry_size(n);
  const int start = header(n) + (index + 1) * entry;
  move(n, start, start - entry, (n->key_count - index - 1) * entry);
  set_key_count(n, n->key_count - 1);
}

Tree::Node* Tree::split_leaf(Node* n) {
  const int old_sibling = next_id(n);
  Node* right = create(n->type);
  set_prev(right, n->id);
  set_next(right, old_sibling);
  set_next(n, right->id);
  if (old_sibling >= 0) set_prev(load(old_sibling), right->id);
  split_data(n, right);
  if (n->parent != nullptr) {
    if (is_var_key(n)) return var_insert(n->parent, right);
    return insert_child(n->parent, right->id, key_copy(right, 0));
  }
  if (is_var_key(n)) return new_var_interior(key_copy(n, 0), n->id, key_copy(right, 0), right->id);
  return new_interior(key_copy(n, 0), n->id, key_copy(right, 0), right->id);
}

Tree::Node* Tree::append_leaf(Node* n, Node* leaf) {
  set_prev(leaf, n->id);
  const int right = next_id(n);
  set_next(leaf, right);
  set_next(n, leaf->id);
  if (right >= 0) set_prev(load(right), leaf->id);
  if (n->parent != nullptr) {
    if (is_var_key(n)) return var_insert(n->parent, leaf);
    return insert_child(n->parent, leaf->id, key_copy(leaf, 0));
  }
  if (is_var_key(n)) return new_var_interior(key_copy(n, 0), n->id, key_copy(leaf, 0), leaf->id);
  return new_interior(key_copy(n, 0), n->id, key_copy(leaf, 0), leaf->id);
}

Tree::Node* Tree::remove_leaf(Node* n) {
  if (!has_fixed_records(n)) {
    for (int i = 0; i < n->key_count; ++i) {
      if (indirect_at(n, i)) {
        ChainedEditor chained(writable_store(), i32(n, record_offset(n, i)));
        chained.erase();
      }
    }
  }
  const std::string key = key_copy(n, 0);
  const int prev = prev_id(n);
  const int next = next_id(n);
  if (prev >= 0) set_next(load(prev), next);
  if (next >= 0) set_prev(load(next), prev);
  Node* parent = n->parent;
  remove_node(n);
  if (parent == nullptr) return nullptr;
  return delete_child(parent, key);
}

Tree::Node* Tree::put_in_leaf(Node* n, const std::string& key, std::span<const std::byte> record, bool& inserted, int depth) {
  if (depth > kMaxDepth) corrupt(n, "no room found for a record");
  int index = key_index(n, key);
  if (index >= 0) {
    inserted = false;
    return update_record(n, index, key, record);
  }
  index = -index - 1;
  inserted = true;
  if (insert_record(n, index, key, record)) {
    if (index == 0 && n->parent != nullptr) key_changed(n->parent, key_copy(n, 1), key, n);
    return root_of(n);
  }
  if (index == n->key_count) {
    Node* fresh = create(n->type);
    if (!insert_record(fresh, 0, key, record)) corrupt(fresh, "a record doesn't fit an empty node");
    return append_leaf(n, fresh);
  }
  Node* root = split_leaf(n);
  return put_in_leaf(leaf_for(root, key), key, record, inserted, depth + 1);
}

Tree::Node* Tree::delete_in_leaf(Node* n, const std::string& key, bool& removed) {
  const int index = key_index(n, key);
  if (index < 0) return root_of(n);
  removed = true;
  if (n->key_count == 1) return remove_leaf(n);
  remove_at(n, index);
  if (index == 0 && n->parent != nullptr) key_changed(n->parent, key, key_copy(n, 0), n);
  return root_of(n);
}

void Tree::set_root(Node* root) { root_ = root == nullptr ? -1 : root->id; }

bool Tree::put(const std::string& key, std::span<const std::byte> record) {
  struct Reset {
    Tree& t;
    ~Reset() { t.forget_nodes(); }
  } reset{*this};
  if (record_length_ >= 0 && static_cast<int>(record.size()) != record_length_) {
    write_failure(Errc::InvalidArgument, "record length doesn't match its table");
  }
  Node* root = root_ < 0 ? create(leaf_type()) : load(root_);
  root->parent = nullptr;
  bool inserted = false;
  set_root(put_in_leaf(leaf_for(root, key), key, record, inserted));
  return inserted;
}

bool Tree::erase(const std::string& key) {
  struct Reset {
    Tree& t;
    ~Reset() { t.forget_nodes(); }
  } reset{*this};
  if (root_ < 0) return false;
  Node* root = load(root_);
  root->parent = nullptr;
  bool removed = false;
  set_root(delete_in_leaf(leaf_for(root, key), key, removed));
  return removed;
}

std::optional<std::string> Tree::find(const std::string& key) {
  struct Reset {
    Tree& t;
    ~Reset() { t.forget_nodes(); }
  } reset{*this};
  if (root_ < 0) return std::nullopt;
  Node* root = load(root_);
  root->parent = nullptr;
  Node* leaf = leaf_for(root, key);
  const int index = key_index(leaf, key);
  if (index < 0) return std::nullopt;
  if (has_fixed_records(leaf)) {
    const int at = kKeyedLeafHeader + index * entry_size(leaf) + key_length_;
    check_range(leaf, at, record_length_);
    return std::string(reinterpret_cast<const char*>(leaf->data + at), static_cast<std::size_t>(record_length_));
  }
  const int at = record_offset(leaf, index);
  if (indirect_at(leaf, index)) {
    if (store_ == nullptr) {
      const std::size_t most = static_cast<std::size_t>(source_.buffer_count()) * static_cast<std::size_t>(buffer_size_);
      auto data = read_chained(source_, i32(leaf, at), most);
      if (!data) throw WriteFailure{data.error()};
      return std::string(reinterpret_cast<const char*>(data->data()), data->size());
    }
    ChainedEditor chained(*store_, i32(leaf, at));
    std::string out(static_cast<std::size_t>(chained.size()), '\0');
    chained.get(0, std::as_writable_bytes(std::span(out)));
    return out;
  }
  const int length = offset_at(leaf, index) + blob_length(leaf, index) - at;
  check_range(leaf, at, length);
  return std::string(reinterpret_cast<const char*>(leaf->data + at), static_cast<std::size_t>(length));
}

std::optional<std::string> Tree::at_or_after(const std::string& key) {
  struct Reset {
    Tree& t;
    ~Reset() { t.forget_nodes(); }
  } reset{*this};
  if (root_ < 0) return std::nullopt;
  Node* root = load(root_);
  root->parent = nullptr;
  Node* leaf = leaf_for(root, key);
  int index = key_index(leaf, key);
  if (index < 0) index = -(index + 1);
  if (index == leaf->key_count) {
    const int next = next_id(leaf);
    if (next < 0) return std::nullopt;
    leaf = load(next);
    index = 0;
  }
  return key_copy(leaf, index);
}

std::optional<std::string> Tree::after(const std::string& key) {
  struct Reset {
    Tree& t;
    ~Reset() { t.forget_nodes(); }
  } reset{*this};
  if (root_ < 0) return std::nullopt;
  Node* root = load(root_);
  root->parent = nullptr;
  Node* leaf = leaf_for(root, key);
  int index = key_index(leaf, key);
  index = index < 0 ? -(index + 1) : index + 1;
  if (index == leaf->key_count) {
    const int next = next_id(leaf);
    if (next < 0) return std::nullopt;
    leaf = load(next);
    index = 0;
  }
  return key_copy(leaf, index);
}

void Tree::walk_keys(const std::string& start, const std::function<bool(const std::string&)>& visit) {
  struct Reset {
    Tree& t;
    ~Reset() { t.forget_nodes(); }
  } reset{*this};
  if (root_ < 0) return;
  Node* root = load(root_);
  root->parent = nullptr;
  Node* leaf = leaf_for(root, start);
  int index = key_index(leaf, start);
  if (index < 0) index = -(index + 1);
  // Each leaf walked and where its walk began: a walk that comes back reads on to there, and
  // from there it would only go round again.
  std::map<int, int> met{{leaf->id, index}};
  int end = leaf->key_count;
  bool again = false;
  while (true) {
    for (; index < end; ++index) {
      if (!visit(key_copy(leaf, index))) return;
    }
    if (again) corrupt(leaf, "the leaves' next links go round");
    const int next = next_id(leaf);
    if (next < 0) return;
    leaf = load(next);
    if (is_interior(leaf)) corrupt(leaf, "a leaf's next node isn't a leaf");  // Java's ClassCastException
    index = 0;
    const auto [it, fresh] = met.emplace(leaf->id, 0);
    end = fresh ? leaf->key_count : it->second;
    again = !fresh;
  }
}

std::optional<std::string> Tree::before(const std::string& key) {
  struct Reset {
    Tree& t;
    ~Reset() { t.forget_nodes(); }
  } reset{*this};
  if (root_ < 0) return std::nullopt;
  Node* root = load(root_);
  root->parent = nullptr;
  Node* leaf = leaf_for(root, key);
  int index = key_index(leaf, key);
  index = index < 0 ? -(index + 1) : index;
  if (index == 0) {
    const int previous = prev_id(leaf);
    if (previous < 0) return std::nullopt;
    leaf = load(previous);
    index = leaf->key_count;
  }
  return key_copy(leaf, index - 1);
}

void Tree::delete_subtree(Node* n, int depth) {
  if (depth > kMaxDepth) corrupt(n, "tree too deep");
  if (is_interior(n)) {
    for (int i = 0; i < n->key_count; ++i) delete_subtree(load(child_at(n, i)), depth + 1);
  } else if (!has_fixed_records(n)) {
    for (int i = 0; i < n->key_count; ++i) {
      if (indirect_at(n, i)) {
        ChainedEditor chained(writable_store(), i32(n, record_offset(n, i)));
        chained.erase();
      }
    }
  }
  remove_node(n);
}

void Tree::clear() {
  struct Reset {
    Tree& t;
    ~Reset() { t.forget_nodes(); }
  } reset{*this};
  if (root_ < 0) return;
  delete_subtree(load(root_), 0);
  root_ = -1;
}

std::int64_t Tree::check_node(Node* n, Node* parent, int depth, std::string& problem, std::optional<std::string>& last_key) {
  const auto report = [&](const std::string& what) {
    if (problem.empty()) problem = "node " + std::to_string(n->id) + ": " + what;
  };
  if (depth > kMaxDepth) {
    report("too deep");
    return 0;
  }
  n->parent = parent;
  if (n->key_count == 0) {
    report("no keys");
    return 0;
  }
  if (is_interior(n)) {
    std::int64_t records = 0;
    for (int i = 0; i < n->key_count; ++i) {
      if (i > 0 && compare_stored(key_type_, key_at(n, i - 1), key_at(n, i)) >= 0) report("keys out of order");
      Node* child = load(child_at(n, i));
      if (compare_stored(key_type_, key_at(n, i), key_at(child, 0)) != 0) report("entry doesn't match its child's first key");
      records += check_node(child, n, depth + 1, problem, last_key);
    }
    return records;
  }
  for (int i = 0; i < n->key_count; ++i) {
    std::string key = key_copy(n, i);
    if (last_key && compare_stored(key_type_, bytes_of(*last_key), bytes_of(key)) >= 0) report("keys out of order");
    last_key = std::move(key);
  }
  const int next = next_id(n);
  if (next >= 0 && prev_id(load(next)) != n->id) report("next leaf doesn't link back");
  if (parent == nullptr && (next >= 0 || prev_id(n) >= 0)) report("a lone leaf has siblings");
  return n->key_count;
}

Result<std::int64_t> Tree::check() {
  struct Reset {
    Tree& t;
    ~Reset() { t.forget_nodes(); }
  } reset{*this};
  if (root_ < 0) return std::int64_t{0};
  try {
    std::string problem;
    std::optional<std::string> last_key;
    const std::int64_t records = check_node(load(root_), nullptr, 0, problem, last_key);
    if (!problem.empty()) return fail(Errc::Parse, problem);
    return records;
  } catch (const WriteFailure& f) {
    return std::unexpected(f.error);
  }
}

}  // namespace geryon::db::detail
