#include "pdb/composite_member.hh"

#include <atomic>
#include <climits>
#include <memory>

namespace geryon::analysis::pdb {

namespace {

using edit::DataType;
using edit::DataTypePtr;
using edit::TypeMaker;
using K = DataType::Kind;
using Component = DataType::Component;

constexpr int kMaxConstructionDepth = 20;
constexpr const char* kPadding = "_padding_";

/// What stops the reconstruction: an editor failure, or Java's RuntimeException.
struct Failure {
  Error error;
};

template <class T>
T must(Result<T> r) {
  if (!r) throw Failure{r.error()};
  return std::move(*r);
}
inline void must(Result<void> r) {
  if (!r) throw Failure{r.error()};
}

[[noreturn]] void assert_failure(const std::string& what = "AssertException") { throw Failure{Error{Errc::Internal, what}}; }

/// allocateTemporaryContainerName: a JVM-wide counter, so names are unique while they live.
std::string temporary_name(const std::string& type) {
  static std::atomic<long> next{0};
  return "_tmp_" + type + std::to_string(next++);
}

/// DataOrganizationImpl.getAlignedOffset.
int aligned_offset(int alignment, int offset) {
  if (alignment <= 1) return offset;
  const int rem = offset % alignment;
  return rem == 0 ? offset : offset + alignment - rem;
}

/// RangeMap: values painted over ranges of non-negative indexes, the default from 0.
class RangeMap {
 public:
  explicit RangeMap(int default_value) { map_[0] = default_value; }
  [[nodiscard]] int value(long long index) const {
    auto it = map_.upper_bound(index);
    if (it == map_.begin()) return 0;
    return std::prev(it)->second;
  }
  void paint(long long start, long long end, int v) {
    if (end != LLONG_MAX) {
      const int orig_end = value(end + 1);
      if (orig_end != v) {
        map_[end + 1] = orig_end;
      } else {
        map_.erase(end + 1);
      }
    }
    for (auto it = map_.lower_bound(start); it != map_.end() && it->first <= end;) it = map_.erase(it);
    if (start == 0) {
      map_[0] = v;
    } else if (value(start) != v) {
      map_[start] = v;
    }
  }

 private:
  std::map<long long, int> map_;
};

struct Context {
  TypeMaker& maker;
  BitOffsets& bit_offsets;
  const std::function<void(const std::string&)>& warn;
};

class Default;

/// CompositeMember.
class Member {
 public:
  virtual ~Member() = default;
  virtual void finalize(int preferred_size, bool packing_disabled) = 0;
  [[nodiscard]] virtual bool is_container() const = 0;
  [[nodiscard]] virtual bool is_union_container() const = 0;
  [[nodiscard]] virtual bool is_structure_container() const = 0;
  [[nodiscard]] virtual bool is_bitfield_member() const = 0;
  [[nodiscard]] virtual bool is_single_bitfield_member() const = 0;
  [[nodiscard]] virtual int offset() const = 0;
  virtual void set_offset(int offset) = 0;
  [[nodiscard]] virtual int length() const = 0;
  [[nodiscard]] virtual Default* parent() const = 0;
  virtual void set_parent(Default* parent) = 0;
  virtual bool add_member(const std::shared_ptr<Default>& member) = 0;
  virtual bool add_to_structure(Default& structure) = 0;
};
using MemberPtr = std::shared_ptr<Member>;

class Group;

/// DefaultCompositeMember.
class Default final : public Member, public std::enable_shared_from_this<Default> {
 public:
  enum class Type { Structure, Union, Member };

  /// The root container.
  Default(Context& cx, bool is_class, DataTypePtr composite) : cx_(&cx), is_class_(is_class), offset_(-1), type_(std::move(composite)) {
    initialize_container();
  }
  /// A member from the PDB.
  Default(Context& cx, const PdbMember& m) : cx_(&cx), name_(m.name), type_name_(m.type ? TypeMaker::name_of(*m.type) : std::string()), offset_(m.offset), comment_(m.comment) {
    if (m.type == nullptr) throw Failure{Error{Errc::NotFound, "Failed to resolve datatype " + type_name_ + " " + name_}};
    type_ = m.type;  // clone(dataTypeManager): the made types are the program's own
    zero_length_array_ = m.zero_length_array;
  }
  /// A copy (DefaultCompositeMember(member)).
  explicit Default(const Default& m)
      : Member(),
        std::enable_shared_from_this<Default>(),
        cx_(m.cx_),
        name_(m.name_),
        type_name_(m.type_name_),
        offset_(m.offset_),
        comment_(m.comment_),
        member_type_(m.member_type_),
        member_length_(m.member_length_),
        type_(m.type_),
        zero_length_array_(m.zero_length_array_),
        offsets_(m.offsets_),
        ranges_(m.ranges_),
        largest_primitive_(cx_->maker.organization().pointer_size),
        unions_(m.unions_) {}
  /// A padding bit-field ahead of one whose bits start later in its storage.
  Default(Context& cx, int offset, const DataTypePtr& base, int bit_size, int bit_offset_within_base) : cx_(&cx), name_(kPadding), offset_(offset) {
    type_ = must(pdb_bitfield(cx.maker, base, bit_size, bit_offset_within_base, cx.bit_offsets));
    member_length_ = cx.maker.length(*base);
  }

  [[nodiscard]] Default* parent() const override { return parent_; }
  void set_parent(Default* p) override { parent_ = p; }
  [[nodiscard]] const DataTypePtr& type() const { return type_; }
  [[nodiscard]] bool is_container() const override { return member_type_ != Type::Member; }
  [[nodiscard]] bool is_union_container() const override { return unions_ != nullptr; }
  [[nodiscard]] bool is_structure_container() const override { return offsets_ != nullptr; }
  [[nodiscard]] bool is_bitfield_member() const override { return cx_->bit_offsets.contains(type_.get()); }
  [[nodiscard]] bool is_single_bitfield_member() const override { return is_bitfield_member() && group_ == nullptr; }
  [[nodiscard]] int offset() const override { return offset_; }
  void set_offset(int o) override { offset_ = o; }
  [[nodiscard]] int length() const override {
    if (type_ != nullptr && type_->kind == K::BitField) return cx_->maker.length(*type_->target);  // getBaseTypeSize
    return type_ != nullptr ? cx_->maker.length(*type_) : member_length_;
  }
  void set_group(Group* g) { group_ = g; }
  [[nodiscard]] const std::string& name() const { return name_; }

  void finalize(int preferred_size, bool packing_disabled) override;
  bool add_member(const std::shared_ptr<Default>& member) override;
  bool add_to_structure(Default& structure) override { return structure.add_structure_member(shared_from_this()); }
  bool add_member(const PdbMember& m) { return add_member(std::make_shared<Default>(*cx_, m)); }

  bool transform_into_structure_container();

 private:
  friend class Group;

  [[nodiscard]] std::string type_name() const { return type_ != nullptr ? TypeMaker::name_of(*type_) : type_name_; }
  [[nodiscard]] int depth() const {
    int d = 0;
    for (const Default* p = parent_; p != nullptr; p = p->parent_) ++d;
    return d;
  }
  [[nodiscard]] std::string outermost_type_name() const { return parent_ != nullptr ? parent_->outermost_type_name() : type_name(); }
  [[nodiscard]] int pdb_bit_offset() const { return cx_->bit_offsets.at(type_.get()); }

  /// The composite's components, and how many (a structure's undefined bytes included).
  [[nodiscard]] int num_components() const { return type_->kind == K::Union ? static_cast<int>(type_->components.size()) : type_->num_components; }
  [[nodiscard]] std::optional<Component> component(int ordinal) const {
    if (type_->kind == K::Union) return type_->components[static_cast<std::size_t>(ordinal)];
    return cx_->maker.component(*type_, ordinal);
  }

  void initialize_container();
  void update_container_name_and_category(const std::string& mnemonic);
  void transform_last_member_into_flex_array(const MemberPtr& last);
  void adjust_size(int preferred_size);
  void align_composite(int preferred_size, bool packing_disabled);
  void set_computed_alignment(DataType& composite);
  void remove_unnecessary_padding(DataType& composite);
  void remove_all_padding(DataType& composite);
  [[nodiscard]] static bool is_padding(const Component& c, bool skip_bitfields) {
    if (skip_bitfields && c.type != nullptr && c.type->kind == K::BitField) return false;
    return c.name && *c.name == kPadding;
  }
  [[nodiscard]] bool good_alignment(const DataType& test, int preferred_size);
  [[nodiscard]] static bool unchanged(const Component& a, const Component& b);
  bool transform_into_union_container();
  [[nodiscard]] std::optional<std::string> member_comment() const;
  [[nodiscard]] int minimum_packed_length() const;
  void insert_minimal_padding(int next_offset, const DataTypePtr& dt);
  [[nodiscard]] DataTypePtr padding_type(int next_offset, int struct_length);
  void insert_minimal_bitfield(int member_offset, const std::string& name, const DataTypePtr& bitfield, const std::optional<std::string>& comment);
  [[nodiscard]] bool related_bitfield(int conflict_offset, const Default& m);
  [[nodiscard]] bool related_bitfield(const MemberPtr& existing, const Default& m);
  [[nodiscard]] std::shared_ptr<Default> padding_bitfield(Group* group, const Default& next);
  bool add_structure_member(std::shared_ptr<Default> member);
  bool add_union_member(const std::shared_ptr<Default>& member);
  void size_changed(const Default& member);
  void member_changed(const std::string& field_name, Default& container);
  void member_name_changed(const std::string& old_name, const std::string& new_name);
  [[nodiscard]] std::optional<int> ordinal_of(const std::string& field_name) const;
  std::vector<MemberPtr> kidnap_elder_siblings();
  MemberPtr self() { return shared_from_this(); }

  Context* cx_;
  Default* parent_ = nullptr;
  bool is_class_ = false;
  std::string name_, type_name_;
  int offset_ = 0;
  std::optional<std::string> comment_;
  Type member_type_ = Type::Member;
  int member_length_ = 0;
  DataTypePtr type_;
  bool zero_length_array_ = false;
  Group* group_ = nullptr;
  std::shared_ptr<std::map<int, MemberPtr>> offsets_;  ///< structureMemberOffsetMap
  std::shared_ptr<RangeMap> ranges_;                   ///< structureMemberRangeMap
  int largest_primitive_ = 0;
  bool has_padding_ = false;
  std::shared_ptr<std::vector<MemberPtr>> unions_;  ///< unionMemberList
};

/// BitFieldGroupCompositeMember: bit-fields sharing their storage.
class Group final : public Member {
 public:
  [[nodiscard]] bool is_bitfield_member() const override { return true; }
  [[nodiscard]] bool is_single_bitfield_member() const override { return false; }
  [[nodiscard]] bool is_container() const override { return false; }
  [[nodiscard]] bool is_structure_container() const override { return false; }
  [[nodiscard]] bool is_union_container() const override { return false; }
  [[nodiscard]] int offset() const override { return list_.empty() ? 0 : list_.front()->offset(); }
  [[nodiscard]] int consumed_bits() const {
    int consumed = 0;
    for (const auto& m : list_) consumed += effective_bits(*m);
    return consumed;
  }
  void set_offset(int o) override {
    for (const auto& m : list_) m->set_offset(o);
  }
  [[nodiscard]] int length() const override { return list_.empty() ? 0 : list_.front()->length(); }
  [[nodiscard]] Default* parent() const override { return list_.empty() ? nullptr : list_.front()->parent(); }
  void set_parent(Default* p) override {
    for (const auto& m : list_) m->set_parent(p);
  }
  bool add_member(const std::shared_ptr<Default>& member) override {
    if (member->type() == nullptr || member->length() <= 0) return false;
    if (list_.empty()) throw Failure{Error{Errc::Internal, "java.util.NoSuchElementException"}};
    std::shared_ptr<Default> first = list_.front();
    list_.erase(list_.begin());
    return first->add_member(member);
  }
  bool add_to_structure(Default& structure) override {
    bool ok = true;
    for (const auto& m : list_) {
      m->set_group(nullptr);
      ok &= m->add_to_structure(structure);
    }
    return ok;
  }
  void finalize(int, bool) override {}
  void add_to_group(const MemberPtr& member) {
    if (!member->is_single_bitfield_member()) throw Failure{Error{Errc::InvalidArgument, "expected single bit-field member"}};
    if (!list_.empty() && (member->offset() != offset() || member->length() != length())) {
      throw Failure{Error{Errc::InvalidArgument, "expected bit-field member with same offset and length"}};
    }
    auto m = std::static_pointer_cast<Default>(member);
    m->set_group(this);
    list_.push_back(std::move(m));
  }
  /// BitFieldDataType.getBitSize: the declared size, no more than the base holds.
  static int effective_bits(const Default& m);

 private:
  std::vector<std::shared_ptr<Default>> list_;
};

int Group::effective_bits(const Default& m) {
  const DataType& bf = *m.type();
  return std::min(bf.bit_size, 8 * m.length());
}

void Default::initialize_container() {
  if (type_ == nullptr || !type_->is_composite()) assert_failure("Root must resolve to a composite type");
  if (type_->kind == K::Structure) {
    member_type_ = Type::Structure;
    offsets_ = std::make_shared<std::map<int, MemberPtr>>();
    ranges_ = std::make_shared<RangeMap>(-1);
    largest_primitive_ = cx_->maker.organization().pointer_size;
    has_padding_ = false;
    unions_ = nullptr;
  } else {
    if (is_class_) assert_failure();
    member_type_ = Type::Union;
    unions_ = std::make_shared<std::vector<MemberPtr>>();
    offsets_ = nullptr;
    ranges_ = nullptr;
  }
  member_length_ = 0;
}

void Default::update_container_name_and_category(const std::string& mnemonic) {
  if (parent_ == nullptr || !is_container()) return;
  const std::string base = parent_->type_name();
  const std::string old_name = name_;
  std::string name = "_" + mnemonic + "_";
  if (parent_->is_union_container()) {
    if (const auto ordinal = parent_->ordinal_of(old_name)) name += std::to_string(*ordinal);
    // else: "Failed to rename anonymous compsite", logged
  } else {
    name += std::to_string(offset_);
  }
  type_->name = base + name;
  // getChildCategoryPath: the parent's category and name.
  std::vector<std::string> category = parent_->type_->category;
  category.push_back(parent_->type_name());
  type_->category = std::move(category);
  name_ = name;
  parent_->member_name_changed(old_name, name_);
}

void Default::transform_last_member_into_flex_array(const MemberPtr& last) {
  auto m = std::dynamic_pointer_cast<Default>(last);
  if (m == nullptr || !m->zero_length_array_) return;
  DataType& s = *type_;
  const DataTypePtr element = m->type_->target;
  must(cx_->maker.delete_component(s, s.num_components - 1));  // the placeholder
  must(cx_->maker.insert_at_offset(s, m->offset_, must(cx_->maker.array(element, 0, 1)), 0, m->name_, m->comment_));
}

void Default::finalize(int preferred_size, bool packing_disabled) {
  if (!is_container()) return;
  if (is_structure_container()) {
    update_container_name_and_category("s");
    MemberPtr last;
    for (const auto& [o, member] : *offsets_) {
      member->finalize(0, packing_disabled);
      last = member;
    }
    transform_last_member_into_flex_array(last);
    adjust_size(preferred_size);
  } else if (is_union_container()) {
    update_container_name_and_category("u");
    for (const auto& member : *unions_) member->finalize(0, packing_disabled);
  }
  align_composite(preferred_size, packing_disabled);
}

void Default::adjust_size(int preferred_size) {
  if (!is_structure_container()) return;
  DataType& s = *type_;
  TypeMaker& maker = cx_->maker;
  if (TypeMaker::not_yet_defined(s) && preferred_size > 0) {
    must(maker.grow(s, preferred_size));
    return;
  }
  if (maker.length(s) < preferred_size) {
    must(maker.grow(s, preferred_size - maker.length(s)));
    return;
  }
  const auto dtc = maker.component_containing(s, preferred_size);
  if (!dtc) return;
  int start = dtc->ordinal;
  if (dtc->offset != preferred_size) ++start;
  for (int i = s.num_components - 1; i >= start; --i) {
    const auto c = maker.component(s, i);
    if (c && c->type != TypeMaker::default_type()) break;
    must(maker.delete_component(s, i));
  }
}

void Default::align_composite(int preferred_size, bool packing_disabled) {
  DataType& composite = *type_;
  TypeMaker& maker = cx_->maker;
  if (is_structure_container()) {
    if (offsets_->empty()) return;
  } else if (unions_->empty()) {
    return;
  }
  if (composite.kind == K::Union && preferred_size > maker.aligned_length(composite)) {
    const DataTypePtr padding = must(maker.array(maker.builtin("ghidra.program.model.data.CharDataType"), preferred_size, -1));
    must(maker.add(composite, padding, -1, std::string(kPadding), std::string()));
  }
  if (packing_disabled) {
    if (composite.kind == K::Structure) remove_all_padding(composite);
    set_computed_alignment(composite);
    return;
  }
  DataTypePtr copy = must(maker.copy(composite));
  int pack = 0;
  maker.set_default_packing(*copy);
  bool align_ok = good_alignment(*copy, preferred_size);
  if (align_ok) {
    maker.set_default_packing(composite);
    if (has_padding_) remove_unnecessary_padding(composite);
  } else if (composite.kind == K::Structure) {
    if (preferred_size > 0 && maker.length(*copy) != preferred_size) {
      maker.set_machine_aligned(*copy);
      align_ok = good_alignment(*copy, preferred_size);
      if (align_ok) {
        maker.set_default_packing(composite);
        maker.set_machine_aligned(composite);
        if (has_padding_) remove_unnecessary_padding(composite);
      } else {
        maker.set_default_aligned(*copy);
      }
    }
    if (!align_ok) {
      remove_all_padding(composite);
      if (!has_padding_) {
        pack = 1;
        must(maker.set_explicit_packing(*copy, pack));
        align_ok = good_alignment(*copy, preferred_size);
        if (align_ok) must(maker.set_explicit_packing(composite, pack));
      }
    }
  }
  if (!align_ok) set_computed_alignment(composite);
  if (!align_ok && !is_class_) {
    const std::string anonymous = parent_ != nullptr ? " anonymous " : "";
    cx_->warn("PDB " + anonymous + (member_type_ == Type::Structure ? "STRUCTURE" : member_type_ == Type::Union ? "UNION" : "MEMBER") +
              " reconstruction failed to align " + composite.path());
  }
}

void Default::set_computed_alignment(DataType& composite) {
  TypeMaker& maker = cx_->maker;
  int alignment = 1;
  for (const Component& c : composite.components) {
    const int a = maker.alignment(*c.type);
    if (c.offset % a != 0) return;
    alignment = std::max(alignment, a);
  }
  if (maker.length(composite) % alignment != 0) return;
  must(maker.set_explicit_min_alignment(composite, alignment));
}

void Default::remove_unnecessary_padding(DataType& composite) {
  if (composite.packing < 0) throw Failure{Error{Errc::InvalidArgument, "composite must have packing enabled"}};
  if (composite.kind != K::Structure) return;
  TypeMaker& maker = cx_->maker;
  const int preferred_length = maker.length(composite);
  // Java walks the components it took at the start, which deletions and inserts keep current:
  // packed, a component's index is its ordinal.
  const std::vector<Component> defined = composite.components;
  int moved = 0;  // padding deleted and not put back
  for (std::size_t i = 0; i < defined.size(); ++i) {
    const Component& dtc = defined[i];
    if (!is_padding(dtc, true)) continue;
    const int ordinal = dtc.ordinal + moved;
    const auto live = [&](int at) { return static_cast<std::size_t>(at) < composite.components.size() ? composite.components[static_cast<std::size_t>(at)].offset : -1; };
    const int next_offset = i + 1 < defined.size() ? live(ordinal + 1) : -1;
    must(maker.delete_component(composite, ordinal));
    const int next_now = i + 1 < defined.size() ? live(ordinal) : -1;
    if (maker.length(composite) != preferred_length || (next_offset > 0 && next_offset != next_now)) {
      must(maker.insert(composite, ordinal, dtc.type, -1, std::string(kPadding), std::nullopt));
    } else {
      --moved;
    }
  }
}

void Default::remove_all_padding(DataType& composite) {
  if (composite.kind != K::Structure) return;
  TypeMaker& maker = cx_->maker;
  const bool do_delete = composite.packing >= 0;
  const std::vector<Component> defined = composite.components;
  for (std::size_t i = defined.size(); i-- > 0;) {
    if (!is_padding(defined[i], false)) continue;
    if (do_delete) {
      must(maker.delete_component(composite, defined[i].ordinal));
    } else {
      must(maker.clear_component(composite, defined[i].ordinal));
    }
  }
}

bool Default::good_alignment(const DataType& test, int preferred_size) {
  bool ok = true;
  const int count = test.kind == K::Union ? static_cast<int>(test.components.size()) : test.num_components;
  if (preferred_size > 0 && count != 0) ok = cx_->maker.length(test) == preferred_size;
  if (ok && is_structure_container()) {
    const std::vector<Component>& non_packed = type_->components;
    std::size_t index = 0;
    for (const Component& dtc : test.components) {
      if (index >= non_packed.size()) throw Failure{Error{Errc::Internal, "java.lang.ArrayIndexOutOfBoundsException"}};
      if (!unchanged(dtc, non_packed[index++])) {
        ok = false;
        break;
      }
    }
  }
  return ok;
}

bool Default::unchanged(const Component& a, const Component& b) {
  const bool a_bits = a.type != nullptr && a.type->kind == K::BitField;
  const bool b_bits = b.type != nullptr && b.type->kind == K::BitField;
  if (b.offset != a.offset || b.length != a.length || a_bits != b_bits) return false;
  if (a_bits && (a.type->bit_offset != b.type->bit_offset || a.type->bit_size != b.type->bit_size)) return false;
  return true;
}

bool Default::transform_into_union_container() {
  if (parent_ == nullptr) assert_failure();
  if (depth() >= kMaxConstructionDepth) return false;  // "exceeded maximum allowed depth", logged
  std::vector<MemberPtr> elders = kidnap_elder_siblings();
  auto copy = std::make_shared<Default>(*this);
  copy->offset_ = 0;
  const std::string temp = temporary_name("union");
  DataTypePtr nested = cx_->maker.union_type(parent_->type_->category, temp);
  must(cx_->maker.add(*nested, type_, -1, name_, copy->member_comment()));
  const std::string old_name = name_;
  name_ = temp;
  type_ = nested;
  zero_length_array_ = false;
  type_name_.clear();
  initialize_container();
  unions_->push_back(copy);
  copy->parent_ = this;
  if (!elders.empty()) {
    if (!copy->transform_into_structure_container()) return false;
    for (const MemberPtr& sibling : elders) {
      sibling->set_offset(sibling->offset() - offset_);
      if (!sibling->add_to_structure(*copy)) return false;
    }
  }
  if (parent_ != nullptr) parent_->member_changed(old_name, *this);
  return true;
}

bool Default::transform_into_structure_container() {
  if (parent_ == nullptr) assert_failure();
  if (depth() >= kMaxConstructionDepth) return false;
  auto copy = std::make_shared<Default>(*this);
  const std::string temp = temporary_name("struct");
  DataTypePtr nested = cx_->maker.structure(parent_->type_->category, temp, 0);
  name_ = temp;
  offset_ = 0;
  type_ = nested;
  zero_length_array_ = false;
  type_name_.clear();
  initialize_container();
  if (parent_ != nullptr) parent_->member_changed(copy->name_, *this);
  return add_structure_member(copy);
}

std::optional<std::string> Default::member_comment() const {
  if (!comment_ && !zero_length_array_) return std::nullopt;
  std::string out = comment_.value_or("");
  if (zero_length_array_) {
    if (!out.empty()) out += "; ";
    out += "warning: zero length array forced to have one element";
  }
  return out;
}

int Default::minimum_packed_length() const {
  if (!is_structure_container()) throw Failure{Error{Errc::Internal, "java.lang.IllegalStateException"}};
  if (offsets_->empty()) return 0;
  const auto& [last_offset, last] = *offsets_->rbegin();
  return last_offset + last->length();
}

void Default::insert_minimal_padding(int next_offset, const DataTypePtr& dt) {
  if (!is_structure_container()) throw Failure{Error{Errc::Internal, "java.lang.IllegalStateException"}};
  TypeMaker& maker = cx_->maker;
  int struct_length = minimum_packed_length();
  if (next_offset <= struct_length) return;
  if (TypeMaker::is_integer(*dt)) largest_primitive_ = std::max(largest_primitive_, maker.length(*dt));
  DataType& s = *type_;
  int fill = next_offset - struct_length;
  while (fill > 0) {
    if (aligned_offset(maker.alignment(*dt), struct_length) == next_offset) return;
    const DataTypePtr padding = padding_type(next_offset, struct_length);
    if (padding == nullptr) return;
    const int at = aligned_offset(maker.alignment(*padding), struct_length);
    must(maker.insert_at_offset(s, at, padding, -1, std::string(kPadding), std::nullopt));
    has_padding_ = true;
    struct_length = maker.length(s);
    fill = next_offset - struct_length;
  }
}

DataTypePtr Default::padding_type(int next_offset, int struct_length) {
  TypeMaker& maker = cx_->maker;
  const auto character = [&] { return maker.builtin("ghidra.program.model.data.CharDataType"); };
  if (largest_primitive_ <= 1) return character();
  for (int size = largest_primitive_; size > 1; --size) {
    const DataTypePtr dt = must(maker.signed_integer(size, true));
    if (aligned_offset(maker.alignment(*dt), struct_length) + size <= next_offset) return dt;
  }
  return character();
}

void Default::insert_minimal_bitfield(int member_offset, const std::string& name, const DataTypePtr& bitfield, const std::optional<std::string>& comment) {
  // insertMinimalStructureBitfield: the storage from the byte the bits start in.
  const int within = cx_->bit_offsets.at(bitfield.get());
  auto r = cx_->maker.insert_bitfield_at(*type_, member_offset + within / 8, bitfield->storage_size, bitfield->bit_offset, bitfield->target, bitfield->bit_size, name, comment);
  if (!r) throw Failure{Error{Errc::Internal, "java.lang.RuntimeException: " + r.error().message}};
}

bool Default::related_bitfield(int conflict_offset, const Default& m) {
  if (!is_container()) assert_failure();
  if (conflict_offset < 0 || !m.is_bitfield_member()) return false;
  auto it = offsets_->find(conflict_offset);
  return related_bitfield(it == offsets_->end() ? nullptr : it->second, m);
}

bool Default::related_bitfield(const MemberPtr& existing, const Default& m) {
  if (!m.is_bitfield_member() || existing == nullptr) return false;
  if (is_union_container() && existing->is_structure_container()) {
    auto structure = std::static_pointer_cast<Default>(existing);
    return structure->related_bitfield(m.offset(), m);
  }
  if (!existing->is_bitfield_member() || existing->offset() != m.offset() || existing->length() != m.length()) return false;
  const int n = num_components();
  const auto last = component(n - 1);
  if (!last) return false;
  if (!(last->type != nullptr && last->type->kind == K::BitField) && last->type != TypeMaker::default_type()) return false;
  int consumed;
  if (auto group = std::dynamic_pointer_cast<Group>(existing)) {
    consumed = group->consumed_bits();
  } else {
    auto d = std::static_pointer_cast<Default>(existing);
    consumed = d->type_->bit_offset + Group::effective_bits(*d);
  }
  int relative = 0;
  const int within = m.pdb_bit_offset();
  if (within >= 0) {
    relative = within - consumed;
    if (relative < 0) return false;  // overlap
  }
  return consumed + relative + Group::effective_bits(m) <= 8 * m.length();
}

std::shared_ptr<Default> Default::padding_bitfield(Group* group, const Default& next) {
  if (!next.is_bitfield_member()) assert_failure();
  const int next_bit = group != nullptr ? group->consumed_bits() : 0;
  const int within = next.pdb_bit_offset();
  if (within > next_bit) return std::make_shared<Default>(*cx_, next.offset_, next.type_->target, within - next_bit, next_bit);
  return nullptr;
}

bool Default::add_structure_member(std::shared_ptr<Default> member) {
  try {
    const int conflict = ranges_->value(member->offset_);
    if (conflict < 0) {
      std::shared_ptr<Default> deferred;
      if (member->is_bitfield_member()) {
        if (auto padding = padding_bitfield(nullptr, *member)) {
          deferred = member;
          member = padding;
        }
        insert_minimal_padding(member->offset_, member->type_->target);
        insert_minimal_bitfield(member->offset_, member->name_, member->type_, member->member_comment());
      } else {
        insert_minimal_padding(member->offset_, member->type_);
        must(cx_->maker.insert_at_offset(*type_, member->offset_, member->type_, member->length(), member->name_, member->member_comment()));
      }
      member->parent_ = this;
      (*offsets_)[member->offset_] = member;
      ranges_->paint(member->offset_, member->offset_ + member->length() - 1, member->offset_);
      if (deferred) return add_structure_member(deferred);
      if (parent_ != nullptr) parent_->size_changed(*this);
      return true;
    }
    MemberPtr conflict_member = offsets_->contains(conflict) ? (*offsets_)[conflict] : nullptr;
    if (related_bitfield(conflict, *member)) {
      std::shared_ptr<Group> group = std::dynamic_pointer_cast<Group>(conflict_member);
      if (group == nullptr) {
        group = std::make_shared<Group>();
        group->add_to_group(conflict_member);
        (*offsets_)[group->offset()] = group;
      }
      std::shared_ptr<Default> deferred;
      if (auto padding = padding_bitfield(group.get(), *member)) {
        deferred = member;
        member = padding;
      }
      group->add_to_group(member);
      insert_minimal_bitfield(member->offset_, member->name_, member->type_, member->member_comment());
      member->parent_ = this;
      if (deferred) return add_structure_member(deferred);
      return true;
    }
    if (conflict_member == nullptr) throw Failure{Error{Errc::Internal, "java.lang.NullPointerException"}};
    member->set_offset(member->offset() - conflict_member->offset());
    return conflict_member->add_member(member);
  } catch (const Failure& f) {
    if (f.error.code == Errc::Unsupported) return false;  // "PDB failed to add bitfield", logged
    throw;
  }
}

bool Default::add_union_member(const std::shared_ptr<Default>& member) {
  TypeMaker& maker = cx_->maker;
  if (member->offset_ == 0) {
    if (!unions_->empty() && member->is_bitfield_member()) {
      const MemberPtr last = unions_->back();
      if (related_bitfield(last, *member)) {
        if (last->is_single_bitfield_member() && !std::static_pointer_cast<Default>(last)->transform_into_structure_container()) return false;
        return last->add_member(member);
      }
    }
    unions_->push_back(member);
    member->parent_ = this;
    must(maker.add(*type_, member->type_, -1, member->name_, member->member_comment()));
    if (parent_ != nullptr) parent_->size_changed(*this);
    if (member->zero_length_array_ && !member->transform_into_structure_container()) return false;
    return true;
  }
  const MemberPtr last = unions_->empty() ? nullptr : unions_->back();
  if (last == nullptr) {
    member->parent_ = this;
    if (!member->transform_into_structure_container()) return false;
    must(maker.add(*type_, member->type_, -1, member->name_, std::nullopt));
    unions_->push_back(member);
    if (parent_ != nullptr) parent_->size_changed(*this);
    return true;
  }
  if (last->is_structure_container() && member->offset_ >= last->offset()) {
    auto structure = std::static_pointer_cast<Default>(last);
    if (structure->related_bitfield(member->offset_ - last->offset(), *member)) {
      member->offset_ -= last->offset();
      return last->add_member(member);
    }
  }
  if (member->offset_ >= last->offset() + last->length()) {
    member->offset_ -= last->offset();
    return last->add_member(member);
  }
  if (auto d = std::dynamic_pointer_cast<Default>(last); d && d->is_union_container() && !d->transform_into_structure_container()) return false;
  return last->add_member(member);
}

void Default::size_changed(const Default& member) {
  if (ranges_ != nullptr) ranges_->paint(member.offset_, member.offset_ + member.length() - 1, member.offset_);
  if (parent_ != nullptr) parent_->size_changed(*this);
}

void Default::member_changed(const std::string& field_name, Default& container) {
  if (!container.is_container()) assert_failure();
  TypeMaker& maker = cx_->maker;
  if (is_union_container()) {
    DataType& u = *type_;
    for (std::size_t i = 0; i < u.components.size(); ++i) {
      if (u.components[i].name && *u.components[i].name == field_name) {
        must(maker.delete_component(u, static_cast<int>(i)));
        must(maker.insert(u, static_cast<int>(i), container.type_, container.length(), container.name_, std::nullopt));
        break;
      }
    }
  } else if (is_structure_container()) {
    DataType& s = *type_;
    must(maker.delete_at_offset(s, container.offset_));
    must(maker.insert_at_offset(s, container.offset_, container.type_, container.length(), std::nullopt, std::nullopt));
    (*offsets_)[container.offset_] = container.shared_from_this();
  }
}

void Default::member_name_changed(const std::string& old_name, const std::string& new_name) {
  if (!is_container()) return;
  for (Component& c : type_->components) {
    if (c.name && *c.name == old_name) {
      c.name = new_name;
      break;
    }
  }
}

std::optional<int> Default::ordinal_of(const std::string& field_name) const {
  if (!is_container()) assert_failure();
  const int n = num_components();
  for (int i = 0; i < n; ++i) {
    const auto c = component(i);
    if (c && c->name && *c->name == field_name) return i;
  }
  return std::nullopt;
}

bool Default::add_member(const std::shared_ptr<Default>& member) {
  if (member->type_ == nullptr || cx_->maker.length(*member->type_) <= 0) return false;  // "Failed to resolve member datatype", debug
  if (!is_container()) {
    if (member->offset_ != 0) {
      if (!transform_into_structure_container()) return false;
    } else if (!transform_into_union_container()) {
      return false;
    }
  }
  if (is_union_container()) return add_union_member(member);
  return add_structure_member(member);
}

std::vector<MemberPtr> Default::kidnap_elder_siblings() {
  std::vector<MemberPtr> list;
  if (parent_ == nullptr || !parent_->is_structure_container()) return list;
  TypeMaker& maker = cx_->maker;
  DataType& parent_struct = *parent_->type_;
  for (const auto& [o, m] : *parent_->offsets_) {
    if (m->offset() >= offset_ && m.get() != this) list.push_back(m);
  }
  bool skip_if_equal = true;
  int truncate = -1;
  const int count = parent_struct.num_components;
  for (int ordinal = 0; ordinal < count; ++ordinal) {
    const auto c = maker.component(parent_struct, ordinal);
    if (!c) continue;
    if (c->offset >= offset_) {
      if (skip_if_equal && c->offset == offset_) {
        skip_if_equal = false;
      } else {
        if (truncate < 0) truncate = c->ordinal;
        parent_->offsets_->erase(c->offset);
      }
    }
  }
  if (truncate >= 0) {
    while (parent_struct.num_components > truncate) must(maker.delete_component(parent_struct, truncate));
  }
  parent_->ranges_->paint(offset_ + length(), parent_->length(), -1);
  return list;
}

}  // namespace

Result<DataTypePtr> pdb_bitfield(TypeMaker& maker, const DataTypePtr& base, int bit_size, int bit_offset_within_base, BitOffsets& bit_offsets) {
  // getMinimalBitOffset, then the checks after BitFieldDataType's own.
  const int minimal = bit_offset_within_base < 0 ? 0 : bit_offset_within_base % 8;
  auto bf = maker.bitfield(base, bit_size, minimal);
  if (!bf) return bf;
  if (bit_size < 1) return fail(Errc::Unsupported, "invalid PDB bit size: " + std::to_string(bit_size));
  if (bit_offset_within_base < -1) return fail(Errc::Unsupported, "invalid PDB bit offset: " + std::to_string(bit_offset_within_base));
  bit_offsets[bf->get()] = bit_offset_within_base;
  return bf;
}

Result<bool> apply_data_type_members(TypeMaker& maker, const DataTypePtr& composite, bool packing_disabled, bool is_class, int preferred_size,
                                     const std::vector<PdbMember>& members, BitOffsets& bit_offsets, const std::function<void(const std::string&)>& warn) {
  Context cx{maker, bit_offsets, warn};
  try {
    auto root = std::make_shared<Default>(cx, is_class, composite);
    for (const PdbMember& m : members) {
      if (m.type == nullptr) {
        warn("Failed to resolve datatype dependency for " + composite->path() + ": " + std::string());
        continue;
      }
      if (!root->add_member(m)) return false;
    }
    root->finalize(preferred_size, packing_disabled);
    return true;
  } catch (const Failure& f) {
    return std::unexpected(f.error);
  }
}

}  // namespace geryon::analysis::pdb
