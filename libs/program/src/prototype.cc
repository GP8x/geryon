#include "geryon/program/prototype.hh"

#include <algorithm>
#include <charconv>
#include <set>

#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/registers.hh"

// A port of Ghidra's parameter assignment (ghidra.program.model.lang: PrototypeModel,
// ParamListStandard and its output variants, ParamEntry, ParameterPieces, and the
// protorules model rules), which decides the dynamic storage of a function's return value
// and parameters from its compiler spec's <prototype>s.

namespace geryon::program {

namespace proto {

/// What the prototype code needs from the program.
struct Env {
  const DataTypeManager* types = nullptr;
  const RegisterModel* registers = nullptr;
  const AddressFactory* factory = nullptr;
  const AddressSpace* stack = nullptr;
  AddressSpace join{.name = "join", .type = SpaceType::Join, .bits = 64, .unique = 10};
  bool big_endian = false;
  bool stack_grows_negative = true;
  bool stack_right_justified = false;  ///< CompilerSpec.isStackRightJustified
  int pointer_size = 4;                ///< the data organization's
};

namespace {

// AssignAction response codes.
enum Response : int {
  kSuccess = 0,
  kFail = 1,
  kNoAssignment = 2,
  kHiddenRetPtrParam = 3,
  kHiddenRetSpecialReg = 4,
  kHiddenRetSpecialRegVoid = 5,
};

enum class StorageClass : int {
  General = 0,
  Float = 1,
  Ptr = 2,
  HiddenRet = 3,
  Vector = 4,
  Class1 = 100,
  Class2 = 101,
  Class3 = 102,
  Class4 = 103,
};

Result<StorageClass> storage_class(const std::string* s) {
  static const std::pair<std::string_view, StorageClass> names[] = {
      {"general", StorageClass::General}, {"float", StorageClass::Float},   {"ptr", StorageClass::Ptr},
      {"hiddenret", StorageClass::HiddenRet}, {"vector", StorageClass::Vector}, {"class1", StorageClass::Class1},
      {"class2", StorageClass::Class2},   {"class3", StorageClass::Class3}, {"class4", StorageClass::Class4}};
  for (const auto& [n, c] : names) {
    if (s != nullptr && *s == n) return c;
  }
  return fail(Errc::Parse, "unknown type class: " + (s != nullptr ? *s : std::string("(none)")));
}

// --- SpecXmlUtils -----------------------------------------------------------------------

std::int64_t decode_long(const std::string* s) {
  if (s == nullptr || s->empty() || *s == "0") return 0;
  std::string_view v = *s;
  bool neg = false;
  if (v.starts_with("-")) {
    neg = true;
    v.remove_prefix(1);
  }
  int base = 10;
  if (v.starts_with("0x")) {
    base = 16;
    v.remove_prefix(2);
  } else if (v.starts_with("0")) {
    base = 8;
    v.remove_prefix(1);
  }
  std::uint64_t out = 0;
  std::from_chars(v.data(), v.data() + v.size(), out, base);
  return neg ? -static_cast<std::int64_t>(out) : static_cast<std::int64_t>(out);
}

int decode_int(const std::string* s) { return static_cast<int>(decode_long(s)); }

bool decode_bool(const std::string* s) {
  if (s == nullptr || s->empty()) return false;
  const char c = (*s)[0];
  return c == 'y' || c == 't' || c == '1';
}

// --- data types -------------------------------------------------------------------------

constexpr std::string_view kVoidClass = "ghidra.program.model.data.VoidDataType";

std::string undefined_class(int n) { return "ghidra.program.model.data.Undefined" + std::to_string(n) + "DataType"; }

/// TypeDef.getBaseDataType for stored typedefs; anything else unchanged.
VarType base_type(const Env& env, const VarType& t) {
  if (t.kind != VarType::Kind::Stored) return t;
  return VarType::stored(env.types->typedef_base(t.id));
}

bool is_void(const Env& env, const VarType& t) {
  if (t.kind == VarType::Kind::Void) return true;
  if (t.kind != VarType::Kind::Stored) return false;
  const DataTypeRecord* r = env.types->find(env.types->typedef_base(t.id));
  return r != nullptr && r->kind == TypeKind::Builtin && r->builtin != nullptr && r->builtin->class_name == kVoidClass;
}

int length(const Env& env, const VarType& t) {
  switch (t.kind) {
    case VarType::Kind::Stored: return env.types->length(t.id);
    case VarType::Kind::Undefined: return t.size;
    case VarType::Kind::Void: return env.types->builtin_metrics(kVoidClass).length;
    case VarType::Kind::Pointer: return t.size > 0 ? t.size : env.pointer_size;
    case VarType::Kind::Placeholder: return 1;
  }
  return 1;
}

int aligned_length(const Env& env, const VarType& t) {
  switch (t.kind) {
    case VarType::Kind::Stored: return env.types->aligned_length(t.id);
    case VarType::Kind::Undefined:
      if (t.aligned != -1) return t.aligned;
      return t.size > 8 ? t.size : env.types->builtin_metrics(undefined_class(t.size)).aligned_length;
    case VarType::Kind::Void: return env.types->builtin_metrics(kVoidClass).aligned_length;
    default: return length(env, t);
  }
}

int alignment(const Env& env, const VarType& t) {
  switch (t.kind) {
    case VarType::Kind::Stored: return env.types->alignment(t.id);
    case VarType::Kind::Undefined: return t.size > 8 ? 1 : env.types->builtin_metrics(undefined_class(t.size)).alignment;
    case VarType::Kind::Void: return env.types->builtin_metrics(kVoidClass).alignment;
    case VarType::Kind::Pointer: return env.types->pointer_alignment(length(env, t));
    case VarType::Kind::Placeholder: return 1;
  }
  return 1;
}

int metatype(const Env& env, const VarType& t) {
  if (t.kind == VarType::Kind::Undefined && t.metatype != -1) return t.metatype;
  switch (t.kind) {
    case VarType::Kind::Stored: return env.types->metatype(t.id);
    case VarType::Kind::Undefined: return t.size > 8 ? kMetaArray : kMetaUnknown;
    case VarType::Kind::Void: return env.types->builtin_metrics(kVoidClass).metatype;
    case VarType::Kind::Pointer: return kMetaPtr;
    case VarType::Kind::Placeholder: return kMetaStruct;
  }
  return kMetaUnknown;
}

bool zero_length(const Env& env, const VarType& t) {
  return (t.kind == VarType::Kind::Stored && env.types->zero_length(t.id)) || (t.kind == VarType::Kind::Undefined && t.zero_length);
}

/// ParamEntry.getBasicTypeClass.
StorageClass basic_class(const Env& env, const VarType& t) {
  const int m = metatype(env, t);
  if (m == kMetaFloat) return StorageClass::Float;
  if (m == kMetaPtr) return StorageClass::Ptr;
  return StorageClass::General;
}

// --- addresses --------------------------------------------------------------------------

bool is_signed_space(const AddressSpace* s) { return s->type == SpaceType::Stack; }

/// AddressSpace.truncateOffset.
std::uint64_t truncate(const AddressSpace* s, std::uint64_t off) {
  if (s->bits >= 64) return off;
  const std::uint64_t mask = (std::uint64_t{1} << s->bits) - 1;
  off &= mask;
  if (is_signed_space(s) && (off >> (s->bits - 1)) != 0) off |= ~mask;
  return off;
}

Address addr(const AddressSpace* s, std::int64_t off) { return {s, truncate(s, static_cast<std::uint64_t>(off))}; }

std::int64_t signed_offset(const Address& a) { return static_cast<std::int64_t>(a.offset); }

int pointer_size_of(const AddressSpace* s) { return s->bits / 8 + (s->bits % 8 != 0 ? 1 : 0); }

// --- ParameterPieces --------------------------------------------------------------------

struct Pieces {
  enum class Addr { Null, None, Valid };  // null, Address.NO_ADDRESS, a real address
  Addr state = Addr::Null;
  Address address;
  std::optional<VarType> type;
  std::optional<std::vector<Varnode>> join;
  bool is_this = false;
  bool hidden_ret = false;
  bool indirect = false;

  void set(Address a) {
    state = Addr::Valid;
    address = a;
  }
  void clear() { state = Addr::Null; }
  [[nodiscard]] bool null() const { return state == Addr::Null; }

  void swap_markup(Pieces& op) {
    std::swap(hidden_ret, op.hidden_ret);
    std::swap(indirect, op.indirect);
    std::swap(is_this, op.is_this);
    std::swap(type, op.type);
    std::swap(join, op.join);
  }
};

struct Proto {
  VarType outtype;
  std::vector<VarType> intypes;
  int first_vararg = -1;
};

// --- ParamEntry -------------------------------------------------------------------------

struct ParamEntry {
  static constexpr int kForceLeftJustify = 1, kReverseStack = 2, kSmallsizeZext = 4, kSmallsizeSext = 8, kIsBigEndian = 16,
                       kSmallsizeInttype = 32, kSmallsizeFloat = 64, kOverlapping = 0x100, kIsGrouped = 512;
  int flags = 0;
  StorageClass type = StorageClass::General;
  std::vector<int> groups;
  const AddressSpace* space = nullptr;
  std::int64_t base = 0;
  int size = -1, minsize = -1, alignment = 0, numslots = 1;
  std::vector<Varnode> join;  ///< empty: not a join entry

  [[nodiscard]] int group() const { return groups.front(); }
  [[nodiscard]] bool exclusion() const { return alignment == 0; }
  [[nodiscard]] bool reverse_stack() const { return (flags & kReverseStack) != 0; }
  [[nodiscard]] bool overlap() const { return (flags & kOverlapping) != 0; }
  [[nodiscard]] bool big_endian() const { return (flags & kIsBigEndian) != 0; }
  [[nodiscard]] bool left_justified() const { return (flags & kIsBigEndian) == 0 || (flags & kForceLeftJustify) != 0; }

  [[nodiscard]] std::optional<std::vector<Varnode>> join_pieces(int sz) const {
    int num = 0, first = 0, replace = 0;
    Varnode vn;
    const int n = static_cast<int>(join.size());
    if (big_endian()) {
      while (sz > 0) {
        if (num >= n) return std::nullopt;
        vn = join[static_cast<std::size_t>(num)];
        if (vn.size > sz) {
          num += 1;
          break;
        }
        sz -= vn.size;
        num += 1;
      }
      replace = num - 1;
    } else {
      while (sz > 0) {
        if (num >= n) return std::nullopt;
        vn = join[static_cast<std::size_t>(n - 1 - num)];
        if (vn.size > sz) {
          num += 1;
          break;
        }
        sz -= vn.size;
        num += 1;
      }
      first = n - num;
      replace = first;
    }
    if (sz == 0 && num == n) return join;
    std::vector<Varnode> res(join.begin() + first, join.begin() + first + num);
    if (sz > 0) res[static_cast<std::size_t>(replace - first)] = Varnode{vn.address, sz};
    return res;
  }

  int addr_by_slot(int slotnum, int sz, int type_align, Pieces& res) const {
    return addr_by_slot(slotnum, sz, type_align, res, !left_justified());
  }

  int addr_by_slot(int slotnum, int sz, int type_align, Pieces& res, bool justify_right) const {
    std::int64_t offset = 0;
    int spaceused = 0;
    res.clear();
    if (sz < minsize) return slotnum;
    if (alignment == 0) {
      if (slotnum != 0) return slotnum;
      if (sz > size) return slotnum;
      offset = base;
      spaceused = size;
      if ((flags & kSmallsizeFloat) != 0 && sz != size) {
        res.set(addr(space, offset));
        res.join = std::vector<Varnode>{{res.address, size}};
        return slotnum;
      }
    } else {
      if (type_align > alignment) {
        const int tmp = (slotnum * alignment) % type_align;
        if (tmp != 0) slotnum += (type_align - tmp) / alignment;
      }
      int slotsused = sz / alignment;
      if (sz % alignment != 0) slotsused += 1;
      if (slotnum + slotsused > numslots) return slotnum;
      spaceused = slotsused * alignment;
      const int index = reverse_stack() ? numslots - slotnum - slotsused : slotnum;
      offset = base + static_cast<std::int64_t>(index) * alignment;
      slotnum += slotsused;
    }
    if (justify_right) offset += spaceused - sz;
    res.set(addr(space, offset));
    if (space->type == SpaceType::Join) res.join = join_pieces(sz);
    return slotnum;
  }

  // Containment checks, comparing offsets unsigned as Java's Long.compareUnsigned does.
  [[nodiscard]] bool contained_by(const AddressSpace* s, std::uint64_t off, int sz) const {
    if (space != s) return false;
    if (static_cast<std::uint64_t>(base) < off) return false;
    const std::uint64_t range_end = off + static_cast<std::uint64_t>(sz) - 1;
    const std::uint64_t this_end = static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(size) - 1;
    return this_end <= range_end;
  }

  [[nodiscard]] bool intersects(const AddressSpace* s, std::uint64_t off, int sz) const {
    const std::uint64_t range_end = off + static_cast<std::uint64_t>(sz) - 1;
    for (const Varnode& vn : join) {
      if (s != vn.address.space) continue;
      const std::uint64_t vn_end = vn.address.offset + static_cast<std::uint64_t>(vn.size) - 1;
      if (off < vn.address.offset && range_end < vn_end) continue;
      if (off > vn.address.offset && range_end > vn_end) continue;
      return true;
    }
    if (space != s) return false;
    const std::uint64_t b = static_cast<std::uint64_t>(base);
    const std::uint64_t this_end = b + static_cast<std::uint64_t>(size) - 1;
    if (off < b && range_end < this_end) return false;
    if (off > b && range_end > this_end) return false;
    return true;
  }

  [[nodiscard]] bool contains(const ParamEntry& other) const {
    if (!other.join.empty()) return false;
    if (join.empty()) return other.contained_by(space, static_cast<std::uint64_t>(base), size);
    return std::ranges::any_of(join, [&](const Varnode& vn) { return other.contained_by(vn.address.space, vn.address.offset, vn.size); });
  }
};

// --- model rules ------------------------------------------------------------------------

}  // namespace

class ParamList;

namespace {

struct DatatypeFilter {
  virtual ~DatatypeFilter() = default;
  [[nodiscard]] virtual bool filter(const Env& env, const VarType& dt) const = 0;
};

struct SizeRestrictedFilter : DatatypeFilter {
  int min_size = 0, max_size = 0;
  std::optional<std::set<int>> sizes;

  SizeRestrictedFilter() = default;
  SizeRestrictedFilter(int min, int max) : min_size(min), max_size(max) {
    if (max_size == 0 && min_size >= 0) max_size = 0x7fffffff;
  }
  [[nodiscard]] bool filter_on_size(const Env& env, const VarType& dt) const {
    if (max_size == 0) return true;
    const int len = length(env, dt);
    if (sizes) return sizes->contains(len);
    return len >= min_size && len <= max_size;
  }
  [[nodiscard]] bool filter(const Env& env, const VarType& dt) const override { return filter_on_size(env, dt); }

  Result<void> restore_attributes(const lang::XmlNode& el) {
    for (const auto& [name, value] : el.attributes) {
      if (name == "minsize") {
        min_size = decode_int(&value);
      } else if (name == "maxsize") {
        max_size = decode_int(&value);
      } else if (name == "sizes") {
        sizes.emplace();
        min_size = 0x7fffffff;
        max_size = 0;
        std::string_view rest = value;
        while (!rest.empty()) {
          const std::size_t cut = rest.find_first_of(" ,");
          const std::string piece(rest.substr(0, cut));
          rest = cut == std::string_view::npos ? std::string_view{} : rest.substr(cut + 1);
          if (piece.empty()) continue;
          const int v = decode_int(&piece);
          if (v <= 0) return fail(Errc::Parse, "bad filter size");
          sizes->insert(v);
          min_size = std::min(min_size, v);
          max_size = std::max(max_size, v);
        }
        if (sizes->empty()) {
          sizes.reset();
          min_size = max_size = 0;
        }
      }
    }
    if (max_size == 0 && min_size >= 0) max_size = 0x7fffffff;
    return {};
  }
};

struct MetaTypeFilter : SizeRestrictedFilter {
  int meta = kMetaUnknown;
  [[nodiscard]] bool filter(const Env& env, const VarType& dt) const override {
    return metatype(env, dt) == meta && filter_on_size(env, dt);
  }
};

/// PrimitiveExtractor: the primitive leaves of a data type, flattened, with their offsets.
class PrimitiveExtractor {
 public:
  struct Primitive {
    VarType dt;
    int offset = 0;
  };
  PrimitiveExtractor(const Env& env, const VarType& dt, bool union_illegal, int offset, int max)
      : env_(env), union_invalid_(union_illegal) {
    if (!extract(dt, max, offset)) valid_ = false;
  }
  [[nodiscard]] bool valid() const { return valid_; }
  [[nodiscard]] bool contains_unknown() const { return unknown_; }
  [[nodiscard]] bool aligned() const { return aligned_; }
  [[nodiscard]] bool contains_holes() const { return extra_space_; }
  [[nodiscard]] std::size_t size() const { return primitives_.size(); }
  [[nodiscard]] const Primitive& get(std::size_t i) const { return primitives_[i]; }
  std::vector<Primitive> primitives_;

 private:
  int check_overlap(std::vector<Primitive>& res, const std::vector<Primitive>& small, std::size_t point, const Primitive& big) const {
    const int end = big.offset + aligned_length(env_, big.dt);
    const bool use_small = metatype(env_, big.dt) == kMetaFloat;
    while (point < small.size()) {
      int cur = small[point].offset;
      if (cur >= end) break;
      cur += aligned_length(env_, small[point].dt);
      if (cur > end) return -1;
      if (use_small) res.push_back(small[point]);
      point += 1;
    }
    if (!use_small) res.push_back(big);
    return static_cast<int>(point);
  }

  bool common_refinement(std::vector<Primitive>& first, const std::vector<Primitive>& second) const {
    std::size_t fp = 0, sp = 0;
    std::vector<Primitive> common;
    while (fp < first.size() && sp < second.size()) {
      const Primitive& fe = first[fp];
      const Primitive& se = second[sp];
      if (fe.offset < se.offset && fe.offset + aligned_length(env_, fe.dt) <= se.offset) {
        common.push_back(fe);
        fp += 1;
        continue;
      }
      if (se.offset < fe.offset && se.offset + aligned_length(env_, se.dt) <= fe.offset) {
        common.push_back(se);
        sp += 1;
        continue;
      }
      if (aligned_length(env_, fe.dt) >= aligned_length(env_, se.dt)) {
        const int r = check_overlap(common, second, sp, fe);
        if (r < 0) return false;
        sp = static_cast<std::size_t>(r);
        fp += 1;
      } else {
        const int r = check_overlap(common, first, fp, se);
        if (r < 0) return false;
        fp = static_cast<std::size_t>(r);
        sp += 1;
      }
    }
    for (; fp < first.size(); ++fp) common.push_back(first[fp]);
    for (; sp < second.size(); ++sp) common.push_back(second[sp]);
    first = std::move(common);
    return true;
  }

  bool handle_union(const DataTypeRecord& u, int max, int offset) {
    if (union_invalid_ || u.components.empty()) return false;
    const TypeComponent& c0 = u.components.front();
    PrimitiveExtractor common(env_, VarType::stored(c0.type), false, offset + c0.offset, max);
    if (!common.valid()) return false;
    for (std::size_t i = 1; i < u.components.size(); ++i) {
      const TypeComponent& c = u.components[i];
      PrimitiveExtractor next(env_, VarType::stored(c.type), false, offset + c.offset, max);
      if (!next.valid()) return false;
      if (!common_refinement(common.primitives_, next.primitives_)) return false;
    }
    if (primitives_.size() + common.primitives_.size() > static_cast<std::size_t>(max)) return false;
    primitives_.insert(primitives_.end(), common.primitives_.begin(), common.primitives_.end());
    return true;
  }

  bool extract(VarType dt, int max, int offset) {
    dt = base_type(env_, dt);
    switch (metatype(env_, dt)) {
      case kMetaUnknown: unknown_ = true; [[fallthrough]];
      case kMetaInt:
      case kMetaUint:
      case kMetaBool:
      case kMetaCode:
      case kMetaFloat:
      case kMetaPtr:
      case kMetaPtrRel:
        if (primitives_.size() >= static_cast<std::size_t>(max)) return false;
        primitives_.push_back({dt, offset});
        return true;
      case kMetaArray: {
        int count = 0;
        VarType element;
        if (dt.kind == VarType::Kind::Undefined) {
          count = dt.size;
          element = VarType::undefined(1);
        } else if (const DataTypeRecord* a = env_.types->find(dt.id); a != nullptr && a->kind == TypeKind::Array) {
          count = a->count;
          element = VarType::stored(a->target);
        }
        for (int i = 0; i < count; ++i) {
          if (!extract(element, max, offset)) return false;
          offset += aligned_length(env_, element);
        }
        return true;
      }
      case kMetaUnion: {
        const DataTypeRecord* u = dt.kind == VarType::Kind::Stored ? env_.types->find(dt.id) : nullptr;
        return u != nullptr && handle_union(*u, max, offset);
      }
      case kMetaStruct: break;
      default: return false;
    }
    const DataTypeRecord* s = dt.kind == VarType::Kind::Stored ? env_.types->find(dt.id) : nullptr;
    if (s == nullptr) return true;  // a placeholder structure has no components
    const bool packed = s->packing >= 0;
    int expected = offset;
    for (const TypeComponent& c : s->components) {
      const VarType comp = VarType::stored(c.type);
      const int cur = c.offset + offset;
      if (!packed) {
        const int align = alignment(env_, comp);
        if (cur % align != 0) aligned_ = false;
        const int rem = expected % align;
        if (rem != 0) expected += align - rem;
        if (expected != cur) extra_space_ = true;
      }
      if (!extract(comp, max, cur)) return false;
      expected = cur + aligned_length(env_, comp);
    }
    return true;
  }

  const Env& env_;
  bool valid_ = true;
  bool aligned_ = true;
  bool unknown_ = false;
  bool extra_space_ = false;
  bool union_invalid_ = false;
};

struct HomogeneousAggregate : SizeRestrictedFilter {
  int meta = kMetaFloat;
  int max_primitives = 4;
  [[nodiscard]] bool filter(const Env& env, const VarType& dt) const override {
    const int m = metatype(env, dt);
    if (m != kMetaArray && m != kMetaStruct) return false;
    PrimitiveExtractor p(env, dt, true, 0, max_primitives);
    if (!p.valid() || p.size() == 0 || p.contains_unknown() || !p.aligned() || p.contains_holes()) return false;
    const VarType& base = p.get(0).dt;
    if (metatype(env, base) != meta) return false;
    for (std::size_t i = 1; i < p.size(); ++i) {
      if (!p.get(i).dt.same(base)) return false;
    }
    return true;
  }
};

Result<std::unique_ptr<DatatypeFilter>> restore_filter(const lang::XmlNode& el) {
  const std::string* nm = el.attr("name");
  const std::string name = nm != nullptr ? *nm : std::string();
  if (name == "any") {
    auto f = std::make_unique<SizeRestrictedFilter>();
    if (auto r = f->restore_attributes(el); !r) return std::unexpected(r.error());
    return f;
  }
  if (name == "homogeneous-float-aggregate") {
    auto f = std::make_unique<HomogeneousAggregate>();
    if (auto r = f->restore_attributes(el); !r) return std::unexpected(r.error());
    if (const std::string* mp = el.attr("maxprimitives"); mp != nullptr && decode_int(mp) > 0) f->max_primitives = decode_int(mp);
    return f;
  }
  static const std::pair<std::string_view, int> metas[] = {
      {"ptr", kMetaPtr},   {"ptrrel", kMetaPtrRel}, {"array", kMetaArray}, {"struct", kMetaStruct}, {"unknown", kMetaUnknown},
      {"uint", kMetaUint}, {"union", kMetaUnion},   {"int", kMetaInt},     {"float", kMetaFloat},   {"bool", kMetaBool},
      {"code", kMetaCode}, {"void", kMetaVoid}};
  for (const auto& [n, m] : metas) {
    if (n == name) {
      auto f = std::make_unique<MetaTypeFilter>();
      f->meta = m;
      if (auto r = f->restore_attributes(el); !r) return std::unexpected(r.error());
      return f;
    }
  }
  return fail(Errc::Parse, "unknown metatype: " + name);
}

struct QualifierFilter {
  virtual ~QualifierFilter() = default;
  [[nodiscard]] virtual bool filter(const Env& env, const Proto& proto, int pos) const = 0;
};

struct VarargsFilter : QualifierFilter {
  int first = std::numeric_limits<int>::min(), last = std::numeric_limits<int>::max();
  [[nodiscard]] bool filter(const Env&, const Proto& proto, int pos) const override {
    if (proto.first_vararg < 0) return false;
    pos -= proto.first_vararg;
    return pos >= first && pos <= last;
  }
};

struct PositionMatchFilter : QualifierFilter {
  int position = -1;
  [[nodiscard]] bool filter(const Env&, const Proto&, int pos) const override { return pos == position; }
};

struct DatatypeMatchFilter : QualifierFilter {
  int position = -1;
  std::unique_ptr<DatatypeFilter> type_filter;
  [[nodiscard]] bool filter(const Env& env, const Proto& proto, int) const override {
    if (position < 0) return type_filter->filter(env, proto.outtype);
    if (position >= static_cast<int>(proto.intypes.size())) return false;
    return type_filter->filter(env, proto.intypes[static_cast<std::size_t>(position)]);
  }
};

struct AndFilter : QualifierFilter {
  std::vector<std::unique_ptr<QualifierFilter>> subs;
  [[nodiscard]] bool filter(const Env& env, const Proto& proto, int pos) const override {
    return std::ranges::all_of(subs, [&](const auto& q) { return q->filter(env, proto, pos); });
  }
};

/// null when `el` is not a qualifier.
Result<std::unique_ptr<QualifierFilter>> restore_qualifier(const lang::XmlNode& el) {
  if (el.name == "varargs") {
    auto f = std::make_unique<VarargsFilter>();
    if (const std::string* s = el.attr("first")) f->first = decode_int(s);
    if (const std::string* s = el.attr("last")) f->last = decode_int(s);
    return f;
  }
  if (el.name == "position") {
    auto f = std::make_unique<PositionMatchFilter>();
    f->position = decode_int(el.attr("index"));
    return f;
  }
  if (el.name == "datatype_at") {
    auto f = std::make_unique<DatatypeMatchFilter>();
    f->position = decode_int(el.attr("index"));
    if (el.children.empty()) return fail(Errc::Parse, "<datatype_at> without a <datatype>");
    auto t = restore_filter(el.children.front());
    if (!t) return std::unexpected(t.error());
    f->type_filter = std::move(*t);
    return f;
  }
  return std::unique_ptr<QualifierFilter>{};
}

struct AssignAction {
  explicit AssignAction(const ParamList& res) : resource(res) {}
  virtual ~AssignAction() = default;
  virtual int assign(const VarType& dt, const Proto& proto, int pos, std::vector<int>& status, Pieces& res) const = 0;
  const ParamList& resource;
};

/// AssignAction.justifyPieces.
void justify_pieces(std::vector<Varnode>& pieces, int offset, bool big_endian, bool consume_most_sig, bool justify_right) {
  const bool add_offset = big_endian ^ consume_most_sig ^ justify_right;
  const std::size_t pos = justify_right ? 0 : pieces.size() - 1;
  Varnode vn = pieces[pos];
  Address a = vn.address;
  if (add_offset) a = addr(a.space, signed_offset(a) + offset);
  pieces[pos] = Varnode{a, vn.size - offset};
}

struct ModelRule {
  std::unique_ptr<DatatypeFilter> filter;
  std::unique_ptr<QualifierFilter> qualifier;
  std::unique_ptr<AssignAction> assign;
  std::vector<std::unique_ptr<AssignAction>> preconditions, sideeffects;

  int assign_address(const Env& env, const VarType& dt, const Proto& proto, int pos, std::vector<int>& status, Pieces& res) const {
    if (!filter->filter(env, dt)) return kFail;
    if (qualifier && !qualifier->filter(env, proto, pos)) return kFail;
    std::vector<int> tmp = status;
    for (const auto& p : preconditions) p->assign(dt, proto, pos, tmp, res);
    const int response = assign->assign(dt, proto, pos, tmp, res);
    if (response != kFail) {
      status = tmp;
      for (const auto& s : sideeffects) s->assign(dt, proto, pos, status, res);
    }
    return response;
  }
};

}  // namespace

// --- ParamListStandard ------------------------------------------------------------------

class ParamList {
 public:
  enum class Kind { Standard, StandardOut, RegisterOut };
  ParamList(const Env& e, Kind k) : env(e), kind(k) {}

  const Env& env;
  Kind kind;
  int numgroup = 0;
  bool thisbeforeret = false;
  bool split_metatype = true;
  std::vector<ParamEntry> entries;
  std::vector<ModelRule> rules;
  const AddressSpace* spacebase = nullptr;

  [[nodiscard]] bool big_endian() const { return entries.empty() ? env.big_endian : entries.front().big_endian(); }

  /// The exclusive single-group entries of one storage class: the registers rules join.
  [[nodiscard]] std::vector<const ParamEntry*> extract_tiles(StorageClass type) const {
    std::vector<const ParamEntry*> out;
    for (const ParamEntry& e : entries) {
      if (e.exclusion() && e.groups.size() == 1 && e.type == type) out.push_back(&e);
    }
    return out;
  }
  [[nodiscard]] const ParamEntry* extract_stack() const {
    for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
      if (!it->exclusion() && it->space->is_stack()) return &*it;
    }
    return nullptr;
  }
  [[nodiscard]] const ParamEntry* first_stack() const {
    for (const ParamEntry& e : entries) {
      if (!e.exclusion() && e.space->is_stack()) return &e;
    }
    return nullptr;
  }

  int assign_address_fallback(StorageClass resource, const VarType& tp, bool match_exact, std::vector<int>& status,
                              Pieces& param) const {
    for (const ParamEntry& e : entries) {
      const int grp = e.group();
      if (status[static_cast<std::size_t>(grp)] < 0) continue;
      if (resource != e.type && (match_exact || e.type != StorageClass::General)) continue;
      status[static_cast<std::size_t>(grp)] =
          e.addr_by_slot(status[static_cast<std::size_t>(grp)], aligned_length(env, tp), alignment(env, tp), param);
      if (param.null()) continue;
      if (e.exclusion()) {
        for (int g : e.groups) status[static_cast<std::size_t>(g)] = -1;
      }
      param.type = tp;
      return kSuccess;
    }
    param.clear();
    return kFail;
  }

  int assign_address(const VarType& dt, const Proto& proto, int pos, std::vector<int>& status, Pieces& res) const {
    if (zero_length(env, dt)) return kNoAssignment;
    if (dt.kind == VarType::Kind::Stored && dt.id == 0) return kNoAssignment;  // DataType.DEFAULT
    if (dt.kind == VarType::Kind::Stored) {
      const DataTypeRecord* r = env.types->find(dt.id);
      if (r != nullptr && r->kind == TypeKind::Typedef && env.types->typedef_base(dt.id) == 0) return kNoAssignment;
    }
    for (const ModelRule& rule : rules) {
      const int code = rule.assign_address(env, dt, proto, pos, status, res);
      if (code != kFail) return code;
    }
    return assign_address_fallback(basic_class(env, dt), dt, false, status, res);
  }

  void assign_map(const Proto& proto, std::vector<Pieces>& res, bool add_auto_params) const {
    std::vector<int> status(static_cast<std::size_t>(numgroup), 0);
    if (kind == Kind::Standard) {
      if (add_auto_params && res.size() == 2) {  // a hidden return pointer the output list asked for
        Pieces& last = res.back();
        const VarType t = last.type.value_or(VarType::stored(0));
        if (last.hidden_ret) {
          assign_address_fallback(StorageClass::HiddenRet, t, false, status, last);
        } else {
          assign_address(t, proto, 0, status, last);
        }
        last.hidden_ret = true;
      }
      for (std::size_t i = 0; i < proto.intypes.size(); ++i) {
        res.emplace_back();
        const int code = assign_address(proto.intypes[i], proto, static_cast<int>(i), status, res.back());
        if (code == kFail || code == kNoAssignment) {
          for (++i; i < proto.intypes.size(); ++i) res.emplace_back();  // the rest stay unassigned
          return;
        }
      }
      return;
    }
    res.emplace_back();
    if (is_void(env, proto.outtype)) {
      res.back().type = proto.outtype;
      return;
    }
    int code = assign_address(proto.outtype, proto, -1, status, res.back());
    if (kind == Kind::RegisterOut) return;
    if (code == kFail) code = kHiddenRetPtrParam;
    if (code == kHiddenRetPtrParam || code == kHiddenRetSpecialReg || code == kHiddenRetSpecialRegVoid) {
      const int sz = spacebase == nullptr ? -1 : pointer_size_of(spacebase);
      const VarType ptr = VarType::pointer(proto.outtype, sz);
      Pieces& store = res.back();
      if (code == kHiddenRetSpecialRegVoid) {
        store.type = VarType::void_type();
      } else {
        store.type = ptr;
        assign_address(ptr, proto, -1, status, store);
      }
      store.indirect = true;
      if (add_auto_params) {
        Pieces hidden;
        hidden.type = ptr;
        hidden.hidden_ret = code == kHiddenRetSpecialReg || code == kHiddenRetSpecialRegVoid;
        res.push_back(std::move(hidden));
      }
    }
  }

  /// getStackParameterOffset.
  [[nodiscard]] int stack_parameter_alignment() const {
    for (const ParamEntry& e : entries) {
      if (e.space->is_stack()) return e.alignment;
    }
    return -1;
  }
  [[nodiscard]] std::optional<std::int64_t> stack_parameter_offset() const {
    for (const ParamEntry& e : entries) {
      if (e.exclusion() || !e.space->is_stack()) continue;
      std::int64_t res = e.base;
      if (e.reverse_stack()) res += e.size;
      return signed_offset(addr(e.space, res));
    }
    return std::nullopt;
  }
};

namespace {

/// ParameterPieces.mergeSequence: joins contiguous pieces, unless the merge makes up a
/// register the language doesn't have.
std::vector<Varnode> merge_sequence(const Env& env, std::vector<Varnode> seq) {
  const bool be = env.big_endian;
  const auto contiguous = [&](const Varnode& hi, const Varnode& lo) {
    if (hi.address.space != lo.address.space) return false;
    const AddressSpace* s = hi.address.space;
    if (be) return truncate(s, hi.address.offset + static_cast<std::uint64_t>(hi.size)) == lo.address.offset;
    return truncate(s, lo.address.offset + static_cast<std::uint64_t>(lo.size)) == hi.address.offset;
  };
  std::size_t i = 1;
  for (; i < seq.size(); ++i) {
    if (contiguous(seq[i - 1], seq[i])) break;
  }
  if (i >= seq.size()) return seq;
  std::vector<Varnode> buffer{seq.front()};
  bool last_informal = false;
  for (i = 1; i < seq.size(); ++i) {
    const Varnode hi = buffer.back();
    const Varnode& lo = seq[i];
    if (contiguous(hi, lo)) {
      const std::uint64_t off = be ? hi.address.offset : lo.address.offset;
      const Varnode merged{Address{hi.address.space, off}, hi.size + lo.size};
      buffer.back() = merged;
      if (!merged.address.space->is_stack()) {
        last_informal = env.registers->at(merged.address.space, merged.address.offset, merged.size) == nullptr;
      }
    } else {
      if (last_informal) break;
      buffer.push_back(lo);
    }
  }
  if (last_informal) return seq;
  return buffer;
}

/// ParameterPieces.assignAddressFromPieces.
void assign_from_pieces(const Env& env, Pieces& res, std::vector<Varnode> pieces, bool most_to_least, bool one_piece_join) {
  if (!most_to_least && pieces.size() > 1) std::ranges::reverse(pieces);
  pieces = merge_sequence(env, std::move(pieces));
  if (pieces.size() == 1 && !one_piece_join) {
    res.set(pieces.front().address);
    return;
  }
  res.join = std::move(pieces);
  res.state = Pieces::Addr::None;
}

const ParamEntry* first_stack_entry(const ParamList& res) { return res.first_stack(); }

struct GotoStack : AssignAction {
  using AssignAction::AssignAction;
  const ParamEntry* stack = nullptr;
  int assign(const VarType& dt, const Proto&, int, std::vector<int>& status, Pieces& res) const override {
    const int grp = stack->group();
    res.type = dt;
    status[static_cast<std::size_t>(grp)] =
        stack->addr_by_slot(status[static_cast<std::size_t>(grp)], length(resource.env, dt), alignment(resource.env, dt), res);
    return kSuccess;
  }
};

struct ConvertToPointer : AssignAction {
  explicit ConvertToPointer(const ParamList& res) : AssignAction(res), space(res.spacebase) {}
  const AddressSpace* space;
  int assign(const VarType& dt, const Proto& proto, int pos, std::vector<int>& status, Pieces& res) const override {
    const VarType ptr = VarType::pointer(dt, space != nullptr ? pointer_size_of(space) : -1);
    const int code = resource.assign_address(ptr, proto, pos, status, res);
    res.indirect = true;
    return code;
  }
};

struct HiddenReturnAssign : AssignAction {
  using AssignAction::AssignAction;
  int code = kHiddenRetSpecialReg;
  int assign(const VarType&, const Proto&, int, std::vector<int>&, Pieces&) const override { return code; }
};

struct ConsumeAs : AssignAction {
  using AssignAction::AssignAction;
  StorageClass type = StorageClass::General;
  int assign(const VarType& dt, const Proto&, int, std::vector<int>& status, Pieces& res) const override {
    return resource.assign_address_fallback(type, dt, true, status, res);
  }
};

struct ConsumeExtra : AssignAction {
  using AssignAction::AssignAction;
  StorageClass type = StorageClass::General;
  bool match_size = true;
  std::vector<const ParamEntry*> tiles;
  int assign(const VarType& dt, const Proto&, int, std::vector<int>& status, Pieces&) const override {
    int left = length(resource.env, dt);
    for (std::size_t i = 0; left > 0 && i < tiles.size(); ++i) {
      const ParamEntry* e = tiles[i];
      if (status[static_cast<std::size_t>(e->group())] != 0) continue;
      status[static_cast<std::size_t>(e->group())] = -1;
      left -= e->size;
      if (!match_size) break;
    }
    return kSuccess;
  }
};

struct ConsumeRemaining : AssignAction {
  using AssignAction::AssignAction;
  StorageClass type = StorageClass::General;
  std::vector<const ParamEntry*> tiles;
  int assign(const VarType&, const Proto&, int, std::vector<int>& status, Pieces&) const override {
    for (const ParamEntry* e : tiles) {
      if (status[static_cast<std::size_t>(e->group())] != 0) continue;
      status[static_cast<std::size_t>(e->group())] = -1;
    }
    return kSuccess;
  }
};

struct ExtraStack : AssignAction {
  using AssignAction::AssignAction;
  const ParamEntry* stack = nullptr;
  int after_bytes = -1;
  StorageClass after_storage = StorageClass::General;
  int assign(const VarType& dt, const Proto&, int, std::vector<int>& status, Pieces& res) const override {
    if (res.state == Pieces::Addr::Valid && res.address.space == stack->space) return kSuccess;  // already on the stack
    const int grp = stack->group();
    if (after_bytes > 0) {
      // As Ghidra does, this indexes the status by entry rather than by group.
      int consumed = 0;
      for (std::size_t i = 0; i < resource.entries.size(); ++i) {
        if (static_cast<int>(i) == grp || resource.entries[i].type != after_storage) continue;
        if (i < status.size() && status[i] != 0) consumed += resource.entries[i].size;
      }
      if (consumed < after_bytes) return kSuccess;
    }
    Pieces unused;
    status[static_cast<std::size_t>(grp)] =
        stack->addr_by_slot(status[static_cast<std::size_t>(grp)], length(resource.env, dt), alignment(resource.env, dt), unused);
    return kSuccess;
  }
};

struct MultiSlotAssign : AssignAction {
  explicit MultiSlotAssign(const ParamList& res)
      : AssignAction(res),
        big_endian(res.big_endian()),
        consume_from_stack(res.kind == ParamList::Kind::Standard),
        consume_most_sig(big_endian),
        justify_right(big_endian) {}
  StorageClass type = StorageClass::General;
  bool big_endian;
  bool consume_from_stack;
  bool consume_most_sig;
  bool enforce_alignment = false;
  bool justify_right;
  bool adjacent_entries = true;
  bool allow_backfill = false;
  std::vector<const ParamEntry*> tiles;
  const ParamEntry* stack = nullptr;

  [[nodiscard]] bool check_fit(std::size_t iter, int align, int consumed, const std::vector<int>& tmp) const {
    const ParamEntry* e = tiles[iter];
    if (tmp[static_cast<std::size_t>(e->group())] != 0) return false;
    if (enforce_alignment && align > e->size && consumed % align != 0) return false;
    // Ghidra's adjacency loop never advances past this tile, so the tile is all it checks.
    return true;
  }

  int assign(const VarType& dt, const Proto&, int, std::vector<int>& status, Pieces& res) const override {
    const Env& env = resource.env;
    std::vector<int> tmp = status;
    std::vector<Varnode> pieces;
    Pieces param;
    int left = length(env, dt);
    int align = alignment(env, dt);
    std::size_t iter = 0;
    int consumed = 0;
    while (iter != tiles.size()) {
      if (check_fit(iter, align, consumed, tmp)) break;
      const ParamEntry* e = tiles[iter];
      if (!allow_backfill) tmp[static_cast<std::size_t>(e->group())] = -1;
      consumed += e->size;
      ++iter;
    }
    while (left > 0 && iter != tiles.size()) {
      const ParamEntry* e = tiles[iter];
      ++iter;
      if (tmp[static_cast<std::size_t>(e->group())] != 0) continue;
      const int trial = e->size;
      e->addr_by_slot(tmp[static_cast<std::size_t>(e->group())], trial, align, param);
      tmp[static_cast<std::size_t>(e->group())] = -1;
      pieces.push_back({param.address, trial});
      left -= trial;
      align = 1;
    }
    bool one_piece_join = false;
    if (left > 0) {
      if (!consume_from_stack) return kFail;
      const int grp = stack->group();
      tmp[static_cast<std::size_t>(grp)] = stack->addr_by_slot(tmp[static_cast<std::size_t>(grp)], left, align, param, justify_right);
      if (param.null()) return kFail;
      pieces.push_back({param.address, left});
    } else if (left < 0) {
      if (type == StorageClass::Float && pieces.size() == 1) {
        one_piece_join = true;
      } else {
        justify_pieces(pieces, -left, big_endian, consume_most_sig, justify_right);
      }
    }
    status = tmp;
    res.type = dt;
    assign_from_pieces(env, res, std::move(pieces), consume_most_sig, one_piece_join);
    return kSuccess;
  }
};

struct MultiMemberAssign : AssignAction {
  MultiMemberAssign(const ParamList& res, bool most_sig) : AssignAction(res), consume_most_sig(most_sig) {}
  StorageClass type = StorageClass::General;
  bool consume_from_stack = false;
  bool consume_most_sig;
  int assign(const VarType& dt, const Proto&, int, std::vector<int>& status, Pieces& res) const override {
    const Env& env = resource.env;
    std::vector<int> tmp = status;
    std::vector<Varnode> pieces;
    Pieces param;
    PrimitiveExtractor p(env, dt, false, 0, 16);
    if (!p.valid() || p.size() == 0 || p.contains_unknown() || !p.aligned() || p.contains_holes()) return kFail;
    for (std::size_t i = 0; i < p.size(); ++i) {
      const VarType& cur = p.get(i).dt;
      if (resource.assign_address_fallback(type, cur, !consume_from_stack, tmp, param) == kFail) return kFail;
      pieces.push_back({param.address, length(env, cur)});
    }
    status = tmp;
    res.type = dt;
    assign_from_pieces(env, res, std::move(pieces), consume_most_sig, false);
    return kSuccess;
  }
};

struct MultiSlotDualAssign : AssignAction {
  explicit MultiSlotDualAssign(const ParamList& res)
      : AssignAction(res), big_endian(res.big_endian()), consume_most_sig(big_endian), justify_right(big_endian) {}
  StorageClass base_type = StorageClass::General, alt_type = StorageClass::Float;
  bool big_endian;
  bool consume_from_stack = false;
  bool consume_most_sig;
  bool justify_right;
  bool fill_alternate = false;
  int tile_size = 0;
  std::vector<const ParamEntry*> base_tiles, alt_tiles;
  const ParamEntry* stack = nullptr;

  static std::size_t first_unused(std::size_t iter, const std::vector<const ParamEntry*>& tiles, const std::vector<int>& status) {
    for (; iter != tiles.size(); ++iter) {
      if (status[static_cast<std::size_t>(tiles[iter]->group())] == 0) return iter;
    }
    return tiles.size();
  }

  int tile_class(const PrimitiveExtractor& p, int off, std::size_t& index) const {
    int res = 1;
    int count = 0;
    const int end = off + tile_size;
    if (index >= p.size()) return -1;
    const PrimitiveExtractor::Primitive& first = p.get(index);
    while (index < p.size()) {
      const PrimitiveExtractor::Primitive& el = p.get(index);
      if (el.offset < off) return -1;
      if (el.offset >= end) break;
      if (el.offset + length(resource.env, el.dt) > end) return -1;
      count += 1;
      index += 1;
      if (basic_class(resource.env, el.dt) != alt_type) res = 0;
    }
    if (count == 0) return -1;
    if (fill_alternate) {
      if (count > 1) res = 0;
      if (length(resource.env, first.dt) != tile_size) res = 0;
    }
    return res;
  }

  int assign(const VarType& dt, const Proto&, int, std::vector<int>& status, Pieces& res) const override {
    const Env& env = resource.env;
    PrimitiveExtractor p(env, dt, false, 0, 1024);
    if (!p.valid() || p.size() == 0 || p.contains_holes()) return kFail;
    Pieces param;
    std::size_t index = 0;
    std::vector<int> tmp = status;
    std::vector<Varnode> pieces;
    const int type_size = length(env, dt);
    const int align = alignment(env, dt);
    int left = type_size;
    std::size_t iter_base = 0, iter_alt = 0;
    while (left > 0) {
      const int cls = tile_class(p, type_size - left, index);
      if (cls < 0) return kFail;
      const ParamEntry* e = nullptr;
      if (cls == 0) {
        iter_base = first_unused(iter_base, base_tiles, tmp);
        if (iter_base == base_tiles.size()) {
          if (!consume_from_stack) return kFail;
          break;
        }
        e = base_tiles[iter_base];
      } else {
        iter_alt = first_unused(iter_alt, alt_tiles, tmp);
        if (iter_alt == alt_tiles.size()) {
          if (!consume_from_stack) return kFail;
          break;
        }
        e = alt_tiles[iter_alt];
      }
      const int trial = e->size;
      e->addr_by_slot(tmp[static_cast<std::size_t>(e->group())], trial, 1, param);
      tmp[static_cast<std::size_t>(e->group())] = -1;
      pieces.push_back({param.address, trial});
      left -= trial;
    }
    if (left > 0) {
      if (!consume_from_stack) return kFail;
      const int grp = stack->group();
      tmp[static_cast<std::size_t>(grp)] = stack->addr_by_slot(tmp[static_cast<std::size_t>(grp)], left, align, param, justify_right);
      if (param.null()) return kFail;
      pieces.push_back({param.address, left});
    }
    if (left < 0) justify_pieces(pieces, -left, big_endian, consume_most_sig, justify_right);
    status = tmp;
    res.type = dt;
    assign_from_pieces(env, res, std::move(pieces), consume_most_sig, false);
    return kSuccess;
  }
};

// --- XML --------------------------------------------------------------------------------

/// AddressXML.restoreXml: a <register name=> or an <addr space= offset= [size=]>, where the
/// join space names its pieces.
struct AddressXml {
  const AddressSpace* space = nullptr;
  std::int64_t offset = 0;
  int size = 0;
  std::vector<Varnode> join;
};

const AddressSpace* cspec_space(const Env& env, std::string_view name) {
  if (name == "stack") return env.stack;
  if (name == "join") return &env.join;
  return env.factory->find(name);
}

Result<AddressXml> restore_address(const Env& env, const lang::XmlNode& el) {
  AddressXml out;
  if (el.name == "register") {
    const std::string* n = el.attr("name");
    if (n == nullptr) return fail(Errc::Parse, "missing pentry register name");
    const Register* r = env.registers->find(*n);
    if (r == nullptr) return fail(Errc::Parse, "unknown pentry register: " + *n);
    out.space = r->space;
    out.offset = static_cast<std::int64_t>(r->offset);
    out.size = r->min_bytes();
    return out;
  }
  const std::string* sp = el.attr("space");
  out.space = sp != nullptr ? cspec_space(env, *sp) : nullptr;
  if (out.space == nullptr) return fail(Errc::Parse, "unknown address space: " + (sp != nullptr ? *sp : std::string()));
  if (out.space->type == SpaceType::Join) {
    for (int pos = 1;; ++pos) {
      const std::string* piece = el.attr("piece" + std::to_string(pos));
      if (piece == nullptr) break;
      const std::size_t colon = piece->find(':');
      if (colon == std::string::npos) {
        const Register* r = env.registers->find(*piece);
        if (r == nullptr) return fail(Errc::Parse, "unknown pentry register: " + *piece);
        out.join.push_back({Address{r->space, r->offset}, r->bit_length / 8});
      } else {
        const std::size_t colon2 = piece->find(':', colon + 1);
        if (colon2 == std::string::npos) return fail(Errc::Parse, "join address piece attribute is malformed");
        const AddressSpace* s = cspec_space(env, piece->substr(0, colon));
        if (s == nullptr) return fail(Errc::Parse, "unknown address space in " + *piece);
        const std::string off = piece->substr(colon + 1, colon2 - colon - 1), sz = piece->substr(colon2 + 1);
        out.join.push_back({addr(s, decode_long(&off)), static_cast<int>(decode_long(&sz))});
      }
      out.size += out.join.back().size;
    }
  } else {
    out.offset = decode_long(el.attr("offset"));
  }
  if (const std::string* s = el.attr("size")) out.size = decode_int(s);
  return out;
}

Result<ParamEntry> restore_entry(const Env& env, const lang::XmlNode& el, const std::vector<ParamEntry>& cur, int group,
                                 bool grouped) {
  ParamEntry e;
  e.groups = {group};
  for (const auto& [name, value] : el.attributes) {
    if (name == "minsize") {
      e.minsize = decode_int(&value);
    } else if (name == "size" || name == "align") {
      e.alignment = decode_int(&value);
    } else if (name == "maxsize") {
      e.size = decode_int(&value);
    } else if (name == "storage" || name == "metatype") {
      auto c = storage_class(&value);
      if (!c) return std::unexpected(c.error());
      e.type = *c;
    } else if (name == "extension") {
      e.flags &= ~(ParamEntry::kSmallsizeZext | ParamEntry::kSmallsizeSext | ParamEntry::kSmallsizeInttype | ParamEntry::kSmallsizeFloat);
      if (value == "sign") {
        e.flags |= ParamEntry::kSmallsizeSext;
      } else if (value == "zero") {
        e.flags |= ParamEntry::kSmallsizeZext;
      } else if (value == "inttype") {
        e.flags |= ParamEntry::kSmallsizeInttype;
      } else if (value == "float") {
        e.flags |= ParamEntry::kSmallsizeFloat;
      } else if (value != "none") {
        return fail(Errc::Parse, "bad extension attribute: " + value);
      }
    } else {
      return fail(Errc::Parse, "unknown paramentry attribute: " + name);
    }
  }
  if (e.minsize < 1 || e.size < e.minsize) return fail(Errc::Parse, "paramentry size not specified properly");
  if (e.alignment == e.size) e.alignment = 0;
  if (el.children.empty()) return fail(Errc::Parse, "<pentry> without an address");
  auto a = restore_address(env, el.children.front());
  if (!a) return std::unexpected(a.error());
  if (a->size != 0 && e.size > a->size) return fail(Errc::Parse, "<pentry> maxsize is bigger than memory range");
  e.space = a->space;
  e.base = a->offset;
  e.join = std::move(a->join);
  if (env.big_endian) e.flags |= ParamEntry::kIsBigEndian;
  if (e.alignment != 0) e.numslots = e.size / e.alignment;
  if (e.space->is_stack() && !env.stack_right_justified && env.big_endian) e.flags |= ParamEntry::kForceLeftJustify;
  if (!env.stack_grows_negative) e.flags |= ParamEntry::kReverseStack;
  if (grouped) e.flags |= ParamEntry::kIsGrouped;

  // resolveJoin: a join's groups are those of the earlier entries holding its pieces.
  if (!e.join.empty()) {
    std::vector<int> groups;
    for (const Varnode& piece : e.join) {
      for (auto it = cur.rbegin(); it != cur.rend(); ++it) {
        if (it->space == piece.address.space && static_cast<std::uint64_t>(it->base) == piece.address.offset && it->size == piece.size) {
          groups.insert(groups.end(), it->groups.begin(), it->groups.end());
          break;
        }
      }
    }
    if (groups.empty()) return fail(Errc::Parse, "<pentry> join must overlap at least one previous entry");
    std::ranges::sort(groups);
    e.groups = std::move(groups);
    e.flags |= ParamEntry::kOverlapping;
    return e;
  }
  // resolveOverlap: an entry containing earlier ones takes over their groups.
  std::vector<int> groups;
  for (const ParamEntry& other : cur) {
    if (!other.intersects(e.space, static_cast<std::uint64_t>(e.base), e.size)) continue;
    if (!e.contains(other)) return fail(Errc::Parse, "illegal overlap of <pentry> in compiler spec");
    if (other.overlap()) continue;
    groups.insert(groups.end(), other.groups.begin(), other.groups.end());
  }
  if (!groups.empty()) {
    std::ranges::sort(groups);
    e.groups = std::move(groups);
    e.flags |= ParamEntry::kOverlapping;
  }
  return e;
}

Result<std::unique_ptr<AssignAction>> restore_action(const ParamList& res, const lang::XmlNode& el) {
  const auto stack_entry = [&](const char* what) -> Result<const ParamEntry*> {
    const ParamEntry* s = first_stack_entry(res);
    if (s == nullptr) return fail(Errc::Parse, std::string("cannot find matching <pentry> for action: ") + what);
    return s;
  };
  if (el.name == "goto_stack") {
    auto a = std::make_unique<GotoStack>(res);
    auto s = stack_entry("goto_stack");
    if (!s) return std::unexpected(s.error());
    a->stack = *s;
    return a;
  }
  if (el.name == "join") {
    auto a = std::make_unique<MultiSlotAssign>(res);
    for (const auto& [name, value] : el.attributes) {
      if (name == "reversejustify") {
        if (decode_bool(&value)) a->justify_right = !a->justify_right;
      } else if (name == "reversesignif") {
        if (decode_bool(&value)) a->consume_most_sig = !a->consume_most_sig;
      } else if (name == "storage") {
        auto c = storage_class(&value);
        if (!c) return std::unexpected(c.error());
        a->type = *c;
      } else if (name == "align") {
        a->enforce_alignment = decode_bool(&value);
      } else if (name == "stackspill") {
        a->consume_from_stack = decode_bool(&value);
      } else if (name == "backfill") {
        a->allow_backfill = decode_bool(&value);
      }
    }
    a->tiles = res.extract_tiles(a->type);
    a->stack = res.extract_stack();
    if (a->tiles.empty()) return fail(Errc::Parse, "could not find matching resources for action: join");
    if (a->consume_from_stack && a->stack == nullptr) return fail(Errc::Parse, "cannot find matching <pentry> for action: join");
    return a;
  }
  if (el.name == "consume") {
    auto a = std::make_unique<ConsumeAs>(res);
    auto c = storage_class(el.attr("storage"));
    if (!c) return std::unexpected(c.error());
    a->type = *c;
    return a;
  }
  if (el.name == "convert_to_ptr") return std::make_unique<ConvertToPointer>(res);
  if (el.name == "hidden_return") {
    auto a = std::make_unique<HiddenReturnAssign>(res);
    if (const std::string* s = el.attr("strategy")) {
      if (*s == "normalparam") {
        a->code = kHiddenRetPtrParam;
      } else if (*s != "special") {
        return fail(Errc::Parse, "bad <hidden_return> strategy: " + *s);
      }
    }
    if (decode_bool(el.attr("voidlock"))) a->code = kHiddenRetSpecialRegVoid;
    return a;
  }
  if (el.name == "join_per_primitive") {
    auto a = std::make_unique<MultiMemberAssign>(res, res.big_endian());
    if (const std::string* s = el.attr("storage")) {
      auto c = storage_class(s);
      if (!c) return std::unexpected(c.error());
      a->type = *c;
    }
    return a;
  }
  if (el.name == "join_dual_class") {
    auto a = std::make_unique<MultiSlotDualAssign>(res);
    for (const auto& [name, value] : el.attributes) {
      if (name == "reversejustify") {
        if (decode_bool(&value)) a->justify_right = !a->justify_right;
      } else if (name == "reversesignif") {
        if (decode_bool(&value)) a->consume_most_sig = !a->consume_most_sig;
      } else if (name == "storage" || name == "a") {
        auto c = storage_class(&value);
        if (!c) return std::unexpected(c.error());
        a->base_type = *c;
      } else if (name == "b") {
        auto c = storage_class(&value);
        if (!c) return std::unexpected(c.error());
        a->alt_type = *c;
      } else if (name == "stackspill") {
        a->consume_from_stack = decode_bool(&value);
      } else if (name == "fillalternate") {
        a->fill_alternate = decode_bool(&value);
      }
    }
    a->base_tiles = res.extract_tiles(a->base_type);
    a->alt_tiles = res.extract_tiles(a->alt_type);
    a->stack = res.extract_stack();
    if (a->base_tiles.empty() || a->alt_tiles.empty()) return fail(Errc::Parse, "could not find matching resources for action: join_dual_class");
    a->tile_size = a->base_tiles.front()->size;
    if (a->tile_size != a->alt_tiles.front()->size) return fail(Errc::Parse, "storage class register sizes do not match for action: join_dual_class");
    if (a->consume_from_stack && a->stack == nullptr) return fail(Errc::Parse, "cannot find matching stack resource for action: join_dual_class");
    return a;
  }
  return fail(Errc::Parse, "unknown model rule action: " + el.name);
}

/// Side effects and preconditions; null when `el` is not one (preconditions only).
Result<std::unique_ptr<AssignAction>> restore_sideeffect(const ParamList& res, const lang::XmlNode& el, bool precondition) {
  if (el.name == "consume_extra") {
    auto a = std::make_unique<ConsumeExtra>(res);
    for (const auto& [name, value] : el.attributes) {
      if (name == "storage") {
        auto c = storage_class(&value);
        if (!c) return std::unexpected(c.error());
        a->type = *c;
      } else if (name == "matchsize") {
        a->match_size = decode_bool(&value);
      }
    }
    a->tiles = res.extract_tiles(a->type);
    if (a->tiles.empty()) return fail(Errc::Parse, "could not find matching resources for action: consume_extra");
    return a;
  }
  if (precondition) return std::unique_ptr<AssignAction>{};
  if (el.name == "extra_stack") {
    auto a = std::make_unique<ExtraStack>(res);
    if (const std::string* s = el.attr("afterbytes")) a->after_bytes = decode_int(s);
    if (const std::string* s = el.attr("afterstorage")) {
      auto c = storage_class(s);
      if (!c) return std::unexpected(c.error());
      a->after_storage = *c;
    }
    a->stack = first_stack_entry(res);
    if (a->stack == nullptr) return fail(Errc::Parse, "cannot find matching <pentry> for action: extra_stack");
    return a;
  }
  if (el.name == "consume_remaining") {
    auto a = std::make_unique<ConsumeRemaining>(res);
    auto c = storage_class(el.attr("storage"));
    if (!c) return std::unexpected(c.error());
    a->type = *c;
    a->tiles = res.extract_tiles(a->type);
    if (a->tiles.empty()) return fail(Errc::Parse, "could not find matching resources for action: consume_remaining");
    return a;
  }
  return fail(Errc::Parse, "unknown model rule sideeffect: " + el.name);
}

Result<ModelRule> restore_rule(const ParamList& res, const lang::XmlNode& el) {
  ModelRule rule;
  std::size_t i = 0;
  const auto& c = el.children;
  if (c.empty()) return fail(Errc::Parse, "empty <rule>");
  auto f = restore_filter(c[i++]);
  if (!f) return std::unexpected(f.error());
  rule.filter = std::move(*f);
  std::vector<std::unique_ptr<QualifierFilter>> qualifiers;
  for (; i < c.size(); ++i) {
    auto q = restore_qualifier(c[i]);
    if (!q) return std::unexpected(q.error());
    if (!*q) break;
    qualifiers.push_back(std::move(*q));
  }
  if (qualifiers.size() == 1) {
    rule.qualifier = std::move(qualifiers.front());
  } else if (qualifiers.size() > 1) {
    auto a = std::make_unique<AndFilter>();
    a->subs = std::move(qualifiers);
    rule.qualifier = std::move(a);
  }
  for (; i < c.size(); ++i) {
    auto p = restore_sideeffect(res, c[i], true);
    if (!p) return std::unexpected(p.error());
    if (!*p) break;
    rule.preconditions.push_back(std::move(*p));
  }
  if (i >= c.size()) return fail(Errc::Parse, "<rule> without an action");
  auto a = restore_action(res, c[i++]);
  if (!a) return std::unexpected(a.error());
  rule.assign = std::move(*a);
  for (; i < c.size(); ++i) {
    auto s = restore_sideeffect(res, c[i], false);
    if (!s) return std::unexpected(s.error());
    rule.sideeffects.push_back(std::move(*s));
  }
  return rule;
}

std::optional<Varnode> read_varnode(const Env& env, const lang::XmlNode& el) {
  auto a = restore_address(env, el);
  if (!a || a->space == nullptr) return std::nullopt;
  return Varnode{Address{a->space, static_cast<std::uint64_t>(a->offset)}, a->size};
}

Result<std::shared_ptr<ParamList>> restore_list(const Env& env, const lang::XmlNode& el, ParamList::Kind kind) {
  auto list = std::make_shared<ParamList>(env, kind);
  int pointermax = 0;
  if (const std::string* s = el.attr("pointermax")) pointermax = decode_int(s);
  if (const std::string* s = el.attr("thisbeforeretpointer")) list->thisbeforeret = decode_bool(s);
  if (const std::string* s = el.attr("separatefloat")) list->split_metatype = decode_bool(s);
  const auto add_entry = [&](const lang::XmlNode& node, int group, bool grouped) -> Result<void> {
    auto e = restore_entry(env, node, list->entries, group, grouped);
    if (!e) return std::unexpected(e.error());
    if (e->space->is_stack()) list->spacebase = e->space;
    list->numgroup = std::max(list->numgroup, e->groups.back() + 1);
    list->entries.push_back(std::move(*e));
    return {};
  };
  std::size_t i = 0;
  for (; i < el.children.size(); ++i) {
    const lang::XmlNode& c = el.children[i];
    if (c.name == "pentry") {
      if (auto r = add_entry(c, list->numgroup, false); !r) return std::unexpected(r.error());
    } else if (c.name == "group") {
      const int base = list->numgroup;
      for (const lang::XmlNode& g : c.children) {
        if (auto r = add_entry(g, base, true); !r) return std::unexpected(r.error());
        if (list->entries.back().space->type == SpaceType::Join) return fail(Errc::Parse, "<pentry> in the join space not allowed in <group> tag");
      }
    } else if (c.name == "rule") {
      break;
    }
  }
  for (; i < el.children.size(); ++i) {
    if (el.children[i].name != "rule") return fail(Errc::Parse, "<pentry> and <group> elements must come before any <modelrule>");
    auto r = restore_rule(*list, el.children[i]);
    if (!r) return std::unexpected(r.error());
    list->rules.push_back(std::move(*r));
  }
  if (pointermax > 0) {  // types too big for registers go by reference
    ModelRule rule;
    rule.filter = std::make_unique<SizeRestrictedFilter>(pointermax + 1, 0);
    rule.assign = std::make_unique<ConvertToPointer>(*list);
    list->rules.push_back(std::move(rule));
  }
  return list;
}

/// VariableStorage's checks on a new storage: false where Ghidra would refuse it.
bool valid_storage(const Env& env, const std::vector<Varnode>& vns) {
  if (vns.empty()) return false;
  if (std::ranges::any_of(vns, [](const Varnode& v) { return v.address.space == nullptr; })) return false;
  for (std::size_t i = 0; i < vns.size(); ++i) {
    const Varnode& v = vns[i];
    if (v.size <= 0) return false;
    const AddressSpace* s = v.address.space;
    const bool special = s->name == "HASH" || s->type == SpaceType::Unique || s->type == SpaceType::Constant;
    if (special) {
      if (vns.size() != 1) return false;
    } else if (env.factory->find(s->name) != s && s != env.stack) {
      return false;  // not one of the program's spaces (join)
    }
    bool is_register = false;
    if (!s->is_stack()) {
      is_register = env.registers->at(s, v.address.offset, v.size) != nullptr;
    } else {
      const std::int64_t off = signed_offset(v.address);
      if (off < 0 && -off < v.size) return false;  // spans the frame's zero offset
    }
    if (env.big_endian ? i + 1 < vns.size() && !is_register : i > 0 && !is_register) return false;
  }
  return true;
}

/// ParameterPieces.getVariableStorage.
VariableStorage storage_of(const Env& env, const Pieces& p) {
  const VarType type = p.type.value_or(VarType::stored(0));
  VariableStorage s;
  if (is_void(env, type)) {
    s.kind = VariableStorage::Kind::Void;
    s.forced_indirect = p.indirect;
    return s;
  }
  const int sz = length(env, type);
  if (sz == 0) return s;  // UNASSIGNED
  // DynamicVariableStorage, or (where VariableStorage refuses the varnodes) Ghidra's
  // fallback: unassigned, keeping only an auto this.
  const auto dynamic = [&](std::vector<Varnode> vns, VariableStorage::Auto a, bool indirect) {
    VariableStorage d;
    if (!valid_storage(env, vns)) {
      d.auto_param = a == VariableStorage::Auto::This ? a : VariableStorage::Auto::None;
      d.forced_indirect = a == VariableStorage::Auto::This ? false : p.indirect;
      return d;
    }
    d.kind = VariableStorage::Kind::Varnodes;
    d.varnodes = std::move(vns);
    d.auto_param = a;
    d.forced_indirect = indirect;
    return d;
  };
  if (p.is_this) {
    if (p.state == Pieces::Addr::Valid) return dynamic({{p.address, sz}}, VariableStorage::Auto::This, false);
    VariableStorage u;
    u.auto_param = VariableStorage::Auto::This;
    return u;
  }
  if (p.state != Pieces::Addr::Valid && !p.join) {
    VariableStorage u;
    u.forced_indirect = p.indirect;
    return u;
  }
  if (p.join) return dynamic(*p.join, VariableStorage::Auto::None, p.indirect);
  if (p.hidden_ret) return dynamic({{p.address, sz}}, VariableStorage::Auto::ReturnStoragePtr, false);
  return dynamic({{p.address, sz}}, VariableStorage::Auto::None, p.indirect);
}

}  // namespace

}  // namespace proto

// --- PrototypeModel ---------------------------------------------------------------------

int PrototypeModel::stack_parameter_alignment() const { return input_ ? input_->stack_parameter_alignment() : -1; }

std::optional<std::int64_t> PrototypeModel::stack_parameter_offset() const {
  return input_ ? input_->stack_parameter_offset() : std::nullopt;
}

VariableStorage PrototypeModel::return_location(int size) const {
  const VarType types[] = {VarType::undefined(size)};
  std::vector<VariableStorage> out = storage_locations(types, false);
  return out.empty() ? VariableStorage{} : std::move(out.front());
}

VariableStorage PrototypeModel::arg_location(int index, int size) const {
  // The return is void, so nothing hidden takes a slot.
  std::vector<VarType> types{VarType::void_type()};
  types.resize(static_cast<std::size_t>(index) + 2, VarType::undefined(size));
  std::vector<VariableStorage> out = storage_locations(types, false);
  if (has_this_ && static_cast<std::size_t>(index) + 2 < out.size()) return std::move(out[static_cast<std::size_t>(index) + 1]);
  return static_cast<std::size_t>(index) + 1 < out.size() ? std::move(out[static_cast<std::size_t>(index) + 1]) : VariableStorage{};
}

std::vector<VariableStorage> PrototypeModel::storage_locations(std::span<const VarType> types, bool varargs, bool auto_params) const {
  using namespace proto;
  Proto p;
  p.outtype = types.empty() ? VarType::void_type() : types.front();
  const bool inject_this = auto_params && has_this_;
  if (inject_this) p.intypes.push_back(VarType::pointer_to_nothing());  // the injected this
  for (std::size_t i = 1; i < types.size(); ++i) p.intypes.push_back(types[i]);
  if (varargs) p.first_vararg = static_cast<int>(p.intypes.size());
  std::vector<Pieces> res;
  if (output_ && input_) {
    output_->assign_map(p, res, auto_params);
    input_->assign_map(p, res, auto_params);
  }
  if (inject_this && res.size() > 1) {
    std::size_t this_index = 1;
    if (res[1].hidden_ret && res.size() > 2) {
      if (input_->thisbeforeret) {
        res[1].swap_markup(res[2]);
      } else {
        this_index = 2;
      }
    }
    res[this_index].is_this = true;
  }
  std::vector<VariableStorage> out;
  out.reserve(res.size());
  for (const Pieces& piece : res) out.push_back(storage_of(*env_, piece));
  return out;
}

// --- CallingConventions -----------------------------------------------------------------

CallingConventions::CallingConventions() = default;
CallingConventions::~CallingConventions() = default;
CallingConventions::CallingConventions(CallingConventions&&) noexcept = default;
CallingConventions& CallingConventions::operator=(CallingConventions&&) noexcept = default;

Result<CallingConventions> CallingConventions::load(const Program& program, const DataTypeManager& types) {
  // installPrototypeExtensions: after the spec's, which they can't replace.
  lang::CompilerSpecInfo spec = program.compiler_spec();
  const auto named = [](const lang::XmlNode& el) -> const std::string* {
    return el.name == "default_proto" && !el.children.empty() ? el.children.front().attr("name") : el.attr("name");
  };
  for (lang::XmlNode& extension : program.compiler_spec_extensions()) {
    if (extension.name != "prototype" && extension.name != "resolveprototype") continue;
    const std::string* name = extension.attr("name");
    if (name == nullptr || std::ranges::any_of(spec.prototypes, [&](const lang::XmlNode& el) { const std::string* n = named(el); return n != nullptr && *n == *name; })) continue;
    spec.prototypes.push_back(std::move(extension));
  }
  return load(spec, program.registers(), program.addresses(), program.big_endian(), &types);
}

Result<CallingConventions> CallingConventions::load(const lang::CompilerSpecInfo& spec, const RegisterModel& registers,
                                                    const AddressFactory& factory, bool big_endian,
                                                    const DataTypeManager* types) {
  using namespace proto;
  CallingConventions c;
  c.env_ = std::make_unique<Env>();
  Env& env = *c.env_;
  env.types = types;
  env.registers = &registers;
  env.factory = &factory;
  env.stack = factory.stack_space();
  env.big_endian = big_endian;
  env.stack_grows_negative = spec.stack_grows_negative;
  env.stack_right_justified = env.big_endian != spec.stack_reverse_justify;
  env.pointer_size = types != nullptr ? types->organization().pointer_size : 0;

  const auto parse_model = [&](const lang::XmlNode& el) -> Result<std::unique_ptr<PrototypeModel>> {
    auto m = std::make_unique<PrototypeModel>();
    m->env_ = &env;
    const std::string* name = el.attr("name");
    if (name == nullptr) return fail(Errc::Parse, "<prototype> without a name");
    m->name_ = *name;
    if (const std::string* ep = el.attr("extrapop"); ep != nullptr && *ep != "unknown") m->extrapop_ = decode_int(ep);
    m->stackshift_ = decode_int(el.attr("stackshift"));
    const std::string* has_this = el.attr("hasthis");
    m->has_this_ = has_this != nullptr ? decode_bool(has_this) : m->name_ == "__thiscall";
    const std::string* strategy = el.attr("strategy");
    ParamList::Kind out_kind = ParamList::Kind::StandardOut;
    if (strategy != nullptr && *strategy == "register") {
      out_kind = ParamList::Kind::RegisterOut;
    } else if (strategy != nullptr && *strategy != "standard") {
      return fail(Errc::Parse, "unknown assign strategy: " + *strategy);
    }
    for (const lang::XmlNode& sub : el.children) {
      if (sub.name == "input") {
        auto l = restore_list(env, sub, ParamList::Kind::Standard);
        if (!l) return std::unexpected(l.error());
        m->input_ = std::move(*l);
      } else if (sub.name == "output") {
        auto l = restore_list(env, sub, out_kind);
        if (!l) return std::unexpected(l.error());
        m->output_ = std::move(*l);
      } else if (sub.name == "killedbycall") {
        for (const lang::XmlNode& v : sub.children) {
          if (auto varnode = read_varnode(env, v)) m->killed_.push_back(*varnode);
        }
      }
    }
    return m;
  };

  std::vector<std::unique_ptr<PrototypeModel>> list;
  std::string default_name;
  bool seen_default = false, seen_thiscall = false;
  const auto alias = [&](const std::string& name, const std::string& parent) -> Result<void> {
    const PrototypeModel* p = nullptr;
    for (const auto& m : list) {
      if (m->name_ == parent) {
        p = m.get();
        break;
      }
    }
    if (p == nullptr) return fail(Errc::Parse, "parent for model alias does not exist: " + parent);
    if (p->merged_ || p->alias_) return fail(Errc::Parse, "cannot make alias of " + parent);
    auto m = std::make_unique<PrototypeModel>(*p);
    m->name_ = name;
    m->alias_ = true;
    m->has_this_ = p->has_this_ || name == "__thiscall";
    list.push_back(std::move(m));
    return {};
  };
  for (const lang::XmlNode& el : spec.prototypes) {
    if (el.name == "default_proto" || el.name == "prototype") {
      const lang::XmlNode* node = &el;
      if (el.name == "default_proto") {
        if (el.children.empty()) return fail(Errc::Parse, "empty <default_proto>");
        node = &el.children.front();
      }
      auto m = parse_model(*node);
      if (!m) return std::unexpected(m.error());
      if (el.name == "default_proto" && !seen_default) {
        default_name = (*m)->name_;
        seen_default = true;
      } else if (el.name == "prototype" && default_name.empty()) {
        default_name = (*m)->name_;
      }
      if ((*m)->name_ == "__thiscall") seen_thiscall = true;
      list.push_back(std::move(*m));
    } else if (el.name == "modelalias") {
      const std::string* n = el.attr("name");
      const std::string* p = el.attr("parent");
      if (n == nullptr || p == nullptr) return fail(Errc::Parse, "<modelalias> needs a name and a parent");
      if (auto r = alias(*n, *p); !r) return std::unexpected(r.error());
      if (*n == "__thiscall") seen_thiscall = true;
    } else if (el.name == "resolveprototype") {
      auto m = std::make_unique<PrototypeModel>();
      m->env_ = &env;
      if (const std::string* n = el.attr("name")) m->name_ = *n;
      m->merged_ = true;
      list.push_back(std::move(m));
    }
  }
  if (default_name.empty()) return fail(Errc::Parse, "the compiler spec provides no default prototype");
  if (!seen_thiscall) {
    if (auto r = alias("__thiscall", default_name); !r) return std::unexpected(r.error());
  }
  for (auto& m : list) {
    if (m->merged_) continue;
    if (!c.by_name_.emplace(m->name_, m.get()).second) return fail(Errc::Parse, "multiple prototype models with the name: " + m->name_);
  }
  c.models_ = std::move(list);
  c.default_ = c.find(default_name);
  if (c.default_ == nullptr) return fail(Errc::Parse, "could not find default model " + default_name);
  return c;
}

std::vector<std::string> CallingConventions::names() const {
  std::vector<std::string> out;
  for (const auto& model : models_) out.push_back(model->name());
  return out;
}

const PrototypeModel* CallingConventions::find(std::string_view name) const {
  if (name == "unknown") return nullptr;
  if (name == "default") return default_;
  auto it = by_name_.find(name);
  return it == by_name_.end() ? nullptr : it->second;
}

}  // namespace geryon::program
