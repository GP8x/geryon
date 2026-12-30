#pragma once

// What Auto Create Structure and the evidence view share: Ghidra 12.2's
// MetaDataType, NoisyStructureBuilder and FillOutStructureHelper's walk over the p-code a pointer
// flows through. Internal to geryon::edit.

#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <string_view>
#include <vector>

#include "geryon/compat/compat.hh"
#include "geryon/decomp/high.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/types.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"

namespace geryon::edit::trace {

using decomp::HighOp;
using decomp::HighTree;
using decomp::HighVarnode;

// PcodeOp's opcodes (the decompiler's OpCode).
inline constexpr int kCopy = 1, kLoad = 2, kStore = 3, kCall = 7, kCallind = 8, kIntAdd = 19, kIntSub = 20, kMultiequal = 60, kCast = 64, kPtradd = 65,
              kPtrsub = 66, kSegmentop = 67;

/// MetaDataType, in its order of how specific each is.
enum class Meta { Void, Unknown, Int, Uint, Bool, Code, Float, Ptr, Array, Struct };

inline std::string_view simple_class(std::string_view java) {
  const auto dot = java.rfind('.');
  return dot == std::string_view::npos ? java : java.substr(dot + 1);
}

/// What Java's instanceof checks see of a data type.
struct Info {
  Meta meta = Meta::Struct;
  bool is_void = false;
  bool undefined = false;  ///< Undefined (undefined1 … undefined8), not DefaultDataType
  bool pointer = false;    ///< Pointer itself, not a typedef of one
  std::optional<TypeSpec> pointee;
  bool array = false;
  std::optional<TypeSpec> element;
  std::optional<TypeSpec> typedef_base;  ///< TypeDef.getBaseDataType
  std::int64_t stored = 0;               ///< the stored type it is, 0 for none
  bool structure = false;                ///< Structure (not a union)
  int defined = 0;                       ///< getNumDefinedComponents
};

class Types {
 public:
  explicit Types(Editor& ed) : ed_(ed) {}

  Info info(const TypeSpec& t) {
    Info out;
    switch (t.kind) {
      case TypeSpec::Kind::Pointer:
        out.meta = Meta::Ptr;
        out.pointer = true;
        if (t.target != nullptr) out.pointee = *t.target;
        return out;
      case TypeSpec::Kind::Array:
        out.meta = Meta::Array;
        out.array = true;
        if (t.target != nullptr) out.element = *t.target;
        return out;
      case TypeSpec::Kind::Builtin:
        if (t.builtin != nullptr) builtin(*t.builtin, out);
        return out;
      case TypeSpec::Kind::Defined: return out;
      case TypeSpec::Kind::Stored: break;
    }
    out.stored = t.id;
    if (t.id == 0) {
      out.meta = Meta::Unknown;  // DefaultDataType
      return out;
    }
    const program::DataTypeRecord* r = ed_.types().find(t.id);
    if (r == nullptr) return out;
    switch (program::type_kind(t.id)) {
      case program::TypeKind::Typedef: {
        out.typedef_base = TypeSpec::stored(ed_.types().typedef_base(t.id));
        out.meta = info(*out.typedef_base).meta;
        return out;
      }
      case program::TypeKind::Pointer:
        out.meta = Meta::Ptr;
        out.pointer = true;
        if (r->target >= 0) out.pointee = TypeSpec::stored(r->target);
        return out;
      case program::TypeKind::Array:
        out.meta = Meta::Array;
        out.array = true;
        out.element = TypeSpec::stored(std::max<std::int64_t>(r->target, 0));
        return out;
      case program::TypeKind::Composite:
        out.meta = Meta::Struct;
        out.structure = !r->is_union;
        out.defined = static_cast<int>(r->components.size());
        return out;
      case program::TypeKind::FunctionDef: out.meta = Meta::Code; return out;
      case program::TypeKind::Enum: out.meta = Meta::Uint; return out;
      case program::TypeKind::Builtin:
        if (r->builtin != nullptr) builtin(*r->builtin, out);
        return out;
      default: return out;
    }
  }

  /// MetaDataType.getMeta of a built-in, by its class.
  void builtin(const compat::BuiltinType& b, Info& out) {
    const std::string_view cls = simple_class(b.class_name);
    if (b.kind == "pointer") {
      out.meta = Meta::Ptr;
      out.pointer = true;
      return;
    }
    if (b.kind == "typedef" && !b.base.empty()) {
      if (auto base = ed_.parse_type(b.base)) {
        out.typedef_base = *base;
        out.meta = info(*base).meta;
      }
      return;
    }
    if (cls == "VoidDataType") {
      out.is_void = true;
      out.meta = Meta::Struct;  // getMeta: none of the others
      return;
    }
    if (cls == "DefaultDataType") {
      out.meta = Meta::Unknown;
      return;
    }
    if (cls.starts_with("Undefined") && cls.ends_with("DataType")) {
      out.undefined = true;
      out.meta = Meta::Unknown;
      return;
    }
    if (cls == "BooleanDataType") {
      out.meta = Meta::Bool;
      return;
    }
    if (cls == "CharDataType") {  // AbstractIntegerDataType, signed as the organization says
      out.meta = ed_.types().organization().signed_char ? Meta::Int : Meta::Uint;
      return;
    }
    if (b.is_signed >= 0 && cls.find("Leb128") == std::string_view::npos) {
      out.meta = b.is_signed == 1 ? Meta::Int : Meta::Uint;
      return;
    }
    if (cls == "FloatDataType" || cls == "DoubleDataType" || cls == "LongDoubleDataType" || (cls.starts_with("Float") && cls.ends_with("DataType"))) {
      out.meta = Meta::Float;
      return;
    }
    if (b.array_string >= 0) {
      out.meta = Meta::Int;  // ArrayStringable
      return;
    }
    if (!b.string_layout.empty()) {
      out.meta = Meta::Array;  // AbstractStringDataType
      return;
    }
    out.meta = Meta::Struct;
  }

  /// MetaDataType.getMostSpecificDataType: whether `b` is the one (else `a`).
  bool b_more_specific(std::optional<TypeSpec> a, std::optional<TypeSpec> b) {
    const bool had_a = a.has_value();
    for (int guard = 0; guard < 64; ++guard) {
      if (!a) return true;   // bCopy
      if (!b) return false;  // aCopy
      const Info ai = info(*a), bi = info(*b);
      if (ai.meta < bi.meta) return true;
      if (ai.meta > bi.meta) return false;
      if (ai.meta == Meta::Ptr) {
        const Info pa = ai.typedef_base ? info(*ai.typedef_base) : ai;
        const Info pb = bi.typedef_base ? info(*bi.typedef_base) : bi;
        a = pa.pointee;
        b = pb.pointee;
      } else if (ai.meta == Meta::Array) {
        const Info pa = ai.typedef_base ? info(*ai.typedef_base) : ai;
        const Info pb = bi.typedef_base ? info(*bi.typedef_base) : bi;
        if (!pa.array || !pb.array) break;
        a = pa.element;
        b = pb.element;
      } else {
        break;
      }
    }
    (void)had_a;
    return false;
  }
  std::optional<TypeSpec> most_specific(const std::optional<TypeSpec>& a, const std::optional<TypeSpec>& b) {
    return b_more_specific(a, b) ? b : a;
  }

  int length(const TypeSpec& t) {
    const Info i = info(t);
    if (i.is_void) return 0;
    if (t.kind == TypeSpec::Kind::Stored && t.id == 0) return 1;
    return std::max(0, ed_.type_length(t));
  }

  Editor& ed() { return ed_; }

 private:
  Editor& ed_;
};

/// NoisyStructureBuilder.
class Builder {
 public:
  explicit Builder(Types& types) : types_(types) {}

  [[nodiscard]] std::int64_t size() const { return size_; }
  [[nodiscard]] const std::map<std::int64_t, TypeSpec>& map() const { return map_; }

  void set_minimum_size(std::int64_t n) {
    if (n > size_) size_ = n;
  }

  void populate_original(std::int64_t structure) {
    structure_ = structure;
    const program::DataTypeRecord* r = types_.ed().types().find(structure);
    if (r == nullptr) return;
    for (const program::TypeComponent& c : r->components) map_[c.offset] = TypeSpec::stored(c.type);
    size_ = types_.ed().types().length(structure);
  }

  void add_data_type(std::int64_t offset, std::optional<TypeSpec> dt) {
    if (!dt || types_.info(*dt).is_void) {
      compute_max(offset, 1);
      return;
    }
    const Info di = types_.info(*dt);
    if (di.pointer && di.pointee && structure_ != 0 && types_.info(*di.pointee).stored == structure_ && di.pointee->kind == TypeSpec::Kind::Stored) {
      // A pointer to the structure while it isn't complete: getPointer(DEFAULT, its length), the
      // length given (so named "undefined *32").
      dt = TypeSpec::pointer(TypeSpec::stored(0), types_.length(*dt));
    }
    const int length = types_.length(*dt);
    compute_max(offset, length);
    auto first = overlap(offset, length);
    if (first != map_.end()) {
      const int first_length = types_.length(first->second);
      if (first->first == offset && first_length == length) {
        // The same field: the more specific type.
        if (!types_.b_more_specific(first->second, dt)) return;
      } else if (first->first <= offset && offset + length < first->first + first_length) {
        // Inside one there already: only if that's undefined.
        if (!types_.info(first->second).undefined) return;
      } else if (types_.info(*dt).undefined) {
        return;  // over fields there already
      }
      map_.erase(first, map_.lower_bound(offset + length));
    }
    map_[offset] = *dt;
  }

  void add_reference(std::int64_t offset, const std::optional<TypeSpec>& dt) {
    if (dt) {
      const Info di = types_.info(*dt);
      if (di.pointer) {
        const std::optional<TypeSpec> target = di.pointee;
        if (target) {
          const Info ti = types_.info(*target);
          if (target->kind == TypeSpec::Kind::Stored && ti.stored != 0 && ti.stored == structure_) return;  // not inside itself
          if (ti.structure && ti.defined == 0) {
            compute_max(offset, 1);
            return;
          }
        }
        add_data_type(offset, target);
        return;
      }
    }
    compute_max(offset, 1);
  }

 private:
  void compute_max(std::int64_t offset, int length) {
    if (size_ < offset + length) size_ = offset + length;
  }
  /// checkForOverlap: the entry over `offset`, else the first after it within `length`.
  std::map<std::int64_t, TypeSpec>::iterator overlap(std::int64_t offset, int length) {
    auto it = map_.upper_bound(offset);
    if (it != map_.begin()) {
      auto floor = std::prev(it);
      if (offset < floor->first + types_.length(floor->second)) return floor;
    }
    if (it != map_.end() && it->first < offset + length) return it;
    return map_.end();
  }

  Types& types_;
  std::map<std::int64_t, TypeSpec> map_;
  std::int64_t structure_ = 0;
  std::int64_t size_ = 0;
};

inline std::int64_t java_signed(const HighVarnode& v) {
  // getSigned: sign-extended from its size (Java's shifts are mod 64).
  const int shift = ((v.size - 1) * 8) & 63;
  const std::uint64_t mask = 0x80ULL << shift;
  std::uint64_t value = v.offset;
  if ((value & mask) != 0) value |= (0xffffffffffffffffULL << shift);
  return static_cast<std::int64_t>(value);
}

inline bool is_constant(const HighVarnode& v) { return v.space != nullptr && v.space->type == program::SpaceType::Constant; }


/// vn.getHigh().getDataType(), as the program types it.
[[nodiscard]] std::optional<TypeSpec> high_type(Types& types, const HighTree& tree, int varnode);
/// DecompilerUtils.getDataTypeTraceForward.
[[nodiscard]] std::optional<TypeSpec> trace_forward(Types& types, const HighTree& tree, int varnode);
/// DecompilerUtils.getDataTypeTraceBackward.
[[nodiscard]] std::optional<TypeSpec> trace_backward(Types& types, const HighTree& tree, int varnode);
/// The input slot `vn` is in, or -1.
[[nodiscard]] int slot(const HighOp& op, int vn);
/// FillOutStructureHelper.computeParamAddress: a callee's parameter's storage at an input slot
/// of a CALL (1 the first), else where its convention puts it.
[[nodiscard]] std::optional<program::Address> param_address(Types& types, const program::FunctionManager& functions, const HighTree& tree,
                                                            const HighOp& op, int s, program::Address callee);

/// What fillOutStructureDef does at each op the pointer reaches.
class WalkHooks {
 public:
  virtual ~WalkHooks() = default;
  /// sanityCheck: whether an offset the pointer is moved to is followed.
  virtual bool sane(std::int64_t offset) = 0;
  /// The pointer moved to an offset (setMinimumSize).
  virtual void moved(std::int64_t offset) { (void)offset; }
  /// A LOAD through it: its output's type traced forward.
  virtual void load(std::int64_t offset, const HighOp& op, const std::optional<TypeSpec>& type) = 0;
  /// A STORE into it: the value's type traced backward.
  virtual void store(std::int64_t offset, const HighOp& op, const std::optional<TypeSpec>& type) = 0;
  /// A CALL taking it whole (at offset 0), at input `slot`.
  virtual void call_whole(const HighOp& op, int slot) = 0;
  /// A CALL taking it at an offset, or a CALLIND: addReference.
  virtual void reference(std::int64_t offset, const HighOp& op, const std::optional<TypeSpec>& type) = 0;
};

/// fillOutStructureDef's walk: from `representative` and the other `instances` (at `start`),
/// through INT_ADD, INT_SUB, PTRADD, PTRSUB, SEGMENTOP, CAST, MULTIEQUAL and COPY.
void walk(Types& types, const HighTree& tree, int representative, const std::vector<int>& instances, std::int64_t start, WalkHooks& hooks);

}  // namespace geryon::edit::trace
