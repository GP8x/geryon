#include "types.hh"

#include <algorithm>
#include <charconv>
#include <map>

#include "geryon/compat/compat.hh"
#include "geryon/cparse/predefines.hh"

namespace geryon::cparse::c17 {

namespace {

std::int64_t round_up(std::int64_t v, std::int64_t to) { return to <= 1 ? v : (v + to - 1) / to * to; }

}  // namespace

// --- Target -------------------------------------------------------------------------------

Target Target::from_set(const PredefinedSet& set) {
  Target t = fallback();
  std::map<std::string, std::string, std::less<>> facts;
  std::string_view s = set.layout;
  while (!s.empty()) {
    const auto space = s.find(' ');
    const std::string_view word = s.substr(0, space);
    if (const auto eq = word.find('='); eq != std::string_view::npos) facts.emplace(std::string(word.substr(0, eq)), std::string(word.substr(eq + 1)));
    if (space == std::string_view::npos) break;
    s.remove_prefix(space + 1);
  }
  const auto prim = [&](const char* name, Prim& out) {
    const auto it = facts.find(name);
    if (it == facts.end()) return;
    int v[3] = {0, 0, 0};
    std::string_view f = it->second;
    for (int i = 0; i < 3; ++i) {
      const auto colon = f.find(':');
      const std::string_view part = f.substr(0, colon);
      std::from_chars(part.data(), part.data() + part.size(), v[i]);
      if (colon == std::string_view::npos) break;
      f.remove_prefix(colon + 1);
    }
    out = {v[0], v[1], v[2]};
  };
  prim("bool", t.bool_);
  prim("char", t.char_);
  prim("short", t.short_);
  prim("int", t.int_);
  prim("long", t.long_);
  prim("llong", t.llong);
  prim("float", t.float_);
  prim("double", t.double_);
  prim("ldouble", t.ldouble);
  prim("ptr", t.ptr);
  prim("fptr", t.fptr);
  prim("int128", t.int128);
  prim("float16", t.float16);
  prim("wchar", t.wchar);
  const auto number = [&](const char* name) {
    int v = 0;
    if (const auto it = facts.find(name); it != facts.end()) std::from_chars(it->second.data(), it->second.data() + it->second.size(), v);
    return v;
  };
  // struct { char a : 1; int b : 1; } is an int's size under GCC's rules, two under MSVC's.
  t.ms_bitfields = number("bits_types") > t.int_.size;
  // struct { char a; int : 0; char b; }: under GCC's rules b follows the int's alignment; where
  // the bit-field's type aligns the structure too, its size is rounded to it.
  const int b_at = static_cast<int>(round_up(1, t.int_.member_align));
  t.zero_width_aligns = !t.ms_bitfields && number("bits_zero") == round_up(b_at + 1, t.int_.member_align) && round_up(b_at + 1, t.int_.member_align) != b_at + 1;
  t.short_enums = number("enum") < t.int_.size;
  t.enum_widens = number("enum_big") > t.int_.size;
  t.char_unsigned = set.text.find("#define __CHAR_UNSIGNED__") != std::string_view::npos;
  t.big_endian = set.endian == "BE";
  return t;
}

Target Target::from_organization(const compat::DataOrganization& org) {
  // DataOrganizationImpl.getSizeAlignment: the map's, else the machine alignment's cap.
  const auto align = [&](int size) {
    for (const compat::SizeAlignment& sa : org.size_alignment) {
      if (sa.size == size) return sa.alignment;
    }
    int a = 1;
    while (a * 2 <= size && a * 2 <= std::max(1, org.machine_alignment)) a *= 2;
    return a;
  };
  const auto prim = [&](int size) { return Prim{size, align(size), align(size)}; };
  Target t;
  t.bool_ = prim(1);
  t.char_ = prim(org.char_size);
  t.short_ = prim(org.short_size);
  t.int_ = prim(org.int_size);
  t.long_ = prim(org.long_size);
  t.llong = prim(org.long_long_size);
  t.float_ = prim(org.float_size);
  t.double_ = prim(org.double_size);
  t.ldouble = prim(org.long_double_size);
  t.ptr = {org.pointer_size, org.default_pointer_alignment, org.default_pointer_alignment};
  t.fptr = t.ptr;
  t.int128 = prim(16);
  t.float16 = prim(2);
  t.wchar = prim(org.wchar_size);
  t.char_unsigned = !org.signed_char;
  t.ms_bitfields = org.bitfield_ms_convention;
  t.zero_width_aligns = false;
  t.short_enums = false;
  t.enum_widens = !org.bitfield_ms_convention;
  t.big_endian = org.big_endian;
  return t;
}

Target Target::with_rules_of(const Target& rules) const {
  Target t = *this;
  t.char_unsigned = rules.char_unsigned;
  t.ms_bitfields = rules.ms_bitfields;
  t.zero_width_aligns = rules.zero_width_aligns;
  t.short_enums = rules.short_enums;
  t.enum_widens = rules.enum_widens;
  return t;
}

std::vector<std::string> Target::differences(const Target& other) const {
  std::vector<std::string> out;
  const auto one = [&](const char* name, const Prim& a, const Prim& b) {
    if (a.size == 0 || b.size == 0) return;
    if (a.size != b.size) {
      out.push_back(std::string(name) + ": " + std::to_string(a.size) + " bytes vs " + std::to_string(b.size));
    } else if (a.member_align != b.member_align) {
      out.push_back(std::string(name) + ": aligned to " + std::to_string(a.member_align) + " vs " + std::to_string(b.member_align));
    }
  };
  one("short", short_, other.short_);
  one("int", int_, other.int_);
  one("long", long_, other.long_);
  one("long long", llong, other.llong);
  one("float", float_, other.float_);
  one("double", double_, other.double_);
  one("long double", ldouble, other.ldouble);
  one("pointer", ptr, other.ptr);
  one("wchar_t", wchar, other.wchar);
  return out;
}

Target Target::fallback() {
  Target t;
  t.bool_ = {1, 1, 1};
  t.char_ = {1, 1, 1};
  t.short_ = {2, 2, 2};
  t.int_ = {4, 4, 4};
  t.long_ = {8, 8, 8};
  t.llong = {8, 8, 8};
  t.float_ = {4, 4, 4};
  t.double_ = {8, 8, 8};
  t.ldouble = {16, 16, 16};
  t.ptr = {8, 8, 8};
  t.fptr = {8, 8, 8};
  t.int128 = {16, 16, 16};
  t.float16 = {2, 2, 2};
  t.wchar = {4, 4, 4};
  return t;
}

// --- Types --------------------------------------------------------------------------------

CTypePtr CType::make(CK kind, CTypePtr base) {
  auto t = std::make_shared<CType>();
  t->kind = kind;
  t->base = std::move(base);
  return t;
}

const CType& CType::real() const {
  const CType* t = this;
  for (int i = 0; t->kind == CK::Typedef && t->base != nullptr && i < 256; ++i) t = t->base.get();
  return *t;
}

bool CType::is_integer() const {
  switch (real().kind) {
    case CK::Bool:
    case CK::Char:
    case CK::SChar:
    case CK::UChar:
    case CK::Short:
    case CK::UShort:
    case CK::Int:
    case CK::UInt:
    case CK::Long:
    case CK::ULong:
    case CK::LLong:
    case CK::ULLong:
    case CK::Int128:
    case CK::UInt128:
    case CK::Enum: return true;
    default: return false;
  }
}

bool CType::is_arithmetic() const {
  const CK k = real().kind;
  return is_integer() || k == CK::Float || k == CK::Double || k == CK::LDouble || k == CK::Float16 || k == CK::Float128 || k == CK::Complex;
}

bool CType::is_scalar() const { return is_arithmetic() || real().kind == CK::Pointer; }

bool CType::is_signed(const Target& t) const {
  const CType& r = real();
  switch (r.kind) {
    case CK::Char: return !t.char_unsigned;
    case CK::SChar:
    case CK::Short:
    case CK::Int:
    case CK::Long:
    case CK::LLong:
    case CK::Int128: return true;
    case CK::Enum: return r.enumdef != nullptr && r.enumdef->is_signed();
    default: return false;
  }
}

bool EnumDef::is_signed() const {
  return std::ranges::any_of(values, [](const auto& v) { return v.second < 0; }) || values.empty();
}

int EnumDef::size(const Target& t) const {
  if (fixed_size > 0) return fixed_size;
  std::int64_t lo = 0, hi = 0;
  for (const auto& [value_name, v] : values) {
    lo = std::min(lo, v);
    hi = std::max(hi, v);
  }
  const auto fits = [&](int bytes) {
    if (bytes >= 8) return true;
    const std::int64_t bits = bytes * 8;
    if (lo < 0) return lo >= -(std::int64_t{1} << (bits - 1)) && hi < (std::int64_t{1} << (bits - 1));
    return hi < (std::int64_t{1} << bits);
  };
  if (packed || t.short_enums) {
    for (const int bytes : {1, 2, 4, 8}) {
      if (fits(bytes)) return bytes;
    }
  }
  if (fits(t.int_.size) || !t.enum_widens) return t.int_.size;
  return t.llong.size;
}

namespace {

const Target::Prim& prim(const CType& r, const Target& t) {
  static const Target::Prim none{1, 1, 1};
  switch (r.kind) {
    case CK::Bool: return t.bool_;
    case CK::Char:
    case CK::SChar:
    case CK::UChar: return t.char_;
    case CK::Short:
    case CK::UShort: return t.short_;
    case CK::Int:
    case CK::UInt:
    case CK::Error: return t.int_;
    case CK::Long:
    case CK::ULong: return t.long_;
    case CK::LLong:
    case CK::ULLong: return t.llong;
    case CK::Int128:
    case CK::UInt128: return t.int128.size != 0 ? t.int128 : t.llong;
    case CK::Float: return t.float_;
    case CK::Double: return t.double_;
    case CK::LDouble: return t.ldouble;
    case CK::Float16: return t.float16.size != 0 ? t.float16 : t.short_;
    case CK::Float128: return t.int128.size != 0 ? t.int128 : t.ldouble;
    case CK::Pointer: return r.base != nullptr && r.base->real().kind == CK::Function ? t.fptr : t.ptr;
    case CK::VaList: return t.ptr;
    default: return none;
  }
}

/// An enum's alignment: its size's integer's.
int enum_align(const EnumDef& e, const Target& t, bool member) {
  const int size = e.size(t);
  const Target::Prim& p = size == 1 ? t.char_ : size == 2 ? t.short_ : size == 4 ? t.int_ : t.llong;
  return member ? p.member_align : p.align;
}

}  // namespace

std::int64_t size_of(const CType& type, const Target& target) {
  const CType& r = type.real();
  switch (r.kind) {
    case CK::Void:
    case CK::Function: return 1;  // GNU's sizeof(void) and of a function
    case CK::Complex: return r.base != nullptr ? 2 * size_of(*r.base, target) : 2 * target.double_.size;
    case CK::Vector: return r.vector_bytes;
    case CK::Enum: return r.enumdef != nullptr ? r.enumdef->size(target) : target.int_.size;
    case CK::Record:
      if (r.record == nullptr) return 0;
      if (!r.record->laid) lay_out(*r.record, target);
      return r.record->size;
    case CK::Array: return r.count < 0 || r.base == nullptr ? 0 : r.count * size_of(*r.base, target);
    case CK::Pointer:
      if (r.pointer_size > 0) return r.pointer_size;
      return prim(r, target).size;
    default: return prim(r, target).size;
  }
}

int align_of(const CType& type, const Target& target, bool member) {
  // A typedef's own aligned attribute raises (or, GCC lets it, lowers) its alignment.
  const CType* t = &type;
  int raised = 0;
  for (int i = 0; t->kind == CK::Typedef && t->base != nullptr && i < 256; ++i) {
    if (t->align > 0 && raised == 0) raised = t->align;
    t = t->base.get();
  }
  if (raised > 0) return raised;
  const CType& r = *t;
  switch (r.kind) {
    case CK::Void:
    case CK::Function: return 1;
    case CK::Complex: return r.base != nullptr ? align_of(*r.base, target, member) : target.double_.member_align;
    case CK::Vector: return r.align > 0 ? r.align : std::max(1, r.vector_bytes);
    case CK::Enum: return r.enumdef != nullptr ? enum_align(*r.enumdef, target, member) : target.int_.member_align;
    case CK::Record:
      if (r.record == nullptr) return 1;
      if (!r.record->laid) lay_out(*r.record, target);
      return r.record->alignment;
    case CK::Array: return r.base != nullptr ? align_of(*r.base, target, member) : 1;
    case CK::Pointer:
      if (r.pointer_size > 0) return r.pointer_size;
      [[fallthrough]];
    default: {
      const Target::Prim& p = prim(r, target);
      return member ? p.member_align : p.align;
    }
  }
}

namespace {

/// A member's alignment: its type's, raised by its aligned attribute; packed makes it 1, or the
/// attribute's exactly; #pragma pack caps either (an aligned attribute too, as GCC has it).
int member_align(const Member& m, const CType& type, const Target& t, bool packed, int pack) {
  int a = packed ? 1 : align_of(type, t, true);
  if (m.align > 0) a = packed ? m.align : std::max(a, m.align);
  if (pack > 0) a = std::min(a, pack);
  return a;
}

/// GCC's: each member at its alignment (#pragma pack's cap, packed's 1), a bit-field in a unit
/// of its type that it doesn't span more units of than its type does (unless packed or under
/// #pragma pack), a zero-width one moving what follows to its type's alignment.
void lay_out_gcc(Record& r, const Target& t) {
  std::int64_t bits = 0;  // the next free bit
  int align = 1;
  const bool all_packed = r.packed;
  for (Member& m : r.members) {
    const CType& type = *m.type;
    const bool packed = all_packed || m.packed;
    const int a = member_align(m, type, t, packed, r.pack);
    if (m.bits >= 0) {
      const std::int64_t type_bits = size_of(type, t) * 8;
      const std::int64_t type_align = static_cast<std::int64_t>(std::max(1, align_of(type, t, true))) * 8;
      if (m.bits == 0) {
        // Moves on to the type's alignment (capped as any member's is), and aligns the structure
        // only where the ABI says unnamed bit-fields do.
        const std::int64_t to = r.pack > 0 ? std::min<std::int64_t>(type_align, r.pack * 8) : type_align;
        bits = round_up(bits, to);
        if (t.zero_width_aligns && r.pack == 0) align = std::max<int>(align, static_cast<int>(to / 8));
        m.offset = bits / 8;
        m.bit_offset = 0;
        m.unit = static_cast<int>(type_bits / 8);
        continue;
      }
      // An aligned attribute moves it to its alignment first (#pragma pack capping it as any).
      if (m.align > 0) bits = round_up(bits, static_cast<std::int64_t>(a) * 8);
      if (!packed && r.pack == 0) {
        // excess_unit_span: no more units of the type's alignment than the type itself spans.
        const std::int64_t at = bits % type_align;
        if ((at + m.bits + type_align - 1) / type_align > type_bits / type_align) bits = round_up(bits, type_align);
      }
      // The unit it's in: the type's size, aligned to the type (as a reader of it would fetch it).
      const std::int64_t unit_bytes = type_bits / 8;
      std::int64_t unit_start = bits / 8 / std::max<std::int64_t>(1, a) * std::max<std::int64_t>(1, a);
      if ((bits - unit_start * 8) + m.bits > unit_bytes * 8) unit_start = bits / 8;
      m.offset = unit_start;
      m.bit_offset = static_cast<int>(bits - unit_start * 8);
      // Packed, it may overrun its type's bytes from where it starts: the bytes it touches.
      m.unit = static_cast<int>(std::max<std::int64_t>(unit_bytes, (m.bit_offset + m.bits + 7) / 8));
      bits += m.bits;
      if (!m.name.empty() || t.zero_width_aligns) align = std::max(align, a);
      continue;
    }
    // A flexible array member, at its element's alignment, holds nothing.
    bits = round_up(bits, static_cast<std::int64_t>(a) * 8);
    m.offset = bits / 8;
    m.bit_offset = 0;
    m.unit = 0;
    bits += size_of(type, t) * 8;
    align = std::max(align, a);
  }
  if (r.align > 0) align = std::max(align, r.align);
  r.alignment = align;
  r.size = round_up(round_up(bits, 8) / 8, align);
}

/// MSVC's required alignment of a type: what declspec(align) asks of it, through typedefs, arrays
/// and the records holding it, which #pragma pack doesn't cap.
int ms_required(const CType& type, const Target& t) {
  const CType* at = &type;
  int out = 0;
  for (int i = 0; at != nullptr && i < 256; ++i) {
    if (at->align > 0 && at->kind == CK::Typedef) out = std::max(out, at->align);
    if (at->kind == CK::Typedef || at->kind == CK::Array) {
      at = at->base.get();
      continue;
    }
    break;
  }
  if (at != nullptr && at->kind == CK::Record && at->record != nullptr) {
    if (!at->record->laid) lay_out(*at->record, t);
    out = std::max(out, at->record->required);
  }
  return out;
}

/// MSVC's: bit-fields of the same size share a unit while they fit; any change of size, or a
/// member that isn't one, starts the next at its own alignment; a zero-width bit-field ends a
/// run of them and is otherwise ignored. A declspec(align) isn't capped by #pragma pack, and a
/// record of no size is as big as its alignment.
void lay_out_ms(Record& r, const Target& t) {
  std::int64_t offset = 0;  // bytes taken
  int align = 1;
  bool in_run = false;
  std::int64_t run_start = 0, run_size = 0, run_bits = 0;
  int required = r.align;
  for (Member& m : r.members) {
    const CType& type = *m.type;
    const int need = std::max(m.align, ms_required(type, t));
    required = std::max(required, need);
    const int a = std::max(member_align(m, type, t, r.packed || m.packed, r.pack), need);
    const std::int64_t size = size_of(type, t);
    if (m.bits >= 0) {
      if (m.bits == 0) {
        if (in_run) {
          offset = run_start + run_size;
          in_run = false;
          offset = round_up(offset, a);
          align = std::max(align, a);
        }
        m.offset = offset;
        m.bit_offset = 0;
        m.unit = static_cast<int>(size);
        continue;
      }
      if (!in_run || run_size != size || run_bits + m.bits > size * 8) {
        if (in_run) offset = run_start + run_size;
        offset = round_up(offset, a);
        run_start = offset;
        run_size = size;
        run_bits = 0;
        in_run = true;
      }
      m.offset = run_start;
      m.bit_offset = static_cast<int>(run_bits);
      m.unit = static_cast<int>(size);
      run_bits += m.bits;
      align = std::max(align, a);
      continue;
    }
    if (in_run) {
      offset = run_start + run_size;
      in_run = false;
    }
    offset = round_up(offset, a);
    m.offset = offset;
    m.bit_offset = 0;
    m.unit = 0;
    offset += size;
    align = std::max(align, a);
  }
  if (in_run) offset = run_start + run_size;
  if (r.align > 0) align = std::max(align, r.align);
  r.alignment = align;
  r.required = required;
  r.size = round_up(offset, align);
  if (r.size == 0 && !r.members.empty()) r.size = align;
}

void lay_out_union(Record& r, const Target& t) {
  std::int64_t size = 0;
  int align = 1;
  for (Member& m : r.members) {
    int a = member_align(m, *m.type, t, r.packed || m.packed, r.pack);
    m.offset = 0;
    m.bit_offset = 0;
    std::int64_t s = size_of(*m.type, t);
    if (m.bits >= 0) {
      const bool ms = r.ms_layout || t.ms_bitfields;
      m.unit = static_cast<int>(s);
      // GCC: a bit-field takes the bytes its width needs; MSVC: its type's.
      if (!ms) s = (m.bits + 7) / 8;
      if (m.bits == 0) s = 0;
      if (m.name.empty() && !t.zero_width_aligns && !ms) a = 1;
      // MSVC ignores a bit-field's alignment in a union (clang's MS layout says so too).
      if (ms) a = 1;
    }
    if (r.ms_layout || t.ms_bitfields) {
      const int need = std::max(m.align, ms_required(*m.type, t));
      r.required = std::max(r.required, need);
      a = std::max(a, need);
    }
    size = std::max(size, s);
    align = std::max(align, a);
  }
  if (r.align > 0) align = std::max(align, r.align);
  r.alignment = align;
  r.required = std::max(r.required, r.align);
  r.size = round_up(size, align);
  if ((r.ms_layout || t.ms_bitfields) && r.size == 0 && !r.members.empty()) r.size = align;
}

}  // namespace

void lay_out(Record& r, const Target& target) {
  r.laid = true;  // first, so a member pointing back finds it
  r.size = 0;
  r.alignment = 1;
  r.required = 0;
  if (!r.complete) return;
  if (r.is_union) {
    lay_out_union(r, target);
  } else if (r.ms_layout || target.ms_bitfields) {
    lay_out_ms(r, target);
  } else {
    lay_out_gcc(r, target);
  }
  r.alignment = std::max(r.alignment, r.typedef_align);
}

namespace {

std::string spelled_params(const CType& f) {
  if (!f.prototype) return "()";
  if (f.params.empty()) return f.variadic ? "(...)" : "(void)";
  std::string out = "(";
  for (std::size_t i = 0; i < f.params.size(); ++i) {
    if (i != 0) out += ", ";
    out += f.params[i].type != nullptr ? spelled(*f.params[i].type) : std::string("int");
  }
  return out + (f.variadic ? ", ...)" : ")");
}

}  // namespace

std::string spelled(const CType& t) {
  // A pointer to a function: "int (*)(long)".
  if (t.kind == CK::Pointer && t.base != nullptr && t.base->kind == CK::Function) {
    const CType& f = *t.base;
    return (f.base != nullptr ? spelled(*f.base) : std::string("int")) + " (*)" + spelled_params(f);
  }
  switch (t.kind) {
    case CK::Void: return "void";
    case CK::Bool: return "_Bool";
    case CK::Char: return "char";
    case CK::SChar: return "signed char";
    case CK::UChar: return "unsigned char";
    case CK::Short: return "short";
    case CK::UShort: return "unsigned short";
    case CK::Int: return "int";
    case CK::UInt: return "unsigned int";
    case CK::Long: return "long";
    case CK::ULong: return "unsigned long";
    case CK::LLong: return "long long";
    case CK::ULLong: return "unsigned long long";
    case CK::Int128: return "__int128";
    case CK::UInt128: return "unsigned __int128";
    case CK::Float: return "float";
    case CK::Double: return "double";
    case CK::LDouble: return "long double";
    case CK::Float16: return "_Float16";
    case CK::Float128: return "_Float128";
    case CK::Complex: return "_Complex " + (t.base != nullptr ? spelled(*t.base) : std::string("double"));
    case CK::Vector: return (t.base != nullptr ? spelled(*t.base) : std::string()) + " __attribute__((vector_size(" + std::to_string(t.vector_bytes) + ")))";
    case CK::Enum: return "enum " + (t.enumdef != nullptr ? t.enumdef->tag : std::string());
    case CK::Record: return (t.record != nullptr && t.record->is_union ? "union " : "struct ") + (t.record != nullptr ? t.record->tag : std::string());
    case CK::Pointer: return (t.base != nullptr ? spelled(*t.base) : std::string("void")) + " *";
    case CK::Array: return (t.base != nullptr ? spelled(*t.base) : std::string()) + "[" + (t.count >= 0 ? std::to_string(t.count) : std::string()) + "]";
    case CK::Function: return (t.base != nullptr ? spelled(*t.base) : std::string("int")) + spelled_params(t);
    case CK::Typedef: return t.name;
    case CK::VaList: return "__builtin_va_list";
    case CK::Error: return "<error>";
  }
  return "?";
}

}  // namespace geryon::cparse::c17
