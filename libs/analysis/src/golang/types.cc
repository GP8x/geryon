// The Go types (ghidra.app.util.bin.format.golang.rtti.types and GoTypeManager): each Go type
// record read, discovered and marked up, the Ghidra data types recovered from it, and those made
// from the API snapshot's definitions for the types the binary doesn't describe.

#include <algorithm>
#include <cstdio>
#include <regex>

#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "golang.hh"

namespace geryon::analysis::golang {

namespace {

using K = DataType::Kind;
using Path = std::vector<std::string>;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// A TypeMaker result, or the IllegalArgumentException Java's data type classes throw.
template <class T>
T must(Result<T> r) {
  if (!r) throw JavaError("IllegalArgumentException", r.error().message);
  return std::move(*r);
}
void must(Result<void> r) {
  if (!r) throw JavaError("IllegalArgumentException", r.error().message);
}

/// AnnotatedStringHandler.escapeAnnotationPart.
std::string annotation_part(std::string s) {
  const bool quote = s.find('"') != std::string::npos;
  if (quote) {
    std::string escaped;
    for (const char c : s) {
      if (c == '"') escaped += '\\';
      escaped += c;
    }
    s = std::move(escaped);
  }
  if (quote || s.find('}') != std::string::npos || s.find(' ') != std::string::npos) s = "\"" + s + "\"";
  return s;
}
/// createAddressAnnotationString(Address, text) and (long, text).
std::string address_annotation(Address a, const std::string& text) { return "{@address " + program::ghidra_address_string(a, {}, false) + " " + annotation_part(text) + "}"; }
std::string offset_annotation(std::int64_t offset, const std::string& text) { return "{@address 0x" + hex(static_cast<std::uint64_t>(offset)) + " " + annotation_part(text) + "}"; }

/// GoTypeFlag, by its bits and the versions it's for.
struct TypeFlag {
  const char* name;
  int value;
  const char* versions;
};
const std::vector<std::pair<TypeFlag, fg::GoVerRange>>& type_flags() {
  static const std::vector<std::pair<TypeFlag, fg::GoVerRange>> kFlags = [] {
    std::vector<std::pair<TypeFlag, fg::GoVerRange>> v;
    for (const TypeFlag& f : {TypeFlag{"Uncommon", 1, ""}, TypeFlag{"ExtraStar", 2, ""}, TypeFlag{"Named", 4, ""}, TypeFlag{"RegularMemory", 8, ""},
                              TypeFlag{"UnrolledBitmap", 16, "1.22-1.23"}, TypeFlag{"GCMaskOnDemand", 16, "1.24-"}, TypeFlag{"DirectIFace", 32, "1.24-"}}) {
      v.emplace_back(f, *f.versions == '\0' ? fg::GoVerRange::all() : fg::GoVerRange::parse(f.versions));
    }
    return v;
  }();
  return kFlags;
}
bool flag_set(const char* name, int value, const GoVer& ver) {
  for (const auto& [f, range] : type_flags()) {
    if (std::string_view(f.name) == name) return range.contains(ver) && (value & f.value) != 0;
  }
  return false;
}

/// GoTypeManager's TYPENAME_SPLITTER_REGEX: "*", "[]" or "[N]" and the rest.
std::optional<std::pair<std::string, std::string>> split_type_name(const std::string& name) {
  if (name.starts_with('*')) return std::pair{std::string("*"), name.substr(1)};
  if (name.starts_with("[]")) return std::pair{std::string("[]"), name.substr(2)};
  if (name.starts_with('[')) {
    std::size_t i = 1;
    while (i < name.size() && ((name[i] >= '0' && name[i] <= '9') || name[i] == '.')) ++i;
    if (i > 1 && i < name.size() && name[i] == ']') return std::pair{name.substr(0, i + 1), name.substr(i + 1)};
  }
  return std::nullopt;
}

/// CHAN_TYPENAME_REGEX, "(<-)?chan(<-)? (.+)": the element (group 3).
std::optional<std::string> chan_element(const std::string& name) {
  std::string_view s = name;
  if (s.starts_with("<-")) s.remove_prefix(2);
  if (!s.starts_with("chan")) return std::nullopt;
  s.remove_prefix(4);
  if (s.starts_with("<-")) s.remove_prefix(2);
  if (!s.starts_with(' ') || s.size() < 2) return std::nullopt;
  // ".+" doesn't take line terminators.
  const std::string_view rest = s.substr(1);
  if (rest.find_first_of("\n\r") != std::string_view::npos) return std::nullopt;
  return std::string(rest);
}

/// Integer.parseInt of a "[N]" prefix's N.
int array_size(const std::string& prefix) {
  const std::string digits = prefix.substr(1, prefix.size() - 2);
  if (digits.empty() || digits.find('.') != std::string::npos || digits.size() > 10) throw IoError("Bad array size: " + prefix);
  const long long v = std::stoll(digits);
  if (v > INT32_MAX) throw IoError("Bad array size: " + prefix);
  return static_cast<int>(v);
}

bool equals_ignore_case(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    const char x = static_cast<char>(a[i] >= 'A' && a[i] <= 'Z' ? a[i] + 32 : a[i]);
    const char y = static_cast<char>(b[i] >= 'A' && b[i] <= 'Z' ? b[i] + 32 : b[i]);
    if (x != y) return false;
  }
  return true;
}

/// The category a type's path is in: a pointer's or an array's is what it holds'.
Path category_of(const DataType& t) {
  const DataType* base = &t;
  for (int depth = 0; base != nullptr && (base->kind == K::Pointer || base->kind == K::Array) && depth < 64; ++depth) base = base->target.get();
  if (base == nullptr || base->kind == K::Default || base->kind == K::BitField) return {};
  return base->category;
}

std::uint64_t aligned(std::uint64_t value, std::uint64_t align) {
  if (align == 0) return value;
  const std::uint64_t rem = value % align;
  return rem == 0 ? value : value + (align - rem);
}

}  // namespace

// GoKind.

std::string_view kind_name(int kind) {
  static constexpr std::string_view kNames[] = {"invalid", "Bool",      "Int",     "Int8",    "Int16",     "Int32",      "Int64",  "Uint",    "Uint8",
                                                "Uint16",  "Uint32",    "Uint64",  "Uintptr", "Float32",   "Float64",    "Complex64", "Complex128",
                                                "Array",   "Chan",      "Func",    "Interface", "Map",     "Pointer",    "Slice",  "String",  "Struct",
                                                "UnsafePointer"};
  return kind >= 0 && kind <= kUnsafePointer ? kNames[kind] : kNames[0];
}

int parse_kind(std::string_view type_name) {
  static constexpr std::string_view kTypeNames[] = {"invalid", "bool",      "int",     "int8",    "int16",     "int32",      "int64",     "uint",       "uint8",
                                                    "uint16",  "uint32",    "uint64",  "uintptr", "float32",   "float64",    "complex64", "complex128", "array",
                                                    "chan",    "func()",    "interface", "map",   "pointer",   "slice",      "string",    "struct",     "unsafe.Pointer"};
  for (int k = 0; k <= kUnsafePointer; ++k) {
    if (equals_ignore_case(kTypeNames[k], type_name)) return k;
  }
  return kInvalid;
}

bool kind_is_primitive(int kind) {
  switch (kind) {
    case kBool: case kInt: case kInt8: case kInt16: case kInt32: case kInt64: case kUint: case kUint8: case kUint16: case kUint32: case kUint64:
    case kUintptr: case kFloat32: case kFloat64: case kComplex64: case kComplex128: case kPointer: case kString: case kUnsafePointer:
      return true;
    default:
      return false;
  }
}

// GoBaseType.

int GoBaseType::go_kind() const {
  const int ordinal = kind & 31;  // KIND_MASK
  return ordinal >= kBool && ordinal <= kUnsafePointer ? ordinal : kInvalid;
}

bool GoBaseType::has_uncommon_type() const { return flag_set("Uncommon", tflag, mapper->ver()); }

GoNamePtr GoBaseType::go_name() { return mapper->resolve_name_off(start, str); }

std::string GoBaseType::name() {
  const std::string s = mapper->safe_name([&] { return go_name(); }, *this, std::string())->get_name();
  return flag_set("ExtraStar", tflag, mapper->ver()) && s.starts_with('*') ? s.substr(1) : s;
}

GoTypePtr GoBaseType::ptr_to_this_type() { return mapper->types().resolve_type_off(start, ptr_to_this); }

bool GoBaseType::is_valid() const {
  // GoTypeFlag.isValid: no bits but those of the version's flags.
  int rest = tflag;
  for (const auto& [f, range] : type_flags()) {
    if (range.contains(mapper->ver())) rest &= ~f.value;
  }
  return 0 <= ptrdata && ptrdata <= size && go_kind() != kInvalid && rest == 0;
}

std::string GoBaseType::flags_string() const {
  std::string out = "[";
  bool first = true;
  for (const auto& [f, range] : type_flags()) {
    if (!(range.contains(mapper->ver()) && (tflag & f.value) != 0)) continue;
    if (!first) out += ", ";
    first = false;
    out += f.name;
  }
  return out + "]";
}

void GoBaseType::markup_fields(MarkupSession& s) {
  // tflag: EOL getFlags (none for an empty set); kind: EOL getKind; str and ptrToThis: references;
  // then @Markup getPtrToThis and getGoName, in the order the JVM gives them.
  if (flags_string() != "[]") s.field_comment(*this, "tflag", edit::CommentKind::Eol, flags_string(), ";");
  s.field_comment(*this, "kind", edit::CommentKind::Eol, std::string(kind_name(go_kind())), ";");
  s.field_reference(*this, "str", [&] { return Mapper::address_of(go_name().get()); });
  s.field_reference(*this, "ptrToThis", [&] { return Mapper::address_of(ptr_to_this_type().get()); });
  s.markup(ptr_to_this_type(), false);
  s.markup(go_name(), false);
}

// Reading the types.

namespace {

template <class T>
std::shared_ptr<T> read_type_of(Mapper& g, std::uint64_t offset, const std::function<void(T&, const Mapping::Field&, Reader&)>& own) {
  auto t = std::make_shared<T>();
  t->mapper = &g;
  t->mapping = &g.require_mapping(T::kJava);
  t->start = offset;
  t->structure = t->mapping->structure;
  t->self = t;
  Reader r = g.reader(offset);
  for (const Mapping::Field& f : t->mapping->fields) {
    Reader fr = r.clone(offset + static_cast<std::uint64_t>(f.dtc->offset));
    if (f.java == "typ") {
      t->typ = g.read<GoBaseType>(fr.index(), f.dtc->type);
    } else {
      own(*t, f, fr);
    }
  }
  t->end_after_read = t->end();
  if (!t->is_valid()) throw IoError("Invalid data for struct @0x" + hex(offset));
  return t;
}

std::int64_t long_of(const Mapping::Field& f, Reader& r) { return r.next_value(f.length, f.is_unsigned); }

}  // namespace

GoTypePtr read_go_type(Mapper& g, std::uint64_t offset) {
  // getSpecializedTypeClass: by the kind a GoTypeDetector reads.
  const auto detector = g.read<GoTypeDetector>(offset);
  const int kind = detector->kind & 31;
  switch (kind >= kBool && kind <= kUnsafePointer ? kind : kInvalid) {
    case kStruct:
      return read_type_of<GoStructType>(g, offset, [&](GoStructType& t, const Mapping::Field& f, Reader& r) {
        if (f.java == "pkgPath") t.pkg_path_ptr = long_of(f, r);
        if (f.java == "fields") t.fields = g.read<GoSlice>(r.index(), f.dtc->type);
      });
    case kPointer:
      return read_type_of<GoPointerType>(g, offset, [&](GoPointerType& t, const Mapping::Field& f, Reader& r) {
        if (f.java == "elem") t.elem = long_of(f, r);
      });
    case kFunc:
      return read_type_of<GoFuncType>(g, offset, [&](GoFuncType& t, const Mapping::Field& f, Reader& r) {
        if (f.java == "inCount") t.in_count = static_cast<std::int32_t>(long_of(f, r));
        if (f.java == "outCount") t.out_count = static_cast<std::int32_t>(long_of(f, r));
      });
    case kSlice:
      return read_type_of<GoSliceType>(g, offset, [&](GoSliceType& t, const Mapping::Field& f, Reader& r) {
        if (f.java == "elem") t.elem = long_of(f, r);
      });
    case kArray:
      return read_type_of<GoArrayType>(g, offset, [&](GoArrayType& t, const Mapping::Field& f, Reader& r) {
        if (f.java == "elem") t.elem = long_of(f, r);
        if (f.java == "slice") t.slice = long_of(f, r);
        if (f.java == "len") t.len = long_of(f, r);
      });
    case kChan:
      return read_type_of<GoChanType>(g, offset, [&](GoChanType& t, const Mapping::Field& f, Reader& r) {
        if (f.java == "elem") t.elem = long_of(f, r);
        if (f.java == "dir") t.dir = long_of(f, r);
      });
    case kMap:
      return read_type_of<GoMapType>(g, offset, [&](GoMapType& t, const Mapping::Field& f, Reader& r) {
        const std::int64_t v = long_of(f, r);
        if (f.java == "key") t.key = v;
        else if (f.java == "elem") t.elem = v;
        else if (f.java == "bucket") t.bucket = v;
        else if (f.java == "group") t.group = v;
        else if (f.java == "hasher") t.hasher = v;
        else if (f.java == "keysize") t.keysize = static_cast<std::int32_t>(v);
        else if (f.java == "elemsize") t.elemsize = static_cast<std::int32_t>(v);
        else if (f.java == "bucketsize") t.bucketsize = static_cast<std::int32_t>(v);
        else if (f.java == "flags") t.flags = static_cast<std::int32_t>(v);
      });
    case kInterface:
      return read_type_of<GoInterfaceType>(g, offset, [&](GoInterfaceType& t, const Mapping::Field& f, Reader& r) {
        if (f.java == "pkgpath") t.pkgpath = long_of(f, r);
        if (f.java == "mhdr") t.mhdr = g.read<GoSlice>(r.index(), f.dtc->type);
      });
    default: {
      // GoPlainType reads itself: its GoBaseType from the structure's start.
      auto t = std::make_shared<GoPlainType>();
      t->mapper = &g;
      t->mapping = &g.require_mapping(GoPlainType::kJava);
      t->start = offset;
      t->structure = t->mapping->structure;
      t->self = t;
      Reader r = g.reader(offset);
      t->typ = g.read_from<GoBaseType>(r);
      t->end_after_read = r.index();
      if (!t->is_valid()) throw IoError("Invalid data for struct @0x" + hex(offset));
      return t;
    }
  }
}

// GoType.

std::string GoType::name() { return typ->name(); }

SymbolName GoType::symbol_name() { return SymbolName::parse_type_name(name(), package_path_string()); }

std::string GoType::package_path_string() {
  try {
    return typ->has_uncommon_type() ? uncommon_type()->package_path_string() : "";
  } catch (const IoError&) {
    return "";
  }
}

std::string GoType::debug_id() { return mapping->description() + "@" + program::ghidra_address_string(address(), {}, false); }

std::uint64_t GoType::offset_end_of_full_type() {
  return end() + (typ->has_uncommon_type() ? static_cast<std::uint64_t>(mapper->require_mapping("GoUncommonType").length(mapper->maker())) : 0);
}

std::uint64_t GoType::end_of_type_info() { return typ->has_uncommon_type() ? uncommon_type()->end_of_type_info() : end(); }

GoUncommonTypePtr GoType::uncommon_type() {
  if (uncommon == nullptr && typ->has_uncommon_type()) uncommon = mapper->read<GoUncommonType>(end());
  return uncommon;
}

std::vector<MethodInfo> GoType::method_infos() {
  std::vector<MethodInfo> out;
  GoUncommonTypePtr ut = uncommon_type();
  if (ut == nullptr) return out;
  const GoTypePtr me = self.lock();
  for (const GoMethodPtr& m : ut->methods()) {
    if (auto a = m->tfn_address()) out.push_back(MethodInfo{*a, me, m, nullptr, nullptr});
    if (auto a = m->ifn_address()) out.push_back(MethodInfo{*a, me, m, nullptr, nullptr});
  }
  return out;
}

std::optional<std::string> GoType::structure_label() { return fully_qualified_name() + "___" + std::string(kind_name(typ->go_kind())) + "_type"; }

std::string GoType::implements_interface_string() {
  std::string out;
  for (const GoItabPtr& itab : mapper->types().interfaces_implemented_by(*this)) {
    if (!out.empty()) out += "\n";
    try {
      auto iface = itab->interface_type();
      if (iface == nullptr) throw JavaError("NullPointerException", "");
      out += address_annotation(iface->address(), iface->fully_qualified_name());
      out += " ";
      out += address_annotation(itab->address(), "[itab]");
    } catch (const IoError&) {
      out += "unknown_interface";
    }
  }
  return out;
}

std::string GoType::method_list_string() {
  GoUncommonTypePtr ut = uncommon_type();
  if (ut == nullptr || uncommon->mcount == 0) return "";
  const GoTypePtr ptr = typ->ptr_to_this_type();
  const std::optional<std::string> ptr_name = ptr != nullptr ? std::optional(ptr->symbol_name().base_type_name()) : std::nullopt;
  std::string out;
  for (const GoMethodPtr& m : ut->methods()) {
    const std::shared_ptr<GoFuncType> func = std::dynamic_pointer_cast<GoFuncType>(m->type());
    const std::optional<Address> tfn = m->tfn_address();
    if (tfn) out += (out.empty() ? "" : "\n") + address_annotation(*tfn, method_prototype(m->get_name(), func));
    const std::optional<Address> ifn = m->ifn_address();
    if (ifn && ptr_name) out += (out.empty() ? "" : "\n") + address_annotation(*ifn, method_prototype(*ptr_name, m->get_name(), func));
    if (!tfn && !ifn) out += (out.empty() ? "" : "\n") + method_prototype(m->get_name(), func);
  }
  return out;
}

std::string GoType::method_prototype(const std::string& method, const std::shared_ptr<GoFuncType>& func) { return method_prototype(symbol_name().base_type_name(), method, func); }

std::string GoType::method_prototype(const std::string& receiver, const std::string& method, const std::shared_ptr<GoFuncType>& func) {
  return "func (" + receiver + ") " + method + (func != nullptr ? func->param_list_string() : std::string("(\?\?\?) \?\?\?"));
}

std::string GoType::type_decl_string() { return "type " + typ->name() + " " + std::string(kind_name(typ->go_kind())); }

std::string GoType::to_string() {
  try {
    std::string s = type_decl_string();
    const std::string methods = method_list_string();
    if (!methods.empty()) s += "\n\n// Methods\n" + methods;
    const std::string interfaces = implements_interface_string();
    if (!interfaces.empty()) s += "\n\n// Interfaces implemented\n" + interfaces;
    return s;
  } catch (const IoError&) {
    return "ghidra.app.util.bin.format.golang.rtti.types." + std::string(mapping->spec->java) + "@" + hex(start);  // Object.toString, its hash unknowable
  }
}

DataTypePtr GoType::recover_data_type() {
  TypeManager& types = mapper->types();
  const DataTypePtr dt = must(mapper->maker().undefined(static_cast<std::int32_t>(typ->size)));
  return must(mapper->maker().typedef_type(types.category(*this), types.type_name(*this), dt));
}

bool GoType::discover(std::set<std::uint64_t>& discovered) {
  const Mapper::Depth depth(*mapper);
  if (!discovered.insert(start).second) return false;
  if (GoUncommonTypePtr ut = uncommon_type()) {
    for (const GoMethodPtr& m : ut->methods()) {
      if (GoTypePtr t = m->type()) t->discover(discovered);
    }
  }
  return true;
}

bool GoType::is_valid() const { return typ->is_valid(); }

void GoType::markup_fields(MarkupSession& s) {
  // typ: @Markup, nested; the subclass's fields; @Markup getUncommonType then the subclass's
  // methods; then @PlateComment, toString.
  s.markup(typ, true);
  markup_own_fields(s);
  s.markup(uncommon_type(), false);
  markup_own_methods(s);
  s.structure_comment(*this, edit::CommentKind::Plate, "", to_string(), "\n");
}

void GoType::additional_markup(MarkupSession& s) {
  if (GoUncommonTypePtr ut = uncommon_type()) {
    const std::string label = *structure_label();
    const std::optional<std::string> ns = structure_namespace();
    GoSlicePtr slice = ut->methods_slice();
    slice->markup_array(label + "_methods", ns, mapper->require_mapping("GoMethod").structure, false, s);
    slice->markup_array_elements<GoMethod>(s);
    s.label_structure(*ut, label + "_uncommon", structure_namespace());
  }
}

// GoPlainType.

DataTypePtr GoPlainType::recover_data_type() {
  TypeManager& types = mapper->types();
  DataTypePtr dt = types.recover_plain(typ->go_kind());
  if (dt == nullptr) dt = GoType::recover_data_type();
  const std::string name = types.type_name(*this);
  if (!equals_ignore_case(edit::TypeMaker::name_of(*dt), name)) dt = must(mapper->maker().typedef_type(types.category(*this), name, dt));
  if (mapper->maker().length(*dt) != typ->size) {
    mapper->log.push_back("WARN Recovered Go data type size mismatch: " + debug_id() + ", " + std::to_string(typ->size) + " != " + std::to_string(mapper->maker().length(*dt)));
  }
  return dt;
}

bool GoPlainType::is_valid() const {
  if (!GoType::is_valid()) return false;
  const int ptr = mapper->ptr_size();
  const auto primitive = [&](std::int64_t expected) { return typ->ptrdata == 0 && typ->size == expected; };
  switch (typ->go_kind()) {
    case kBool: return primitive(1);
    case kFloat32: return primitive(4);
    case kFloat64: return primitive(8);
    case kComplex64: return primitive(8);
    case kComplex128: return primitive(16);
    case kUint: case kInt: return primitive(ptr);
    case kUint8: case kInt8: return primitive(1);
    case kUint16: case kInt16: return primitive(2);
    case kUint32: case kInt32: return primitive(4);
    case kUint64: case kInt64: return primitive(8);
    case kUintptr: return primitive(ptr);
    case kUnsafePointer: return typ->size == ptr && typ->ptrdata == ptr;
    case kString: return typ->size == ptr * 2 && typ->ptrdata == ptr;
    default: return true;
  }
}

// GoTypeBridge.

DataTypePtr GoTypeBridge::recover_data_type() {
  if (ghidra == nullptr) ghidra = mapper->types().data_type(delegate);
  return ghidra;
}

// GoPointerType.

GoTypePtr GoPointerType::element() { return mapper->types().type(static_cast<std::uint64_t>(elem)); }

DataTypePtr GoPointerType::recover_data_type() {
  TypeManager& types = mapper->types();
  const DataTypePtr element_dt = types.data_type(element());
  if (DataTypePtr self_dt = types.data_type(self.lock(), true)) return self_dt;
  return must(mapper->maker().pointer(element_dt));
}

bool GoPointerType::discover(std::set<std::uint64_t>& discovered) {
  if (!GoType::discover(discovered)) return false;
  if (GoTypePtr e = element()) e->discover(discovered);
  return true;
}

std::string GoPointerType::package_path_string() {
  const Mapper::Depth depth(*mapper);
  std::string pp = GoType::package_path_string();
  if (pp.empty()) {
    try {
      if (GoTypePtr e = element()) pp = e->package_path_string();
    } catch (const IoError&) {
    }
  }
  return pp;
}

std::optional<std::string> GoPointerType::structure_namespace() {
  const Mapper::Depth depth(*mapper);
  GoTypePtr e = element();
  return e != nullptr ? e->structure_namespace() : GoType::structure_namespace();
}

std::string GoPointerType::type_decl_string() {
  const std::string self_name = name();
  const std::string elem_name = mapper->types().type_name(static_cast<std::uint64_t>(elem));
  const std::string def = "*" + elem_name;
  const std::string links = "*" + offset_annotation(elem, elem_name);
  return "type " + (def != self_name ? self_name + " " : std::string()) + links;
}

bool GoPointerType::is_valid() const {
  return GoType::is_valid() && typ->size == mapper->ptr_size() && (typ->ptrdata == 0 || typ->ptrdata == mapper->ptr_size());
}

void GoPointerType::markup_own_fields(MarkupSession& s) {
  s.field_reference(*this, "elem", [&] { return Mapper::address_of(element().get()); });
}

void GoPointerType::markup_own_methods(MarkupSession& s) { s.markup(element(), false); }

// GoSliceType.

GoTypePtr GoSliceType::element() { return mapper->types().type(static_cast<std::uint64_t>(elem)); }

DataTypePtr GoSliceType::recover_data_type() {
  TypeManager& types = mapper->types();
  edit::TypeMaker& mk = mapper->maker();
  const DataTypePtr generic = types.generic_slice();
  DataTypePtr slice = mk.structure(types.category(*this), types.type_name(*this), mk.length(*generic));
  must(mk.replace_with(*slice, *generic));
  types.cache_recovered(*this, slice);
  const DataTypePtr element_dt = types.data_type(element());
  const DataTypePtr element_ptr = must(mk.pointer(element_dt));
  const auto first = mk.component(*generic, 0);
  if (!first) throw JavaError("IndexOutOfBoundsException", "0");
  must(mk.replace(*slice, 0, element_ptr, -1, first->name, first->comment));
  return slice;
}

bool GoSliceType::discover(std::set<std::uint64_t>& discovered) {
  if (!GoType::discover(discovered)) return false;
  if (GoTypePtr e = element()) e->discover(discovered);
  return true;
}

std::string GoSliceType::package_path_string() {
  const Mapper::Depth depth(*mapper);
  std::string pp = GoType::package_path_string();
  if (pp.empty()) {
    try {
      if (GoTypePtr e = element()) pp = e->package_path_string();
    } catch (const IoError&) {
    }
  }
  return pp;
}

std::optional<std::string> GoSliceType::structure_namespace() {
  const Mapper::Depth depth(*mapper);
  const std::string pp = package_path_string();
  if (!pp.empty()) return pp;
  GoTypePtr e = element();
  return e != nullptr ? e->structure_namespace() : GoType::structure_namespace();
}

std::string GoSliceType::type_decl_string() {
  const std::string self_name = name();
  GoTypePtr e = element();
  if (e == nullptr) throw JavaError("NullPointerException", "");
  const std::string elem_name = e->name();
  const std::string def = "[]" + elem_name;
  return "type " + (def != self_name ? self_name + " " : std::string()) + "[]" + offset_annotation(elem, elem_name);
}

bool GoSliceType::is_valid() const { return GoType::is_valid() && typ->size == mapper->ptr_size() * 3 && typ->ptrdata == mapper->ptr_size(); }

void GoSliceType::markup_own_fields(MarkupSession& s) {
  s.field_reference(*this, "elem", [&] { return Mapper::address_of(element().get()); });
}

void GoSliceType::markup_own_methods(MarkupSession& s) { s.markup(element(), false); }

// GoArrayType.

GoTypePtr GoArrayType::element() { return mapper->types().type(static_cast<std::uint64_t>(elem)); }

GoTypePtr GoArrayType::slice_type() { return mapper->types().type(static_cast<std::uint64_t>(slice)); }

DataTypePtr GoArrayType::recover_data_type() {
  TypeManager& types = mapper->types();
  edit::TypeMaker& mk = mapper->maker();
  const DataTypePtr element_dt = types.data_type(element());
  if (DataTypePtr self_dt = types.data_type(self.lock(), true)) return self_dt;
  if (element_dt == nullptr) throw JavaError("NullPointerException", "");
  if (0 <= len && len <= INT32_MAX) return must(mk.array(element_dt, static_cast<int>(len), -1));
  // A length past an int: a typedef of a one element array, named for it.
  const DataTypePtr one = must(mk.array(element_dt, 1, -1));
  return must(mk.typedef_type(category_of(*element_dt), ".invalid_arraysize_" + std::to_string(len) + "_" + edit::TypeMaker::name_of(*element_dt), one));
}

bool GoArrayType::discover(std::set<std::uint64_t>& discovered) {
  if (!GoType::discover(discovered)) return false;
  GoTypePtr e = element();
  GoTypePtr st = slice_type();
  if (e != nullptr) e->discover(discovered);
  if (st != nullptr) st->discover(discovered);
  return true;
}

std::string GoArrayType::package_path_string() {
  const Mapper::Depth depth(*mapper);
  std::string pp = GoType::package_path_string();
  if (pp.empty()) {
    try {
      if (GoTypePtr e = element()) pp = e->package_path_string();
    } catch (const IoError&) {
    }
  }
  return pp;
}

std::optional<std::string> GoArrayType::structure_namespace() {
  const Mapper::Depth depth(*mapper);
  const std::string pp = package_path_string();
  if (!pp.empty()) return pp;
  if (GoTypePtr e = element()) return e->structure_namespace();
  return GoType::structure_namespace();
}

std::string GoArrayType::type_decl_string() {
  const std::string self_name = typ->name();
  GoTypePtr e = element();
  const std::string elem_name = e != nullptr ? e->name() : "<missing type " + hex(static_cast<std::uint64_t>(elem)) + ">";
  const std::string def = "[" + std::to_string(len) + "]" + elem_name;
  return "type " + (def != self_name ? self_name + " " : std::string()) + "[" + std::to_string(len) + "]" + offset_annotation(elem, elem_name);
}

bool GoArrayType::is_valid() const {
  try {
    GoTypePtr e = const_cast<GoArrayType*>(this)->element();
    return e != nullptr && GoType::is_valid() && typ->size == e->typ->size * len;
  } catch (const IoError&) {
    return false;
  }
}

void GoArrayType::markup_own_fields(MarkupSession& s) {
  s.field_reference(*this, "elem", [&] { return Mapper::address_of(element().get()); });
  s.field_reference(*this, "slice", [&] { return Mapper::address_of(slice_type().get()); });
}

void GoArrayType::markup_own_methods(MarkupSession& s) {
  s.markup(element(), false);
  s.markup(slice_type(), false);
}

// GoChanType.

GoTypePtr GoChanType::element() { return mapper->types().type(static_cast<std::uint64_t>(elem)); }

DataTypePtr GoChanType::recover_data_type() {
  TypeManager& types = mapper->types();
  const DataTypePtr chan = types.find_data_type("runtime.hchan");
  if (chan == nullptr) return types.void_ptr();
  const DataTypePtr ptr = must(mapper->maker().pointer(chan));
  if (typ->size != mapper->maker().length(*ptr)) mapper->log.push_back("WARN Size mismatch between chan type and recovered type");
  return must(mapper->maker().typedef_type(types.category(*this), types.type_name(*this), ptr));
}

bool GoChanType::discover(std::set<std::uint64_t>& discovered) {
  if (!GoType::discover(discovered)) return false;
  if (GoTypePtr e = element()) e->discover(discovered);
  return true;
}

bool GoChanType::is_valid() const { return GoType::is_valid() && typ->size == mapper->ptr_size() && typ->ptrdata == mapper->ptr_size(); }

void GoChanType::markup_own_fields(MarkupSession& s) {
  s.field_reference(*this, "elem", [&] { return Mapper::address_of(element().get()); });
}

void GoChanType::markup_own_methods(MarkupSession& s) { s.markup(element(), false); }

// GoFuncType.

GoSlicePtr GoFuncType::param_list_slice() {
  auto out = std::make_shared<GoSlice>();
  out->mapper = mapper;
  out->array = static_cast<std::int64_t>(offset_end_of_full_type());
  out->len = param_count();
  out->cap = param_count();
  return out;
}

std::vector<GoTypePtr> GoFuncType::param_types() {
  std::vector<GoTypePtr> out;
  for (const std::uint64_t off : param_list_slice()->read_uint_list(mapper->ptr_size())) out.push_back(mapper->types().type_unchecked(mapper->data_address(off)));
  return out;
}

std::string GoFuncType::param_list_string() {
  try {
    const std::vector<GoTypePtr> params = param_types();
    if (in_count > static_cast<int>(params.size()) || in_count < 0) throw JavaError("IndexOutOfBoundsException", "");
    std::string out = "(";
    for (int i = 0; i < in_count; ++i) {
      if (params[static_cast<std::size_t>(i)] == nullptr) throw JavaError("NullPointerException", "");
      out += (i != 0 ? ", " : "") + params[static_cast<std::size_t>(i)]->name();
    }
    out += ")";
    const std::size_t outs = params.size() - static_cast<std::size_t>(in_count);
    if (outs > 0) {
      out += " ";
      if (outs > 1) out += "(";
      for (std::size_t i = 0; i < outs; ++i) {
        const GoTypePtr& p = params[static_cast<std::size_t>(in_count) + i];
        if (p == nullptr) throw JavaError("NullPointerException", "");
        out += (i != 0 ? ", " : "") + p->name();
      }
      if (outs > 1) out += ")";
    }
    return out;
  } catch (const IoError&) {
    return "(\?\?\?)";
  }
}

std::string GoFuncType::func_prototype_string(const std::optional<std::string>& name) {
  const std::string shown = name && name->find_first_not_of(" \t\r\n") != std::string::npos ? " " + *name : "";
  return "func" + shown + param_list_string();
}

DataTypePtr GoFuncType::function_signature() {
  const DataTypePtr dt = mapper->types().data_type(self.lock());
  DataTypePtr def;
  if (dt != nullptr && dt->kind == K::Pointer && dt->target != nullptr && dt->target->kind == K::Structure && dt->target->num_components > 1 &&
      !dt->target->components.empty()) {
    const auto first = mapper->maker().component(*dt->target, 0);
    if (first && first->type != nullptr && first->type->kind == K::Pointer && first->type->target != nullptr && first->type->target->kind == K::Function) def = first->type->target;
  }
  if (def == nullptr) throw IoError("Unable to extract function sig for " + to_string());
  edit::TypeMaker& mk = mapper->maker();
  std::vector<DataType::Parameter> args(def->parameters.begin() + (def->parameters.empty() ? 0 : 1), def->parameters.end());
  DataTypePtr sig = mk.function({}, def->name);
  sig->convention = def->convention;
  must(mk.set_return(*sig, def->target));
  mk.set_arguments(*sig, std::move(args));
  return sig;
}

DataTypePtr GoFuncType::recover_data_type() {
  TypeManager& types = mapper->types();
  edit::TypeMaker& mk = mapper->maker();
  const std::string name = types.type_name(*this);
  const Path cp = types.category(*this);
  DataTypePtr s = mk.structure(cp, name, static_cast<std::int32_t>(typ->size));
  const DataTypePtr ptr = must(mk.pointer(s));
  DataTypePtr def = mk.function(cp, name + "_F");
  must(mk.replace(*s, 0, must(mk.pointer(def)), -1, std::string("F"), std::nullopt));
  must(mk.add(*s, must(mk.array(types.data_type("uint8"), 0, -1)), -1, std::string("context"), std::nullopt));
  mk.set_default_packing(*s);
  types.cache_recovered(*this, ptr);
  const std::vector<GoTypePtr> params = param_types();
  if (in_count < 0 || in_count > static_cast<int>(params.size())) throw JavaError("IndexOutOfBoundsException", "");
  std::vector<DataType::Parameter> args;
  args.push_back(must(mk.parameter(std::string(kClosureContext), must(mk.pointer(s)), std::nullopt)));
  for (int i = 0; i < in_count; ++i) args.push_back(must(mk.parameter(std::nullopt, types.data_type(params[static_cast<std::size_t>(i)]), std::nullopt)));
  const std::size_t outs = params.size() - static_cast<std::size_t>(in_count);
  DataTypePtr ret;
  if (outs == 0) {
    ret = mk.builtin("VoidDataType");
  } else if (outs == 1) {
    ret = types.data_type(params.back());
  } else {
    std::vector<DataTypePtr> types_out;
    for (std::size_t i = static_cast<std::size_t>(in_count); i < params.size(); ++i) types_out.push_back(types.data_type(params[i]));
    ret = types.func_multi_return(types_out);
  }
  mk.set_arguments(*def, std::move(args));
  must(mk.set_return(*def, ret));
  return ptr;
}

bool GoFuncType::discover(std::set<std::uint64_t>& discovered) {
  if (!GoType::discover(discovered)) return false;
  for (const GoTypePtr& p : param_types()) {
    if (p != nullptr) p->discover(discovered);
  }
  return true;
}

std::string GoFuncType::type_decl_string() {
  const std::string base = symbol_name().base_type_name();
  const std::string decl = func_prototype_string(std::nullopt);
  return base.starts_with("func(") ? "type " + decl : "type " + base + " " + decl;
}

bool GoFuncType::is_valid() const { return GoType::is_valid() && typ->size == mapper->ptr_size() && typ->ptrdata == mapper->ptr_size(); }

void GoFuncType::additional_markup(MarkupSession& s) {
  GoType::additional_markup(s);
  param_list_slice()->markup_array(*structure_label() + "_paramlist", structure_namespace(), mapper->require_mapping("GoBaseType").structure, true, s);
}

void GoFuncType::markup_own_methods(MarkupSession& s) { s.markup(param_types(), false); }

// GoInterfaceType.

GoNamePtr GoInterfaceType::pkg_path() { return mapper->go_name(static_cast<std::uint64_t>(pkgpath)); }

std::vector<GoIMethodPtr> GoInterfaceType::methods() { return mhdr->read_list<GoIMethod>(); }

DataTypePtr GoInterfaceType::specialized_itab(const Path& category, const std::string& name) {
  edit::TypeMaker& mk = mapper->maker();
  const DataTypePtr generic = mapper->require_mapping("GoItab").structure;
  DataTypePtr itab = mk.structure(category, name + "_itab", 0);
  must(mk.replace_with(*itab, *generic));
  const Mapping::Field* fun = mapper->require_mapping("GoItab").field("fun");
  if (fun == nullptr || !fun->dtc) throw IoError("Java field name not found: fun");
  must(mk.delete_component(*itab, fun->dtc->ordinal));
  Path funcs_cp = category;
  funcs_cp.push_back(itab->name + "_funcs");
  for (const GoIMethodPtr& m : methods()) {
    DataTypePtr def = m->function_definition(false);
    if (def == nullptr) throw JavaError("NullPointerException", "");
    def->category = funcs_cp;
    def->name = m->get_name();
    must(mk.add(*itab, must(mk.pointer(def)), -1, m->get_name(), std::nullopt));
    def->convention = mapper->default_cc().value_or("unknown");
  }
  return itab;
}

DataTypePtr GoIMethod::function_definition(bool generic) {
  std::shared_ptr<GoFuncType> func = type();
  if (func == nullptr) return nullptr;
  DataTypePtr def = func->function_signature();
  TypeManager& types = mapper->types();
  edit::TypeMaker& mk = mapper->maker();
  std::vector<DataType::Parameter> params = def->parameters;
  params.insert(params.begin(), must(mk.parameter(std::string(kReceiverParam), types.void_ptr(), std::nullopt)));
  if (generic) params.insert(params.begin() + 1, must(mk.parameter(std::string(kGenericsParam), types.generic_dict(), std::nullopt)));
  mk.set_arguments(*def, std::move(params));
  return def;
}

std::string GoInterfaceType::method_list_string() {
  std::string out;
  for (const GoIMethodPtr& m : methods()) {
    if (!out.empty()) out += "\n";
    std::shared_ptr<GoFuncType> func = m->type();
    out += m->get_name() + (func != nullptr ? func->param_list_string() : std::string("(\?\?\?)"));
  }
  return out;
}

std::string GoInterfaceType::implementers_string() {
  std::string out;
  for (const GoItabPtr& itab : mapper->types().types_implementing(*this)) {
    if (!out.empty()) out += "\n";
    try {
      GoTypePtr t = itab->type();
      if (t == nullptr) throw JavaError("NullPointerException", "");
      out += address_annotation(t->address(), t->fully_qualified_name());
      out += address_annotation(itab->address(), "[itab]");
    } catch (const IoError&) {
      out += "bad type info";
    }
  }
  return out;
}

std::string GoInterfaceType::to_string() {
  std::string s = GoType::to_string();
  const std::string impl = implementers_string();
  if (!impl.empty()) s += "\n\n// Implemented by:\n" + impl;
  return s;
}

DataTypePtr GoInterfaceType::recover_data_type() {
  TypeManager& types = mapper->types();
  edit::TypeMaker& mk = mapper->maker();
  const DataTypePtr generic = mapper->require_mapping("GoIface").structure;
  const Path cp = types.category(*this);
  const std::string name = types.type_name(*this);
  DataTypePtr iface = mk.structure(cp, name, mk.length(*generic));
  must(mk.replace_with(*iface, *generic));
  types.cache_recovered(*this, iface);
  const DataTypePtr itab = specialized_itab(cp, name);
  const auto first = mk.component(*iface, 0);
  if (!first) throw JavaError("IndexOutOfBoundsException", "0");
  must(mk.replace(*iface, 0, must(mk.pointer(itab)), -1, first->name, std::nullopt));
  return iface;
}

bool GoInterfaceType::discover(std::set<std::uint64_t>& discovered) {
  if (!GoType::discover(discovered)) return false;
  for (const GoIMethodPtr& m : methods()) {
    if (auto t = m->type()) t->discover(discovered);
  }
  return true;
}

bool GoInterfaceType::is_valid() const { return GoType::is_valid() && typ->size == mapper->ptr_size() * 2 && typ->ptrdata == mapper->ptr_size() * 2; }

void GoInterfaceType::additional_markup(MarkupSession& s) {
  GoType::additional_markup(s);
  mhdr->markup_array(*structure_label() + "_methods", structure_namespace(), mapper->require_mapping("GoIMethod").structure, false, s);
  mhdr->markup_array_elements<GoIMethod>(s);
}

void GoInterfaceType::markup_own_fields(MarkupSession& s) {
  s.field_reference(*this, "pkgpath", [&] { return Mapper::address_of(pkg_path().get()); });
}

void GoInterfaceType::markup_own_methods(MarkupSession& s) { s.markup(pkg_path(), false); }

// GoMapType.

GoTypePtr GoMapType::key_type() { return mapper->types().type(static_cast<std::uint64_t>(key)); }
GoTypePtr GoMapType::element() { return mapper->types().type(static_cast<std::uint64_t>(elem)); }
GoTypePtr GoMapType::bucket_type() { return bucket != 0 ? mapper->types().type(static_cast<std::uint64_t>(bucket)) : nullptr; }
GoTypePtr GoMapType::group_type() { return group != 0 ? mapper->types().type(static_cast<std::uint64_t>(group)) : nullptr; }

DataTypePtr GoMapType::recover_data_type() {
  TypeManager& types = mapper->types();
  const DataTypePtr hmap = types.find_data_type("runtime.hmap");
  if (hmap == nullptr) return types.void_ptr();
  const DataTypePtr ptr = must(mapper->maker().pointer(hmap));
  if (typ->size != mapper->maker().length(*ptr)) mapper->log.push_back("WARN Size mismatch between map type and recovered type");
  return must(mapper->maker().typedef_type(types.category(*this), types.type_name(*this), ptr));
}

bool GoMapType::discover(std::set<std::uint64_t>& discovered) {
  if (!GoType::discover(discovered)) return false;
  GoTypePtr k = key_type();
  GoTypePtr e = element();
  GoTypePtr b = bucket_type();
  if (k != nullptr) k->discover(discovered);
  if (e != nullptr) e->discover(discovered);
  if (b != nullptr) b->discover(discovered);
  return true;
}

std::string GoMapType::type_decl_string() {
  const std::string self_name = name();
  GoTypePtr k = key_type();
  GoTypePtr e = element();
  if (k == nullptr || e == nullptr) throw JavaError("NullPointerException", "");
  const std::string key_name = k->name(), elem_name = e->name();
  const std::string def = "map[" + key_name + "]" + elem_name;
  const std::string links = "map[" + offset_annotation(key, key_name) + "]" + offset_annotation(elem, elem_name);
  return "type " + (def != self_name ? self_name + " " : std::string()) + links;
}

bool GoMapType::is_valid() const { return GoType::is_valid() && typ->size == mapper->ptr_size() && typ->ptrdata == mapper->ptr_size(); }

void GoMapType::markup_own_fields(MarkupSession& s) {
  s.field_reference(*this, "key", [&] { return Mapper::address_of(key_type().get()); });
  s.field_reference(*this, "elem", [&] { return Mapper::address_of(element().get()); });
  if (mapping->field("bucket")) s.field_reference(*this, "bucket", [&] { return Mapper::address_of(bucket_type().get()); });
  if (mapping->field("group")) s.field_reference(*this, "group", [&] { return Mapper::address_of(group_type().get()); });
}

void GoMapType::markup_own_methods(MarkupSession& s) {
  s.markup(element(), false);
  s.markup(group_type(), false);
  s.markup(bucket_type(), false);
  s.markup(key_type(), false);
}

// GoStructType.

GoNamePtr GoStructType::pkg_path() { return mapper->go_name(static_cast<std::uint64_t>(pkg_path_ptr)); }

std::vector<GoStructFieldPtr> GoStructType::get_fields() { return fields->read_list<GoStructField>(); }

std::string GoStructType::package_path_string() {
  std::string s = GoType::package_path_string();
  if (s.empty()) {
    try {
      if (GoNamePtr p = pkg_path()) s = p->get_name();
    } catch (const IoError&) {
    }
  }
  return s;
}

std::uint64_t GoStructType::end_of_type_info() { return static_cast<std::uint64_t>(fields->array_end(mapper->require_mapping("GoStructField"))); }

std::string GoStructType::type_decl_string() {
  // "// size: N\ntype NAME struct {\n" then each field's line indented (String.indent(2)), then "}".
  std::string fields_text;
  for (const GoStructFieldPtr& field : get_fields()) {
    GoTypePtr ft = field->type();
    if (ft == nullptr) throw JavaError("NullPointerException", "");
    const std::int64_t size = ft->typ->size;
    fields_text += "  " + field->get_name() + " " + ft->name() + " // " + std::to_string(field->offset) + ".." + std::to_string(field->offset + size) + "\n";
  }
  return "// size: " + std::to_string(typ->size) + "\ntype " + typ->name() + " struct {\n" + fields_text + "}";
}

DataTypePtr GoStructType::recover_data_type() {
  TypeManager& types = mapper->types();
  edit::TypeMaker& mk = mapper->maker();
  DataTypePtr s = mk.structure(types.category(*this), types.type_name(*this), static_cast<std::int32_t>(typ->size));
  types.cache_recovered(*this, s);
  std::vector<GoStructFieldPtr> skipped;
  for (const GoStructFieldPtr& field : get_fields()) {
    GoTypePtr ft = field->type();
    if (ft == nullptr) throw JavaError("NullPointerException", "");
    const std::int64_t size = ft->typ->size;
    if (size == 0) {
      skipped.push_back(field);
      continue;
    }
    const DataTypePtr fdt = types.data_type(ft);
    auto r = mk.replace_at_offset(*s, static_cast<std::int32_t>(field->offset), fdt, static_cast<std::int32_t>(size), field->get_name(), std::nullopt);
    if (!r) mapper->log.push_back("WARN Failed to add field to Go recovered struct: " + debug_id());
  }
  for (const GoStructFieldPtr& field : skipped) {
    // getDefinedComponentAtOrAfterOffset: its comment added to.
    DataType::Component* at = nullptr;
    for (DataType::Component& c : s->components) {
      if (c.offset >= static_cast<int>(field->offset)) {
        at = &c;
        break;
      }
    }
    GoTypePtr ft = field->type();
    if (at != nullptr) {
      std::string comment = at->comment ? *at->comment + "\n" : std::string();
      comment += "Omitted zero-len field: " + field->get_name() + "=" + ft->name();
      at->comment = comment;
    }
  }
  // DWARFUtil.packCompositeIfPossible.
  if (!s->zero_length() && !s->components.empty()) {
    DataTypePtr copy = must(mk.copy(*s));
    mk.set_default_packing(*copy);
    bool same = mk.length(*copy) == mk.length(*s) && copy->components.size() == s->components.size();
    for (std::size_t i = 0; same && i < s->components.size(); ++i) {
      const DataType::Component& pre = s->components[i];
      const DataType::Component& post = copy->components[i];
      const bool pre_bits = pre.type->kind == K::BitField, post_bits = post.type->kind == K::BitField;
      same = pre.offset == post.offset && pre.length == post.length && pre_bits == post_bits;
    }
    if (same) mk.set_default_packing(*s);
  }
  return s;
}

bool GoStructType::discover(std::set<std::uint64_t>& discovered) {
  if (!GoType::discover(discovered)) return false;
  for (const GoStructFieldPtr& f : get_fields()) {
    GoTypePtr t = f->type();
    if (t == nullptr) throw JavaError("NullPointerException", "");
    t->discover(discovered);
  }
  return true;
}

bool GoStructType::is_valid() const { return GoType::is_valid() && fields->is_full(); }

bool GoStructType::is_closure_context_type() {
  const std::string n = name();
  return n.size() > 20 && n.starts_with("struct { F uintptr; ") && n[20] != 'R';
}

bool GoStructType::is_method_wrapper_context_type() { return name().starts_with("struct { F uintptr; R"); }

void GoStructType::additional_markup(MarkupSession& s) {
  GoType::additional_markup(s);
  fields->markup_array(*structure_label() + "_fields", structure_namespace(), mapper->require_mapping("GoStructField").structure, false, s);
  fields->markup_array_elements<GoStructField>(s);
}

void GoStructType::markup_own_fields(MarkupSession& s) {
  s.field_reference(*this, "pkgPath", [&] { return Mapper::address_of(pkg_path().get()); });
}

void GoStructType::markup_own_methods(MarkupSession& s) { s.markup(pkg_path(), false); }

// GoTypeManager.

TypeManager::TypeManager(Mapper& g, const fg::ApiSnapshot& snapshot) : g_(g), snapshot_(snapshot), ptr_size_(g.ptr_size()) {
  void_ptr_ = must(g.maker().pointer(g.maker().builtin("VoidDataType")));
}

void TypeManager::init() {
  edit::TypeMaker& mk = g_.maker();
  generic_dict_ = must(mk.pointer(must(mk.pointer(find_data_type("uintptr")))));
  std::set<std::uint64_t> discovered;
  for (const GoModuledataPtr& module : g_.modules()) {
    for (const Address& a : module->type_list()) {
      g_.check_canceled();
      GoTypePtr t = type_unchecked(a);
      if (t != nullptr) {
        try {
          t->discover(discovered);
        } catch (const IoError&) {
          g_.log.push_back("WARN Failed to recurse into Go type " + program::ghidra_address_string(t->address(), {}, false));
        }
      } else {
        g_.log.push_back("WARN Failed to read Go type at " + program::ghidra_address_string(a, {}, false));
      }
    }
    for (const GoItabPtr& itab : module->itabs()) {
      g_.check_canceled();
      TypeRec* rec = rec_for(itab->type());
      rec->has_interfaces = true;
      rec->interfaces.push_back(itab);
      TypeRec* iface = rec_for(itab->interface_type());
      iface->has_interfaces = true;
      iface->interfaces.push_back(itab);
      itab->discover(discovered);
    }
    find_unindexed_closure_struct_types();
  }
  g_.log.push_back("INFO Found " + std::to_string(by_offset_.size()) + " Go types");
}

std::uint64_t TypeManager::aligned_end_of_type_info(GoType& t, int align) {
  try {
    return aligned(t.end_of_type_info(), static_cast<std::uint64_t>(align));
  } catch (const IoError&) {
    return t.type_offset();
  }
}

void TypeManager::find_unindexed_closure_struct_types() {
  int found = 0;
  const int align = ptr_size_;
  const std::int64_t min_size = g_.require_mapping("GoStructType").length(g_.maker());
  std::vector<std::pair<std::uint64_t, std::uint64_t>> ranges;
  for (const auto& [offset, rec] : by_offset_) ranges.emplace_back(offset, aligned_end_of_type_info(*rec->type, align));
  for (std::size_t i = 1; i + 1 < ranges.size(); ++i) {
    g_.check_canceled();
    const auto& t1 = ranges[i];
    const auto& t2 = ranges[i + 1];
    std::uint64_t gap = t1.second;
    while (static_cast<std::int64_t>(t2.first - gap) > min_size) {
      GoTypePtr t = read_type_unchecked(gap);
      if (t == nullptr) {
        gap += static_cast<std::uint64_t>(align);
        continue;
      }
      (void)rec_for(t);
      gap = aligned_end_of_type_info(*t, align);
      ++found;
    }
  }
  g_.log.push_back("INFO Discovered " + std::to_string(found) + " unindexed Go types");
}

TypeManager::TypeRec* TypeManager::rec_for(const GoTypePtr& t) {
  if (t == nullptr) throw JavaError("NullPointerException", "");
  const std::uint64_t offset = t->start;
  if (const auto it = by_offset_.find(offset); it != by_offset_.end()) return it->second;
  std::string name = t->fully_qualified_name();
  TypeRec* prev = nullptr;
  if (const auto it = by_name_.find(name); it != by_name_.end()) prev = it->second;
  if (prev != nullptr && prev->recovered != nullptr) {
    prev->type = t;
    by_offset_.emplace(offset, prev);
    offset_order_.push_back(offset);
    return prev;
  }
  if (prev != nullptr && prev->type != nullptr && !prev->type->is_bridge()) {
    ++prev->conflicts;
    name += ".conflict" + std::to_string(prev->conflicts);
  }
  storage_.push_back(std::make_unique<TypeRec>());
  TypeRec* rec = storage_.back().get();
  rec->name = name;
  rec->type = t;
  by_offset_.emplace(offset, rec);
  offset_order_.push_back(offset);
  by_name_.insert_or_assign(name, rec);
  return rec;
}

TypeManager::TypeRec* TypeManager::rec_for(std::uint64_t offset, bool cache_only) {
  if (offset == 0) return nullptr;
  if (const auto it = by_offset_.find(offset); it != by_offset_.end()) return it->second;
  if (cache_only) return nullptr;
  return rec_for(read_type(offset));
}

std::vector<GoTypePtr> TypeManager::all_types() const {
  std::vector<GoTypePtr> out;
  for (const auto& [offset, rec] : by_offset_) out.push_back(rec->type);
  return out;
}

GoTypePtr TypeManager::read_type(std::uint64_t offset) { return read_go_type(g_, offset); }

GoTypePtr TypeManager::read_type_unchecked(std::uint64_t offset) {
  try {
    return read_type(offset);
  } catch (const IoError&) {
    return nullptr;
  }
}

bool TypeManager::has_go_type(const std::string& name) const {
  const auto it = by_name_.find(name);
  return it != by_name_.end() && it->second->type != nullptr;
}

GoTypePtr TypeManager::find_go_type(const std::string& name) {
  TypeRec* rec = find_rec(name);
  if (rec == nullptr) missing_.insert(name);
  return rec != nullptr ? rec->type : nullptr;
}

DataTypePtr TypeManager::find_data_type(const std::string& name) { return data_type(find_rec(name)); }

DataTypePtr TypeManager::data_type(const std::string& name) {
  TypeRec* rec = find_rec(name);
  if (rec == nullptr || rec->recovered == nullptr) throw IoError("Unknown Go data type: " + name);
  return rec->recovered;
}

DataTypePtr TypeManager::data_type(TypeRec* rec) {
  const Mapper::Depth depth(g_);
  if (rec == nullptr) return nullptr;
  if (rec->recovered == nullptr) {
    if (rec->type == nullptr) throw JavaError("NullPointerException", "");
    rec->recovered = rec->type->recover_data_type();
  }
  return rec->recovered;
}

DataTypePtr TypeManager::data_type(const GoTypePtr& t, bool cache_only) {
  const Mapper::Depth depth(g_);
  if (t == nullptr) return nullptr;
  if (t->is_bridge()) return t->recover_data_type();
  TypeRec* rec = rec_for(t);
  if (rec->recovered == nullptr && !cache_only) rec->recovered = t->recover_data_type();
  return rec->recovered;
}

TypeManager::TypeRec* TypeManager::new_rec_from_dt(const std::string& name, const DataTypePtr& dt) {
  storage_.push_back(std::make_unique<TypeRec>());
  TypeRec* rec = storage_.back().get();
  rec->recovered = dt;
  rec->name = name;
  by_name_.insert_or_assign(name, rec);
  return rec;
}

TypeManager::TypeRec* TypeManager::cache_data_type(const std::string& name, const DataTypePtr& dt) {
  if (by_name_.contains(name)) throw IoError("tried to cache data type already exists: " + name);
  return new_rec_from_dt(name, dt);
}

void TypeManager::cache_recovered(GoType& t, const DataTypePtr& dt) {
  GoTypePtr self = t.self.lock();
  rec_for(self)->recovered = dt;
}

TypeManager::TypeRec* TypeManager::find_rec(const std::string& type_name) {
  // A snapshot whose "interface {}" is an interface definition has convertIfaceDef look itself up
  // without end: Java's StackOverflowError, kept as an error rather than a crash.
  struct Depth {
    int& d;
    explicit Depth(int& v) : d(v) {
      if (++d > kMaxFindDepth) {
        --d;
        throw JavaError("StackOverflowError", std::string(kStackOverflow));
      }
    }
    ~Depth() { --d; }
  } depth(find_depth_);
  static const std::map<std::string, std::string> kAliases = {{"byte", "uint8"}, {"rune", "int32"}};
  const std::string name = kAliases.contains(type_name) ? kAliases.at(type_name) : type_name;
  if (const auto it = by_name_.find(name); it != by_name_.end()) return it->second;
  const SymbolName symbol = SymbolName::parse_type_name(name, std::nullopt);
  if (const auto parts = split_type_name(name)) {
    const auto& [prefix, sub_name] = *parts;
    TypeRec* sub = nullptr;
    try {
      sub = find_rec(sub_name);
    } catch (const IoError&) {
      g_.log.push_back("WARN Failed to get subtype '" + sub_name + "' in " + name);
    }
    const DataTypePtr sub_dt = sub != nullptr ? sub->recovered : nullptr;
    if (prefix == "[]") return new_rec_from_dt(name, specialized_slice(symbol, sub_dt));
    if (prefix == "*") return new_rec_from_dt(name, must(g_.maker().pointer(sub_dt)));
    if (prefix.starts_with('[') && prefix.ends_with(']')) {
      if (sub_dt == nullptr) return nullptr;
      return new_rec_from_dt(name, must(g_.maker().array(sub_dt, array_size(prefix), -1)));
    }
    throw IoError("Unknown type prefix: " + name);
  }
  if (name.starts_with("map[")) return new_rec_from_dt(name, specialized_map(name));
  if (const auto element = chan_element(name)) return new_rec_from_dt(name, specialized_chan(name, *element));
  const int kind = parse_kind(name);
  if (kind_is_primitive(kind)) return make_basic_type(symbol, kind);
  if (const fg::TypeDef* def = snapshot_.type_def(name)) return convert_typedef(symbol, *def);
  return nullptr;
}

TypeManager::TypeRec* TypeManager::convert_typedef(const SymbolName& name, const fg::TypeDef& def) {
  switch (def.kind) {
    case fg::TypeDef::Kind::Basic: {
      const int kind = parse_kind(def.data_type.value_or("null"));
      return make_basic_type(name, kind);
    }
    case fg::TypeDef::Kind::Alias: return convert_alias(name, def);
    case fg::TypeDef::Kind::Struct: return convert_struct(name, def);
    case fg::TypeDef::Kind::FuncType: return convert_func(name, def);
    case fg::TypeDef::Kind::Interface: return convert_iface(name);
  }
  throw IoError("Go unhandled type definition");
}

TypeManager::TypeRec* TypeManager::convert_func(const SymbolName& name, const fg::TypeDef& def) {
  edit::TypeMaker& mk = g_.maker();
  const Path cp = category(name);
  const std::string n = name.str();
  DataTypePtr s = mk.structure(cp, n, 0);
  const DataTypePtr ptr = must(mk.pointer(s));
  DataTypePtr fd = mk.function(cp, n + "_F");
  must(mk.add(*s, must(mk.pointer(fd)), -1, std::string("F"), std::nullopt));
  must(mk.add(*s, must(mk.array(data_type("uint8"), 0, -1)), -1, std::string("context"), std::nullopt));
  mk.set_default_packing(*s);
  TypeRec* result = cache_data_type(n, ptr);
  std::vector<DataType::Parameter> params;
  params.push_back(must(mk.parameter(std::string(kClosureContext), ptr, std::nullopt)));
  for (const fg::NameTypePair& p : def.params) params.push_back(must(mk.parameter(p.name, find_data_type(p.data_type.value_or("null")), std::nullopt)));
  DataTypePtr ret;
  if (def.results.empty()) {
    ret = mk.builtin("VoidDataType");
  } else if (def.results.size() == 1) {
    ret = find_data_type(def.results.front().data_type.value_or("null"));
  } else {
    std::vector<DataTypePtr> outs;
    for (const fg::NameTypePair& r : def.results) {
      DataTypePtr dt = find_data_type(r.data_type.value_or("null"));
      if (dt == nullptr) dt = mk.structure(cp, ".missing_" + r.data_type.value_or("null"), 0);
      outs.push_back(dt);
    }
    ret = func_multi_return(outs);
  }
  mk.set_arguments(*fd, std::move(params));
  must(mk.set_return(*fd, ret));
  return result;
}

TypeManager::TypeRec* TypeManager::convert_iface(const SymbolName& name) {
  TypeRec* base = find_rec("interface {}");
  if (base == nullptr) throw IoError("Missing type info for base interface {}");
  const std::string n = name.str();
  if (base->name == n) return base;
  return new_rec_from_dt(n, must(g_.maker().typedef_type(category(name), n, base->recovered)));
}

TypeManager::TypeRec* TypeManager::make_basic_type(const SymbolName& name, int kind) {
  DataTypePtr plain = recover_plain(kind);
  if (plain == nullptr) throw IoError("Bad Go basic type " + std::string(kind_name(kind)));
  const Path cp = category(name);
  const std::string n = name.str();
  if (category_of(*plain) != cp || edit::TypeMaker::name_of(*plain) != n) plain = must(g_.maker().typedef_type(cp, n, plain));
  return new_rec_from_dt(n, plain);
}

TypeManager::TypeRec* TypeManager::convert_alias(const SymbolName& name, const fg::TypeDef& def) {
  const DataTypePtr target = find_data_type(def.target.value_or("null"));
  if (target == nullptr) throw IoError("Bad Go type alias GoAliasDef [Target=" + def.target.value_or("null") + "]");
  return new_rec_from_dt(name.str(), must(g_.maker().typedef_type(category(name), name.str(), target)));
}

TypeManager::TypeRec* TypeManager::convert_struct(const SymbolName& name, const fg::TypeDef& def) {
  edit::TypeMaker& mk = g_.maker();
  const std::string n = name.str();
  const auto [len, struct_align] = length_of(def);
  DataTypePtr s = mk.structure(category(name), n, len);
  must(mk.set_explicit_min_alignment(*s, struct_align));
  // The sized structure goes in first, so the fields can refer back to it.
  storage_.push_back(std::make_unique<TypeRec>());
  TypeRec* rec = storage_.back().get();
  rec->name = n;
  rec->recovered = s;
  by_name_.insert_or_assign(n, rec);
  DataTypePtr packed = mk.structure(s->category, s->name, 0);
  mk.set_default_packing(*packed);
  for (std::size_t i = 0; i < def.fields.size(); ++i) {
    const fg::NameTypePair& f = def.fields[i];
    DataTypePtr dt = find_data_type(f.data_type.value_or("null"));
    if (dt == nullptr) {
      dt = find_data_type(f.data_type.value_or("null"));
      throw IoError("Failed to get type for field [" + std::to_string(i) + " " + f.name.value_or("null") + ": " + f.data_type.value_or("null") + "] in " + n);
    }
    must(mk.add(*packed, dt, -1, f.name, std::nullopt));
  }
  if (mk.length(*packed) != mk.length(*s)) {
    throw IoError("Go type struct definition changed size when packing: " + n + " " + std::to_string(mk.length(*s)) + "->" + std::to_string(mk.length(*packed)));
  }
  must(mk.replace_with(*s, *packed));
  return rec;
}

std::vector<GoTypePtr> TypeManager::closure_types() const {
  std::vector<GoTypePtr> out;
  for (const std::uint64_t offset : offset_hash_order()) {
    const TypeRec* rec = by_offset_.at(offset);
    auto st = std::dynamic_pointer_cast<GoStructType>(rec->type);
    if (st != nullptr && st->is_closure_context_type()) out.push_back(rec->type);
  }
  return out;
}

std::vector<GoTypePtr> TypeManager::method_wrapper_closure_types() const {
  std::vector<GoTypePtr> out;
  for (const std::uint64_t offset : offset_hash_order()) {
    const TypeRec* rec = by_offset_.at(offset);
    auto st = std::dynamic_pointer_cast<GoStructType>(rec->type);
    if (st != nullptr && st->is_method_wrapper_context_type()) out.push_back(rec->type);
  }
  return out;
}

std::vector<std::uint64_t> TypeManager::offset_hash_order() const {
  // typeOffsetIndex.values(): a HashMap<Long, TypeRec>'s order, by Long.hashCode.
  std::vector<std::int32_t> hashes;
  for (const std::uint64_t o : offset_order_) hashes.push_back(static_cast<std::int32_t>(static_cast<std::uint32_t>(o ^ (o >> 32))));
  std::vector<std::uint64_t> out;
  for (const std::size_t i : program::java_hash_set_order(hashes)) out.push_back(offset_order_[i]);
  return out;
}

GoTypePtr TypeManager::type(std::uint64_t offset, bool cache_only) {
  TypeRec* rec = rec_for(offset, cache_only);
  return rec != nullptr ? rec->type : nullptr;
}

GoTypePtr TypeManager::type_unchecked(Address a) {
  try {
    return type(a.offset, false);
  } catch (const IoError&) {
    return nullptr;
  }
}

std::string TypeManager::type_name(std::uint64_t offset) {
  try {
    if (TypeRec* rec = rec_for(offset, false)) return rec->name;
  } catch (const IoError&) {
  }
  return "unknown_type_" + hex(offset);
}

std::vector<GoItabPtr> TypeManager::interfaces_implemented_by(GoType& t) {
  TypeRec* rec = rec_for(t.self.lock());
  std::vector<GoItabPtr> out;
  for (const GoItabPtr& itab : rec->interfaces) {
    if (itab->type_ == static_cast<std::int64_t>(t.type_offset())) out.push_back(itab);
  }
  return out;
}

std::vector<GoItabPtr> TypeManager::types_implementing(GoInterfaceType& t) {
  TypeRec* rec = rec_for(t.self.lock());
  std::vector<GoItabPtr> out;
  for (const GoItabPtr& itab : rec->interfaces) {
    if (itab->inter == static_cast<std::int64_t>(t.type_offset())) out.push_back(itab);
  }
  return out;
}

GoTypePtr TypeManager::resolve_type_off(std::uint64_t ptr_in_module, std::int64_t off) {
  if (off == 0 || off == 0xffffffffLL || off == -1) return nullptr;
  GoModuledata* module = g_.containing_module(ptr_in_module);
  if (module == nullptr) throw JavaError("NullPointerException", "");
  return type(static_cast<std::uint64_t>(module->types + off), false);
}

void TypeManager::recover_ghidra_data_types() {
  // Each record without a type yet, in offset order: its type recovered and, unless one is at its
  // path already, added with the default conflict handler.
  std::vector<TypeRec*> recs;
  for (const auto& [offset, rec] : by_offset_) recs.push_back(rec);
  for (TypeRec* rec : recs) {
    g_.check_canceled();
    if (rec->recovered != nullptr || rec->type == nullptr) continue;
    rec->recovered = rec->type->recover_data_type();
    const DataTypePtr dt = rec->recovered;
    DataTypePtr existing;
    g_.edit([&]() -> Result<void> {
      auto found = g_.maker().find(category_of(*dt), edit::TypeMaker::name_of(*dt));
      if (!found) return std::unexpected(found.error());
      existing = *found;
      return {};
    });
    if (existing == nullptr) (void)g_.resolve(dt);
  }
}

void TypeManager::markup_go_types(MarkupSession& s) {
  for (const GoTypePtr& t : all_types()) {
    g_.check_canceled();
    s.markup(t, false);
  }
}

Path TypeManager::category(GoType& t) {
  Path cp = kRecoveredCategory;
  try {
    const std::optional<std::string> ns = t.structure_namespace();
    if (ns && !ns->empty()) cp.push_back(*ns);
  } catch (const IoError&) {
  }
  return cp;
}

Path TypeManager::category(const SymbolName& name) {
  Path cp = kRecoveredCategory;
  if (name.package_path && !name.package_path->empty()) cp.push_back(*name.package_path);
  return cp;
}

DataTypePtr TypeManager::recover_plain(int kind) {
  edit::TypeMaker& mk = g_.maker();
  switch (kind) {
    case kBool: return mk.builtin("BooleanDataType");
    case kFloat32: return must(mk.float_type(4, false));
    case kFloat64: return must(mk.float_type(8, false));
    case kInt: return must(mk.signed_integer(ptr_size_, true));
    case kInt8: return mk.builtin("Int8TDataType");
    case kInt16: return mk.builtin("Int16TDataType");
    case kInt32: return mk.builtin("Int32TDataType");
    case kInt64: return mk.builtin("Int64TDataType");
    case kUint: return must(mk.unsigned_integer(ptr_size_, true));
    case kUint8: return mk.builtin("UInt8TDataType");
    case kUint16: return mk.builtin("UInt16TDataType");
    case kUint32: return mk.builtin("UInt32TDataType");
    case kUint64: return mk.builtin("UInt64TDataType");
    case kUintptr: return mk.builtin("UnsignedPointerSizedIntegerDataType");
    case kString: return build_string_struct();
    case kPointer:
    case kUnsafePointer: return void_ptr_;
    default: return nullptr;
  }
}

DataTypePtr TypeManager::build_string_struct() {
  edit::TypeMaker& mk = g_.maker();
  DataTypePtr s = mk.structure(kRecoveredCategory, "string", 0);
  mk.set_default_packing(*s);
  must(mk.add(*s, must(mk.pointer(mk.builtin("CharDataType"))), -1, std::string("str"), std::nullopt));
  must(mk.add(*s, recover_plain(kInt), -1, std::string("len"), std::nullopt));
  return s;
}

DataTypePtr TypeManager::specialized_map(const std::string& name) {
  try {
    const SymbolName symbol = SymbolName::parse_type_name(name);
    const DataTypePtr hmap = find_data_type("runtime.hmap");
    if (hmap != nullptr && hmap->kind == K::Structure) return must(g_.maker().typedef_type(category(symbol), name, must(g_.maker().pointer(hmap))));
  } catch (const IoError&) {
  }
  return void_ptr_;
}

DataTypePtr TypeManager::specialized_chan(const std::string& name, const std::string& element) {
  try {
    const DataTypePtr hchan = find_data_type("runtime.hchan");
    if (hchan != nullptr && hchan->kind == K::Structure) {
      const SymbolName symbol = SymbolName::parse_type_name(element);
      return must(g_.maker().typedef_type(category(symbol), name, must(g_.maker().pointer(hchan))));
    }
  } catch (const IoError&) {
  }
  return void_ptr_;
}

DataTypePtr TypeManager::generic_slice() {
  const SymbolName name = SymbolName::parse_type_name("runtime.slice");
  try {
    const DataTypePtr found = find_data_type(name.str());
    if (found != nullptr && found->kind == K::Structure) return found;
  } catch (const IoError&) {
  }
  edit::TypeMaker& mk = g_.maker();
  DataTypePtr s = mk.structure(category(name), name.str(), 0);
  mk.set_default_packing(*s);
  must(mk.add(*s, void_ptr_, -1, std::string("array"), std::nullopt));
  must(mk.add(*s, find_data_type("int"), -1, std::string("len"), std::nullopt));
  must(mk.add(*s, find_data_type("int"), -1, std::string("cap"), std::nullopt));
  return s;
}

DataTypePtr TypeManager::specialized_slice(const SymbolName& name, const DataTypePtr& element) {
  edit::TypeMaker& mk = g_.maker();
  const DataTypePtr generic = generic_slice();
  DataTypePtr slice = mk.structure(category(name), name.str(), mk.length(*generic));
  must(mk.replace_with(*slice, *generic));
  const auto first = mk.component(*generic, 0);
  if (!first) throw JavaError("IndexOutOfBoundsException", "0");
  must(mk.replace(*slice, 0, must(mk.pointer(element)), -1, first->name, first->comment));
  return slice;
}

DataTypePtr TypeManager::method_closure_type(const std::string& receiver) {
  GoTypePtr t = find_go_type("struct { F uintptr; R " + receiver + " }");
  return t != nullptr ? data_type(t) : nullptr;
}

DataTypePtr TypeManager::find_receiver_type(const SymbolName& name) {
  SymbolName recv = name.receiver_type_name();
  DataTypePtr dt = find_data_type(recv.str());
  if (dt == nullptr && name.has_generics()) {
    recv = name.receiver_type_name(name.shapeless_generics());
    dt = find_data_type(recv.str());
  }
  return dt;
}

DataTypePtr TypeManager::default_closure_type() {
  if (default_closure_ == nullptr) {
    edit::TypeMaker& mk = g_.maker();
    DataTypePtr s = mk.structure(kRecoveredCategory, ".closure", 0);
    s->description = "Artifical type that represents a Go closure context";
    DataTypePtr fd = mk.function(kRecoveredCategory, ".closureF");
    mk.set_arguments(*fd, {must(mk.parameter(std::string(kClosureContext), must(mk.pointer(s)), std::nullopt))});
    must(mk.add(*s, must(mk.pointer(fd)), -1, std::string("F"), std::nullopt));
    must(mk.add(*s, must(mk.array(data_type("uintptr"), 0, -1)), -1, std::string("context"), std::nullopt));
    default_closure_ = g_.resolve(s);
  }
  return default_closure_;
}

DataTypePtr TypeManager::default_method_wrapper_type() {
  if (default_method_wrapper_ == nullptr) {
    edit::TypeMaker& mk = g_.maker();
    DataTypePtr s = mk.structure(kRecoveredCategory, ".methodwrapper", 0);
    DataTypePtr fd = mk.function(kRecoveredCategory, ".methodwrapperF");
    mk.set_arguments(*fd, {must(mk.parameter(std::string(kClosureContext), must(mk.pointer(s)), std::nullopt))});
    must(mk.add(*s, must(mk.pointer(fd)), -1, std::string("F"), std::nullopt));
    must(mk.add(*s, void_ptr_, -1, std::string("R"), std::string("method receiver")));
    default_method_wrapper_ = g_.resolve(s);
  }
  return default_method_wrapper_;
}

DataTypePtr TypeManager::func_multi_return(const std::vector<DataTypePtr>& types) {
  return make_multi_return(g_, kRecoveredCategory, types, g_.new_storage_allocator()).structure;
}

GoTypePtr TypeManager::substitution_type(const std::string& name) {
  const auto bridge = [&](const DataTypePtr& dt) {
    auto b = std::make_shared<GoTypeBridge>();
    b->mapper = &g_;
    b->ghidra = dt;
    b->delegate_name = name;
    b->self = b;
    return b;
  };
  if (name.starts_with('*')) return bridge(void_ptr_);
  if (name.starts_with("[]") || name == "runtime.slice") return bridge(generic_slice());
  if (name.starts_with("map[")) return find_go_type("*runtime.hmap");
  if (name.starts_with("chan ")) return find_go_type("*runtime.hchan");
  if (name.starts_with("func(")) return bridge(must(g_.maker().pointer(default_closure_type())));
  if (name == "runtime.iface") return bridge(g_.require_mapping("GoIface").structure);
  return nullptr;
}

DataTypePtr TypeManager::create_func_def(const std::vector<DataType::Parameter>& params, const std::optional<std::vector<DataType::Parameter>>& returns,
                                         const SymbolName& name, bool noreturn) {
  DataTypePtr ret;
  if (!returns) {
    ret = nullptr;
  } else if (returns->empty()) {
    ret = g_.maker().builtin("VoidDataType");
  } else if (returns->size() == 1) {
    ret = returns->front().type;
  } else {
    std::vector<DataTypePtr> types;
    for (const DataType::Parameter& p : *returns) types.push_back(p.type);
    ret = func_multi_return(types);
  }
  return create_func_def(params, ret, name, noreturn);
}

DataTypePtr TypeManager::create_func_def(const std::vector<DataType::Parameter>& params, const DataTypePtr& return_type, const SymbolName& name, bool noreturn) {
  edit::TypeMaker& mk = g_.maker();
  const std::string fixed = g_.program().profile().replace_invalid_symbol_chars(name.str());
  DataTypePtr fd = mk.function(category(name), fixed);
  mk.set_arguments(*fd, params);
  must(mk.set_return(*fd, return_type));
  fd->noreturn = noreturn;
  return fd;
}

// Type lengths (getDataTypeLength), from the snapshot's definitions.

int TypeManager::align(int size) {
  const compat::DataOrganization& org = g_.maker().organization();
  // getSizeAlignment: the floor entry's, else the default; at most the absolute maximum.
  int alignment = org.default_alignment;
  int best = -1;
  for (const compat::SizeAlignment& sa : org.size_alignment) {
    if (sa.size <= size && sa.size > best) {
      best = sa.size;
      alignment = sa.alignment;
    }
  }
  return org.absolute_max_alignment != 0 ? std::min(alignment, org.absolute_max_alignment) : alignment;
}

std::pair<int, int> TypeManager::length_of_kind(int kind) {
  switch (kind) {
    case kBool: case kInt8: case kUint8: return {1, 1};
    case kFloat32: return {4, align(4)};
    case kFloat64: return {8, align(8)};
    case kInt16: case kUint16: return {2, align(2)};
    case kInt32: case kUint32: return {4, align(4)};
    case kInt64: case kUint64: return {8, align(8)};
    case kComplex64: return {8, align(8)};
    case kComplex128: return {16, align(16)};
    case kInt: case kUint: case kUintptr: case kFunc: case kPointer: case kUnsafePointer: return {ptr_size_, align(ptr_size_)};
    case kString: return {ptr_size_ * 2, align(ptr_size_)};
    default: throw IoError("");
  }
}

std::pair<int, int> TypeManager::length_of(const std::string& type_name) {
  static const std::map<std::string, std::string> kAliases = {{"byte", "uint8"}, {"rune", "int32"}};
  const std::string name = kAliases.contains(type_name) ? kAliases.at(type_name) : type_name;
  if (const auto parts = split_type_name(name)) {
    const auto& [prefix, sub] = *parts;
    if (prefix == "*") return {ptr_size_, align(ptr_size_)};
    if (prefix == "[]") return {ptr_size_ * 3, align(ptr_size_)};
    if (prefix.starts_with('[') && prefix.ends_with(']')) {
      const int count = array_size(prefix);
      const auto [len, a] = length_of(sub);
      return {count * len, a};
    }
    throw IoError("Unknown type prefix: " + name);
  }
  if (name.starts_with("map[") || chan_element(name)) return {ptr_size_, align(ptr_size_)};
  const int kind = parse_kind(name);
  if (kind_is_primitive(kind)) return length_of_kind(kind);
  if (const fg::TypeDef* def = snapshot_.type_def(name)) return length_of(*def);
  throw IoError("Failed to get size of type: " + name);
}

std::pair<int, int> TypeManager::length_of(const fg::TypeDef& def) {
  switch (def.kind) {
    case fg::TypeDef::Kind::Struct: {
      std::int64_t len = 0;
      int a = 1;
      for (const fg::NameTypePair& f : def.fields) {
        const auto [flen, falign] = length_of(f.data_type.value_or("null"));
        len = static_cast<std::int64_t>(aligned(static_cast<std::uint64_t>(len), static_cast<std::uint64_t>(falign)));
        len += flen;
        a = std::max(a, falign);
      }
      len = static_cast<std::int64_t>(aligned(static_cast<std::uint64_t>(len), static_cast<std::uint64_t>(a)));
      return {static_cast<int>(len), a};
    }
    case fg::TypeDef::Kind::Basic: return length_of_kind(parse_kind(def.data_type.value_or("null")));
    case fg::TypeDef::Kind::Alias: return length_of(def.target.value_or("null"));
    case fg::TypeDef::Kind::FuncType: return {ptr_size_, align(ptr_size_)};
    case fg::TypeDef::Kind::Interface: return {ptr_size_ * 2, align(ptr_size_)};
  }
  throw IoError("Failed to get size of apisnapshot type");
}

}  // namespace geryon::analysis::golang
