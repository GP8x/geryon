// The structure-mapped records of a Go binary other than its types (ghidra.app.util.bin.format
// .golang.rtti): GoName and GoVarlenString, GoSlice, GoString, GoPcHeader, GoModuledata,
// GoFunctabEntry, GoFuncData, GoItab and GoIface, and a type's GoBaseType, GoUncommonType and
// methods, each read as StructureMappingInfo reads it and marked up in the order its annotations
// and Java's reflection give (the @Markup methods' order is HotSpot's getDeclaredMethods', as a
// probe of Ghidra 12.2's JVM found it).

#include <algorithm>
#include <cstdio>

#include "geryon/edit/editor.hh"
#include "geryon/formats/dwarf/line.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/markup.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "golang.hh"

namespace geryon::analysis::golang {

namespace {

using K = DataType::Kind;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// Each present field read with a reader at its component, as StructureMappingInfo.readStructure
/// does, then the reader left at the structure's end.
template <class F>
void read_fields(Mapped& o, Reader& r, F&& assign) {
  for (const Mapping::Field& f : o.mapping->fields) {
    Reader fr = r.clone(o.start + static_cast<std::uint64_t>(f.dtc->offset));
    assign(f, fr);
  }
  o.end_after_read = o.end();
  r.set_index(o.end_after_read);
}

std::int64_t long_value(const Mapping::Field& f, Reader& r) { return r.next_value(f.length, f.is_unsigned); }
std::int32_t int_value(const Mapping::Field& f, Reader& r) { return static_cast<std::int32_t>(long_value(f, r)); }
std::int8_t byte_value(const Mapping::Field& f, Reader& r) { return static_cast<std::int8_t>(long_value(f, r)); }

/// A structure-mapped field (readStructureMappedTypeFunc): read at the field, its component's
/// type the containing type.
template <class T>
std::shared_ptr<T> struct_value(Mapped& o, const Mapping::Field& f, Reader& r) {
  return o.mapper->template read<T>(r.index(), f.dtc ? f.dtc->type : nullptr);
}

/// Java's (code point) view of a UTF-8 string.
std::u32string code_points(const std::string& s) {
  std::u32string out;
  for (std::size_t i = 0; i < s.size();) {
    const auto c = static_cast<unsigned char>(s[i]);
    char32_t cp = c;
    std::size_t n = 1;
    if (c >= 0xf0 && i + 3 < s.size()) {
      cp = ((c & 0x07u) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3fu) << 12) | ((static_cast<unsigned char>(s[i + 2]) & 0x3fu) << 6) |
           (static_cast<unsigned char>(s[i + 3]) & 0x3fu);
      n = 4;
    } else if (c >= 0xe0 && i + 2 < s.size()) {
      cp = ((c & 0x0fu) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3fu) << 6) | (static_cast<unsigned char>(s[i + 2]) & 0x3fu);
      n = 3;
    } else if (c >= 0xc0 && i + 1 < s.size()) {
      cp = ((c & 0x1fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3fu);
      n = 2;
    }
    out.push_back(cp);
    i += n;
  }
  return out;
}

/// What a @MarkupReference's getter gives, as an address: a record's, or none.
std::optional<Address> address_of(const MappedPtr& m) { return Mapper::address_of(m.get()); }

}  // namespace

// GoVarlenString.

void read_structure(GoVarlenString& o, Reader& r) {
  // readFrom: a LEB128 length from 1.17, a big-endian short before.
  static const fg::GoVerRange kLeb128 = fg::GoVerRange::parse("1.17+");
  o.start = r.index();
  const std::uint64_t at = r.index();
  const int len = kLeb128.contains(o.mapper->ver()) ? r.next_uvarint_exact() : r.next_u16_be();
  o.strlen_len = static_cast<int>(r.index() - at);
  o.bytes = r.next_bytes(static_cast<std::uint64_t>(len));
  o.end_after_read = r.index();
}

std::string GoVarlenString::string() const { return program::java_string(bytes, "UTF-8").value_or(""); }

void GoVarlenString::output_fields(DataType& s, std::string& suffix) {
  edit::TypeMaker& mk = mapper->maker();
  static const fg::GoVerRange kLeb128 = fg::GoVerRange::parse("1.17+");
  // strlen (getStrlenDataType): a DataTypeInstance of the LEB128's length, or an unsigned short.
  int before = s.zero_length() ? 0 : mk.length(s);
  if (kLeb128.contains(mapper->ver())) {
    if (!mk.add(s, mk.builtin("UnsignedLeb128DataType"), strlen_len, std::string("strlen"), std::nullopt)) throw IoError("strlen");
  } else {
    auto word = mk.unsigned_integer(2, false);
    if (!word || !mk.add(s, *word, 2, std::string("strlen"), std::nullopt)) throw IoError("strlen");
  }
  suffix += "_" + std::to_string((s.zero_length() ? 0 : mk.length(s)) - before);
  // value (getValueDataType): char[n].
  before = s.zero_length() ? 0 : mk.length(s);
  auto chars = mk.array(mk.builtin("CharDataType"), static_cast<int>(bytes.size()), -1);
  if (!chars || !mk.add(s, *chars, -1, std::string("value"), std::nullopt)) throw IoError("value");
  suffix += "_" + std::to_string((s.zero_length() ? 0 : mk.length(s)) - before);
}

// GoName.

void read_structure(GoName& o, Reader& r) {
  o.start = r.index();
  o.flags = r.next_u8();
  o.name = o.mapper->read_from<GoVarlenString>(r);
  o.tag = (o.flags & GoName::kHasTag) != 0 ? o.mapper->read_from<GoVarlenString>(r) : nullptr;
  o.pkg_path = (o.flags & GoName::kHasPkgPath) != 0 ? static_cast<std::int64_t>(r.next_u32()) : 0;
  o.end_after_read = r.index();
}

std::string GoName::get_name() const { return fake ? *fake : name->string(); }

GoNamePtr GoName::get_pkg_path() {
  if (fake) return nullptr;  // createFakeInstance's: only the name works
  return mapper->resolve_name_off(start, pkg_path);
}

std::string GoName::full_name_string() {
  const Mapper::Depth depth(*mapper);
  std::string package;
  try {
    if (GoNamePtr p = get_pkg_path()) package = p->full_name_string() + ".";
  } catch (const IoError&) {
    package.clear();
  }
  return package + get_name();
}

std::string GoName::flags_set() const {
  static const char* kNames[] = {"EXPORTED", "HAS_TAG", "HAS_PKGPATH", "EMBEDDED"};
  std::string out = "[";
  bool first = true;
  for (int i = 0; i < 4; ++i) {
    if ((flags & (1 << i)) == 0) continue;
    if (!first) out += ", ";
    first = false;
    out += kNames[i];
  }
  return out + "]";
}

void GoName::output_fields(DataType& s, std::string& suffix) {
  edit::TypeMaker& mk = mapper->maker();
  const auto len = [&] { return s.zero_length() ? 0 : mk.length(s); };
  // flags: the "byte" type, by name.
  const DataTypePtr byte = mapper->type_named("byte");
  if (byte == nullptr) throw IoError("Missing data type byte for field flags");
  if (mk.is_dynamic(*byte)) throw IoError("Invalid dynamic sized data type " + byte->name + " for field flags");
  if (!mk.add(s, byte, -1, std::string("flags"), std::nullopt)) throw IoError("flags");
  // name and tag: the nested varlen strings' structures.
  for (const auto& [field, value] : {std::pair<const char*, std::shared_ptr<GoVarlenString>>{"name", name}, {"tag", tag}}) {
    const int before = len();
    if (value != nullptr) {
      if (!mk.add(s, value->structure_type(), -1, std::string(field), std::nullopt)) throw IoError(field);
    }
    suffix += "_" + std::to_string(len() - before);
  }
  // pkgPath (getPkgPathDataType): an int32 where the name has one.
  const int before = len();
  if ((flags & kHasPkgPath) != 0) {
    const DataTypePtr int32 = mapper->types().find_data_type("int32");
    if (int32 != nullptr && !mk.add(s, int32, -1, std::string("pkgPath"), std::nullopt)) throw IoError("pkgPath");
  }
  suffix += "_" + std::to_string(len() - before);
}

void GoName::markup_fields(MarkupSession& s) {
  // flags: EOL getFlagsSet (none for an empty set); name: EOL getFullNameString; pkgPath:
  // reference getPkgPath; then @Markup getPkgPath.
  if (flags != 0) s.field_comment(*this, "flags", edit::CommentKind::Eol, flags_set(), ";");
  s.field_comment(*this, "name", edit::CommentKind::Eol, full_name_string(), ";");
  s.field_reference(*this, "pkgPath", [&] { return address_of(get_pkg_path()); });
  s.markup(get_pkg_path(), false);
}

// GoSlice.

void read_structure(GoSlice& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    const std::int64_t v = long_value(f, fr);
    if (f.java == "array") o.array = v;
    if (f.java == "len") o.len = v;
    if (f.java == "cap") o.cap = v;
  });
}

Address GoSlice::array_address() const { return mapper->data_address(static_cast<std::uint64_t>(array)); }

bool GoSlice::is_valid() { return array != 0 && is_valid(1); }

bool GoSlice::is_valid(int element_size) {
  // memory.contains of the array and of the address just past its len elements (addNoWrap).
  const Address a = array_address();
  if (mapper->model().is_instruction(a)) return false;
  const std::int64_t span = len * element_size;
  const std::uint64_t to = a.offset + static_cast<std::uint64_t>(span);
  if ((span >= 0 && (to < a.offset || to > a.space->max_offset())) || (span < 0 && static_cast<std::uint64_t>(-span) > a.offset)) return false;
  const program::Program& p = mapper->program();
  return p.block_at(a) != nullptr && p.block_at(Address{a.space, to}) != nullptr;
}

bool GoSlice::contains_offset(std::int64_t offset, int element_size) const { return array <= offset && offset < element_offset(element_size, cap); }

std::int64_t GoSlice::array_end(const Mapping& element) const { return element_offset(element.length(mapper->maker()), len); }

GoSlicePtr GoSlice::sub_slice(std::int64_t start_element, std::int64_t count, std::int64_t element_size) const {
  auto out = std::make_shared<GoSlice>();
  out->mapper = mapper;
  out->array = array + start_element * element_size;
  out->len = count;
  out->cap = count;
  return out;
}

std::vector<std::uint64_t> GoSlice::read_uint_list(int int_size) {
  Reader r = mapper->reader(static_cast<std::uint64_t>(array));
  std::vector<std::uint64_t> out;
  std::uint64_t index = static_cast<std::uint64_t>(array);
  const auto count = static_cast<std::int32_t>(len);  // (int) len
  if (count < 0) throw JavaError("NegativeArraySizeException", std::to_string(count));
  for (std::int32_t i = 0; i < count; ++i) {
    out.push_back(static_cast<std::uint64_t>(r.value(index, int_size, true)));
    index += static_cast<std::uint64_t>(int_size);
  }
  return out;
}

std::uint64_t GoSlice::read_uint_element(int int_size, int index) {
  return static_cast<std::uint64_t>(mapper->reader(static_cast<std::uint64_t>(element_offset(int_size, index))).next_value(int_size, true));
}

DataTypePtr GoSlice::element_data_type() {
  const DataTypePtr dt = containing;
  if (dt != nullptr && dt->kind == K::Structure && !dt->components.empty()) {
    const DataTypePtr ptr = dt->components.front().type;
    return ptr != nullptr && ptr->kind == K::Pointer ? ptr->target : nullptr;
  }
  return nullptr;
}

void GoSlice::markup_array(const std::optional<std::string>& name, const std::optional<std::string>& ns, const DataTypePtr& element, bool ptr, MarkupSession& s) {
  if (len == 0 || !is_valid()) return;
  edit::TypeMaker& mk = mapper->maker();
  DataTypePtr type = element;
  if (ptr) type = *mk.pointer(type, mapper->ptr_size());
  auto array_dt = mk.array(type, static_cast<std::int32_t>(cap), -1);
  if (!array_dt) throw JavaError("IllegalArgumentException", array_dt.error().message);
  const Address a = array_address();
  s.markup_address(a, *array_dt);
  if (name) s.label_address(a, *name, ns);
}

void GoSlice::markup_element_references(int element_size, const std::vector<std::optional<Address>>& targets, MarkupSession& s) {
  if (!targets.empty()) s.markup_array_element_references(array_address(), element_size, targets);
}

std::optional<std::string> GoSlice::structure_label() { return "slice[" + std::to_string(len) + "]_" + program::ghidra_address_string(address()); }

// GoString.

void read_structure(GoString& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    const std::int64_t v = long_value(f, fr);
    if (f.java == "str") o.str = v;
    if (f.java == "len") o.len = v;
  });
}

Address GoString::string_address() const { return mapper->data_address(static_cast<std::uint64_t>(str)); }

std::optional<std::pair<Address, Address>> GoString::data_range() const {
  if (len <= 0) return std::nullopt;
  return std::pair{mapper->data_address(static_cast<std::uint64_t>(str)), mapper->data_address(static_cast<std::uint64_t>(str + len - 1))};
}

std::string GoString::value() { return mapper->reader(static_cast<std::uint64_t>(str)).next_utf8_string(static_cast<std::int32_t>(len)); }

DataTypePtr GoString::char_array_type() {
  auto t = mapper->maker().array(mapper->maker().builtin("CharDataType"), static_cast<std::int32_t>(len), -1);
  if (!t) throw JavaError("IllegalArgumentException", t.error().message);
  return *t;
}

std::optional<std::string> GoString::structure_label() { return program::make_string_label("gostr_", code_points(value())); }

void GoString::additional_markup(MarkupSession& s) { s.markup_address(string_address(), char_array_type()); }

void GoString::markup_fields(MarkupSession& s) {
  // str: EOL getStringValue, then a reference to getStringAddr.
  s.field_comment(*this, "str", edit::CommentKind::Eol, value(), ";");
  s.field_reference(*this, "str", [&] { return std::optional<Address>(string_address()); });
}

// GoPcHeader.

void read_structure(GoPcHeader& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    if (f.java == "magic") o.magic = int_value(f, fr);
    else if (f.java == "minLC") o.min_lc = byte_value(f, fr);
    else if (f.java == "ptrSize") o.ptr_size = byte_value(f, fr);
    else if (f.java == "textStart") o.text_start = long_value(f, fr);
    else if (f.java == "funcnameOffset") o.funcname_offset = long_value(f, fr);
    else if (f.java == "cuOffset") o.cu_offset = long_value(f, fr);
    else if (f.java == "filetabOffset") o.filetab_offset = long_value(f, fr);
    else if (f.java == "pctabOffset") o.pctab_offset = long_value(f, fr);
    else if (f.java == "pclnOffset") o.pcln_offset = long_value(f, fr);
  });
}

GoVer GoPcHeader::magic_to_ver(std::int32_t magic) {
  switch (static_cast<std::uint32_t>(magic)) {
    case 0xfffffffbU: return {1, 2, 0};
    case 0xfffffffaU: return {1, 16, 0};
    case 0xfffffff0U: return {1, 18, 0};
    case 0xfffffff1U: return {1, 20, 0};
    default: return GoVer::invalid();
  }
}

std::optional<Address> GoPcHeader::text_start_address() const {
  if (text_start == 0) return std::nullopt;
  return mapper->data_address(static_cast<std::uint64_t>(text_start));
}

std::optional<Address> GoPcHeader::offset_address(std::int64_t offset) const {
  if (offset == 0) return std::nullopt;
  return mapper->data_address(start + static_cast<std::uint64_t>(offset));
}

void GoPcHeader::markup_fields(MarkupSession& s) {
  s.field_comment(*this, "magic", edit::CommentKind::Eol, go_version().str(), ";");
  s.field_reference(*this, "textStart", [&] { return text_start_address(); });
  s.field_reference(*this, "funcnameOffset", [&] { return offset_address(funcname_offset); });
  s.field_reference(*this, "cuOffset", [&] { return offset_address(cu_offset); });
  s.field_reference(*this, "filetabOffset", [&] { return offset_address(filetab_offset); });
  s.field_reference(*this, "pctabOffset", [&] { return offset_address(pctab_offset); });
  s.field_reference(*this, "pclnOffset", [&] { return offset_address(pcln_offset); });
}

// GoFunctabEntry.

void read_structure(GoFunctabEntry& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    const std::int64_t v = long_value(f, fr);
    if (f.java == "entryoff") {
      // setEntryoff: the address from the containing module's text.
      o.entryoff = v;
      GoModuledata* m = o.mapper->containing_module_by_funcdata(o.start);
      o.func_address = m != nullptr ? std::optional(Address{m->text_address().space, m->text_address().offset + static_cast<std::uint64_t>(v)}) : std::nullopt;
    } else if (f.java == "entry") {
      o.entry = v;
      o.func_address = o.mapper->code_address(static_cast<std::uint64_t>(v));
    } else if (f.java == "funcoff") {
      o.funcoff = v;
    }
  });
}

GoFuncDataPtr GoFunctabEntry::func_data() {
  GoModuledata* m = mapper->containing_module_by_funcdata(start);
  GoFuncDataPtr result = funcoff != 0 && m != nullptr ? mapper->read<GoFuncData>(static_cast<std::uint64_t>(m->pclntable->array + funcoff)) : nullptr;
  if (result != nullptr && func_address != result->func_address) {
    if (!func_address) throw JavaError("NullPointerException", "");
    if (mapper->program().loaded_and_initialized().contains(*func_address)) {
      result->func_address = func_address;
      result->address_override = true;
    }
  }
  return result;
}

void GoFunctabEntry::markup_fields(MarkupSession& s) {
  s.field_reference(*this, "entryoff", [&] { return func_address; });
  s.field_reference(*this, "entry", [&] { return func_address; });
  s.field_reference(*this, "funcoff", [&] { return address_of(func_data()); });
  s.markup(func_data(), false);
}

// GoFuncData.

void read_structure(GoFuncData& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    if (f.java == "entryoff") {
      o.set_entryoff(long_value(f, fr));
    } else if (f.java == "entry") {
      o.set_entry(long_value(f, fr));
    } else if (f.java == "nameoff") {
      o.nameoff = long_value(f, fr);
    } else if (f.java == "deferreturn") {
      o.deferreturn = long_value(f, fr);
    } else if (f.java == "pcfile") {
      o.pcfile = long_value(f, fr);
    } else if (f.java == "pcln") {
      o.pcln = long_value(f, fr);
    } else if (f.java == "pcsp") {
      o.pcsp = long_value(f, fr);
    } else if (f.java == "npcdata") {
      o.npcdata = int_value(f, fr);
    } else if (f.java == "cuOffset") {
      o.cu_offset = long_value(f, fr);
    } else if (f.java == "funcID") {
      o.func_id = byte_value(f, fr);
    } else if (f.java == "flag") {
      o.flag = byte_value(f, fr);
    } else if (f.java == "nfuncdata") {
      o.nfuncdata = int_value(f, fr);
    }
  });
}

void GoFuncData::set_entryoff(std::int64_t v) {
  entryoff = v;
  GoModuledata* m = moduledata();
  if (m != nullptr) {
    const Address text = m->text_address();
    func_address = Address{text.space, text.offset + static_cast<std::uint64_t>(v)};
  } else {
    func_address = std::nullopt;
  }
  entry = func_address ? static_cast<std::int64_t>(func_address->offset) : -1;
}

void GoFuncData::set_entry(std::int64_t v) {
  entry = v;
  func_address = mapper->code_address(static_cast<std::uint64_t>(v));
}

GoModuledata* GoFuncData::moduledata() { return mapper->containing_module_by_funcdata(start); }

std::string GoFuncData::name() {
  if (GoModuledata* m = moduledata()) {
    try {
      GoSlicePtr slice = m->funcnametab != nullptr ? m->funcnametab : m->pclntable;
      return mapper->reader(static_cast<std::uint64_t>(slice->element_offset(1, static_cast<std::int32_t>(nameoff)))).next_utf8_string();
    } catch (const IoError&) {
    }
  }
  return "unknown_func_" + hex(start) + "_" + (func_address ? program::ghidra_address_string(*func_address, {}, false) : std::string("missing_addr"));
}

std::string GoFuncData::description() {
  return name() + "@" + (func_address ? program::ghidra_address_string(*func_address, {}, false) : std::string("null")) + (address_override ? " (overridden)" : "");
}

std::string GoFuncData::flags_string() const {
  static const char* kNames[] = {"TOPFRAME", "SPWRITE", "ASM"};
  std::string out = "[";
  bool first = true;
  for (int i = 0; i < 3; ++i) {
    if ((flag & (1 << i)) == 0) continue;
    if (!first) out += ", ";
    first = false;
    out += kNames[i];
  }
  return out + "]";
}

std::optional<Address> GoFuncData::name_address() {
  GoModuledata* m = moduledata();
  if (m == nullptr) return std::nullopt;
  GoSlicePtr slice = m->funcnametab != nullptr ? m->funcnametab : m->pclntable;
  const Address a = slice->array_address();
  return Address{a.space, a.offset + static_cast<std::uint64_t>(nameoff)};
}

std::optional<Address> GoFuncData::deferreturn_address() const {
  if (deferreturn == 0) return std::nullopt;
  return Address{func_address->space, func_address->offset + static_cast<std::uint64_t>(deferreturn)};
}

std::optional<Address> GoFuncData::pctab_ref(std::int64_t offset) {
  GoModuledata* m = moduledata();
  if (m == nullptr) throw JavaError("NullPointerException", "");
  if (m->pctab == nullptr) return std::nullopt;
  return mapper->data_address(static_cast<std::uint64_t>(m->pctab->element_offset(1, offset)));
}

std::uint64_t GoFuncData::pcdata_start_offset(int index) const { return static_cast<std::uint64_t>(length()) + 4ULL * static_cast<std::uint64_t>(index); }

std::uint32_t GoFuncData::pcdata_start(int index) const {
  return static_cast<std::uint32_t>(mapper->reader(start + pcdata_start_offset(index)).next_value(4, true));
}

std::int64_t GoFuncData::funcdata_value(int index) {
  if (index < 0 || index >= nfuncdata) return -1;
  const std::int64_t gofunc = moduledata()->gofunc;
  if (gofunc == 0) return -1;
  const std::uint32_t off = pcdata_start(npcdata + index);
  // `off == -1 ? null : ...` unboxes null for a long: a NullPointerException, never met (off is unsigned).
  return gofunc + static_cast<std::int64_t>(off);
}

std::optional<std::string> GoFuncData::source_filename(int fileno) {
  GoModuledata* m = moduledata();
  std::int64_t fileoff = 0;
  GoSlicePtr names;
  if (m->cutab == nullptr) {
    fileoff = static_cast<std::int64_t>(m->filetab->read_uint_element(4, fileno));
    names = m->pclntable;
  } else {
    fileoff = static_cast<std::int64_t>(m->cutab->read_uint_element(4, static_cast<std::int32_t>(cu_offset) + fileno));
    names = m->filetab;
  }
  if (fileoff < 0) return std::nullopt;
  return mapper->reader(static_cast<std::uint64_t>(names->element_offset(1, static_cast<std::int32_t>(fileoff)))).next_utf8_string();
}

// GoModuledata.

void read_structure(GoModuledata& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    const std::string& j = f.java;
    if (j == "funcnametab") o.funcnametab = struct_value<GoSlice>(o, f, fr);
    else if (j == "cutab") o.cutab = struct_value<GoSlice>(o, f, fr);
    else if (j == "filetab") o.filetab = struct_value<GoSlice>(o, f, fr);
    else if (j == "pctab") o.pctab = struct_value<GoSlice>(o, f, fr);
    else if (j == "pclntable") o.pclntable = struct_value<GoSlice>(o, f, fr);
    else if (j == "ftab") o.ftab = struct_value<GoSlice>(o, f, fr);
    else if (j == "typeLinks") o.typelinks = struct_value<GoSlice>(o, f, fr);
    else if (j == "itablinks") o.itablinks = struct_value<GoSlice>(o, f, fr);
    else if (j == "textsectmap") o.textsectmap = struct_value<GoSlice>(o, f, fr);
    else {
      const std::int64_t v = long_value(f, fr);
      if (j == "pcHeader") o.pc_header = v;
      else if (j == "data") o.data = v;
      else if (j == "edata") o.edata = v;
      else if (j == "bss") o.bss = v;
      else if (j == "ebss") o.ebss = v;
      else if (j == "noptrbss") o.noptrbss = v;
      else if (j == "enoptrbss") o.enoptrbss = v;
      else if (j == "text") o.text = v;
      else if (j == "etext") o.etext = v;
      else if (j == "noptrdata") o.noptrdata = v;
      else if (j == "enoptrdata") o.enoptrdata = v;
      else if (j == "typesOffset") o.types = v;
      else if (j == "typesEndOffset") o.etypes = v;
      else if (j == "gofunc") o.gofunc = v;
      else if (j == "end") o.end_ = v;
    }
  });
}

std::shared_ptr<GoPcHeader> GoModuledata::pc_header_struct() {
  return pc_header != 0 ? mapper->read<GoPcHeader>(static_cast<std::uint64_t>(pc_header)) : mapper->read<GoPcHeader>(pclntable->array_address().offset);
}

std::optional<Address> GoModuledata::pc_header_address() const {
  return pc_header != 0 ? mapper->data_address(static_cast<std::uint64_t>(pc_header)) : pclntable->array_address();
}

Address GoModuledata::text_address() const { return mapper->code_address(static_cast<std::uint64_t>(text)); }

bool GoModuledata::matches(GoPcHeader& other) {
  const auto text_start = other.text_start_address();
  const auto funcname = other.offset_address(other.funcname_offset);
  return (other.text_start == 0 || text_start == text_address()) && funcname == funcnametab->array_address();
}

bool GoModuledata::is_valid() {
  const program::MemoryBlock* text_block = mapper->go_section("text");
  if (text_block != nullptr) {
    const Address t = text_address();
    if (!(t.space == text_block->start.space && t.offset >= text_block->start.offset && t.offset <= text_block->end().offset)) return false;
  }
  const program::MemoryBlock* typelink = mapper->go_section("typelink");
  if (typelink != nullptr && static_cast<std::int64_t>(typelink->start.offset) != typelinks->array) return false;
  return typelinks->is_full() && filetab->is_full() && (pctab == nullptr || pctab->is_full()) && pclntable->is_full() && ftab->is_full();
}

GoSlicePtr GoModuledata::functab_entries_slice() {
  const std::int64_t count = ftab->len > 0 ? ftab->len - 1 : 0;
  const int entry = mapper->require_mapping("GoFunctabEntry").length(mapper->maker());
  return ftab->sub_slice(0, count, entry);
}

std::vector<GoFuncDataPtr> GoModuledata::all_function_data() {
  std::vector<GoFuncDataPtr> out;
  for (const auto& entry : functab_entries_slice()->read_list<GoFunctabEntry>()) out.push_back(entry->func_data());
  return out;
}

std::vector<GoItabPtr> GoModuledata::itabs() {
  std::vector<GoItabPtr> out;
  for (const std::uint64_t at : itablinks->read_uint_list(mapper->ptr_size())) out.push_back(mapper->read<GoItab>(at));
  return out;
}

std::vector<Address> GoModuledata::type_list() {
  std::vector<Address> out;
  const Address base = mapper->data_address(static_cast<std::uint64_t>(types));
  for (const std::uint64_t off : typelinks->read_uint_list(4)) out.push_back(Address{base.space, base.offset + off});
  return out;
}

void GoModuledata::markup_string_table(Address at, std::int64_t length, MarkupSession& s) {
  const DataTypePtr utf8 = mapper->maker().builtin("StringUTF8DataType");
  std::int64_t pos = static_cast<std::int64_t>(at.offset);
  const std::int64_t end = pos + length;
  Reader r = mapper->reader(static_cast<std::uint64_t>(pos));
  try {
    while (pos < end) {
      (void)r.next_utf8_string();
      const std::int64_t len = static_cast<std::int64_t>(r.index()) - pos;
      if (len > 0 && len < INT32_MAX) s.markup_address(Address{at.space, static_cast<std::uint64_t>(pos)}, utf8, static_cast<int>(len));
      pos = static_cast<std::int64_t>(r.index());
    }
  } catch (const IoError&) {
    mapper->log.push_back("WARN Failed when marking up string table at: " + program::ghidra_address_string(at));
  }
}

void GoModuledata::markup_fields(MarkupSession& s) {
  // pcHeader and text: references; then @Markup getPcHeader and getItabs.
  s.field_reference(*this, "pcHeader", [&] { return address_of(pc_header_struct()); });
  s.field_reference(*this, "text", [&] { return std::optional<Address>(text_address()); });
  s.markup(pc_header_struct(), false);
  s.markup(itabs(), false);
}

void GoModuledata::additional_markup(MarkupSession& s) {
  TypeManager& go_types = mapper->types();
  typelinks->markup_array("moduledata.typeLinks", std::nullopt, go_types.data_type("int32"), false, s);
  std::vector<std::optional<Address>> targets;
  for (const Address& a : type_list()) targets.emplace_back(a);
  typelinks->markup_element_references(4, targets, s);
  itablinks->markup_array("moduledata.itablinks", std::nullopt, mapper->require_mapping("GoItab").structure, true, s);
  if (funcnametab != nullptr) markup_string_table(funcnametab->array_address(), funcnametab->len, s);
  markup_string_table(filetab->array_address(), filetab->len, s);
  GoSlicePtr sub = functab_entries_slice();
  sub->markup_array("moduledata.ftab", std::nullopt, mapper->require_mapping("GoFunctabEntry").structure, false, s);
  sub->markup_array_elements<GoFunctabEntry>(s);
  const DataTypePtr textsect = go_types.find_data_type("runtime.textsect");
  if (textsect != nullptr && textsect->kind == K::Structure) textsectmap->markup_array("runtime.textsectionmap", std::nullopt, textsect, false, s);
}

// GoBaseType.

void read_structure(GoBaseType& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    if (f.java == "size") o.size = long_value(f, fr);
    else if (f.java == "ptrdata") o.ptrdata = long_value(f, fr);
    else if (f.java == "tflag") o.tflag = int_value(f, fr);
    else if (f.java == "kind") o.kind = int_value(f, fr);
    else if (f.java == "str") o.str = long_value(f, fr);
    else if (f.java == "ptrToThis") o.ptr_to_this = long_value(f, fr);
  });
  if (!o.is_valid()) throw IoError("Invalid data for struct @0x" + hex(o.start));
}

void read_structure(GoTypeDetector& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    if (f.java == "kind") o.kind = int_value(f, fr);
  });
}

// GoUncommonType.

void read_structure(GoUncommonType& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    if (f.java == "pkgpath_nameOff") o.pkgpath = long_value(f, fr);
    else if (f.java == "mcount") o.mcount = int_value(f, fr);
    else if (f.java == "xcount") o.xcount = int_value(f, fr);
    else if (f.java == "moff") o.moff = long_value(f, fr);
  });
}

GoNamePtr GoUncommonType::pkg_path() { return mapper->resolve_name_off(start, pkgpath); }

std::string GoUncommonType::package_path_string() {
  GoNamePtr p = pkg_path();
  return p != nullptr ? p->get_name() : "";
}

GoSlicePtr GoUncommonType::methods_slice() {
  auto out = std::make_shared<GoSlice>();
  out->mapper = mapper;
  out->array = static_cast<std::int64_t>(field_location(static_cast<std::uint64_t>(moff)));
  out->len = mcount;
  out->cap = mcount;
  return out;
}

std::vector<GoMethodPtr> GoUncommonType::methods() {
  GoSlicePtr slice = methods_slice();
  if (!slice->is_valid(mapper->require_mapping("GoMethod").length(mapper->maker()))) {
    mapper->log.push_back("WARN Bad uncommon method list: " + program::ghidra_address_string(address()));
    return {};
  }
  return slice->read_list<GoMethod>();
}

std::uint64_t GoUncommonType::end_of_type_info() {
  if (mcount == 0) return end();
  return field_location(static_cast<std::uint64_t>(moff)) + static_cast<std::uint64_t>(mcount) * static_cast<std::uint64_t>(mapper->require_mapping("GoMethod").length(mapper->maker()));
}

void GoUncommonType::markup_fields(MarkupSession& s) {
  s.field_comment(*this, "pkgpath_nameOff", edit::CommentKind::Eol, package_path_string(), ";");
  s.field_reference(*this, "pkgpath_nameOff", [&] { return address_of(pkg_path()); });
  s.markup(pkg_path(), false);
}

// GoMethod.

void read_structure(GoMethod& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    const std::int64_t v = long_value(f, fr);
    if (f.java == "name") o.name = v;
    else if (f.java == "mtyp") o.mtyp = v;
    else if (f.java == "ifn") o.ifn = v;
    else if (f.java == "tfn") o.tfn = v;
  });
}

GoNamePtr GoMethod::go_name() { return mapper->resolve_name_off(start, name); }

std::string GoMethod::get_name() {
  return mapper->safe_name([&] { return go_name(); }, *this, std::string("unnamed_method"))->get_name();
}

GoTypePtr GoMethod::type() { return mapper->types().resolve_type_off(start, mtyp); }

std::optional<Address> GoMethod::ifn_address() { return mapper->resolve_text_off(start, ifn); }

std::optional<Address> GoMethod::tfn_address() { return mapper->resolve_text_off(start, tfn); }

void GoMethod::markup_fields(MarkupSession& s) {
  s.field_comment(*this, "name", edit::CommentKind::Eol, get_name(), ";");
  s.field_reference(*this, "name", [&] { return address_of(go_name()); });
  s.field_reference(*this, "mtyp", [&] { return address_of(type()); });
  s.field_reference(*this, "ifn", [&] { return ifn_address(); });
  s.field_reference(*this, "tfn", [&] { return tfn_address(); });
  s.markup(go_name(), false);
  s.markup(type(), false);
}

std::shared_ptr<GoFuncType> MethodInfo::method_func_type() const {
  try {
    if (method == nullptr) return nullptr;
    return std::dynamic_pointer_cast<GoFuncType>(method->type());
  } catch (const IoError&) {
    return nullptr;
  }
}

bool MethodInfo::is_tfn(Address a) const { return method != nullptr && method->tfn_address() == a; }

std::string MethodInfo::str() const { return type->method_prototype(method->get_name(), method_func_type()); }

// GoIMethod.

void read_structure(GoIMethod& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    const std::int64_t v = long_value(f, fr);
    if (f.java == "name") o.name = v;
    else if (f.java == "ityp") o.ityp = v;
  });
}

GoNamePtr GoIMethod::go_name() { return mapper->resolve_name_off(start, name); }

std::string GoIMethod::get_name() {
  return mapper->safe_name([&] { return go_name(); }, *this, std::string("unnamed_imethod"))->get_name();
}

std::shared_ptr<GoFuncType> GoIMethod::type() { return std::dynamic_pointer_cast<GoFuncType>(mapper->types().resolve_type_off(start, ityp)); }

void GoIMethod::markup_fields(MarkupSession& s) {
  s.field_comment(*this, "name", edit::CommentKind::Eol, get_name(), ";");
  s.field_reference(*this, "name", [&] { return address_of(go_name()); });
  s.field_reference(*this, "ityp", [&] { return address_of(type()); });
  s.markup(go_name(), false);
  s.markup(type(), false);
}

// GoStructField.

void read_structure(GoStructField& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    const std::int64_t v = long_value(f, fr);
    if (f.java == "name") {
      o.name = v;
    } else if (f.java == "typ") {
      o.typ = v;
    } else if (f.java == "offsetAnon") {
      o.offset_anon = v;  // setOffsetAnon
      o.offset = v >> 1;
    } else if (f.java == "offset") {
      o.offset = v;
    }
  });
}

GoNamePtr GoStructField::go_name() { return name != 0 ? mapper->read<GoName>(static_cast<std::uint64_t>(name)) : nullptr; }

std::string GoStructField::get_name() {
  return mapper->safe_name([&] { return go_name(); }, *this, std::nullopt)->get_name();
}

GoTypePtr GoStructField::type() { return mapper->types().type(static_cast<std::uint64_t>(typ)); }

void GoStructField::markup_fields(MarkupSession& s) {
  s.field_comment(*this, "name", edit::CommentKind::Eol, get_name(), ";");
  s.field_reference(*this, "name", [&] { return address_of(go_name()); });
  s.field_reference(*this, "typ", [&] { return address_of(type()); });
  s.markup(go_name(), false);
  s.markup(type(), false);
}

// GoIface.

void read_structure(GoIface& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    const std::int64_t v = long_value(f, fr);
    if (f.java == "tab") o.tab = v;
    else if (f.java == "data") o.data = v;
  });
}

GoItabPtr GoIface::itab() { return mapper->read<GoItab>(static_cast<std::uint64_t>(tab)); }

void GoIface::markup_fields(MarkupSession& s) {
  s.field_reference(*this, "tab", [&] { return address_of(itab()); });
  s.markup(itab(), false);
}

// GoItab.

void read_structure(GoItab& o, Reader& r) {
  read_fields(o, r, [&](const Mapping::Field& f, Reader& fr) {
    const std::int64_t v = long_value(f, fr);
    if (f.java == "inter") o.inter = v;
    else if (f.java == "_type") o.type_ = v;
    else if (f.java == "fun") o.fun = v;
  });
}

std::shared_ptr<GoInterfaceType> GoItab::interface_type() { return std::dynamic_pointer_cast<GoInterfaceType>(mapper->types().type(static_cast<std::uint64_t>(inter))); }

GoTypePtr GoItab::type() { return mapper->types().type(static_cast<std::uint64_t>(type_)); }

std::int64_t GoItab::func_count() {
  auto iface = interface_type();
  if (iface == nullptr) throw JavaError("NullPointerException", "");
  return std::max<std::int64_t>(1, iface->mhdr->len);
}

GoSlicePtr GoItab::fun_slice() {
  const std::int64_t count = func_count();
  auto out = std::make_shared<GoSlice>();
  out->mapper = mapper;
  out->array = static_cast<std::int64_t>(end()) - mapper->ptr_size();
  out->len = count;
  out->cap = count;
  return out;
}

std::vector<MethodInfo> GoItab::method_infos(const std::shared_ptr<GoItab>& self) {
  // getInterfaceMethods: a HashMap<Address, GoIMethod>, iterated in its order.
  const std::vector<std::uint64_t> funcs = fun_slice()->read_uint_list(mapper->ptr_size());
  auto iface = interface_type();
  if (iface == nullptr) throw JavaError("NullPointerException", "");
  const std::vector<GoIMethodPtr> methods = iface->methods();
  std::vector<MethodInfo> out;
  if (funcs.size() != methods.size()) {
    mapper->log.push_back("WARN Bad interface spec: " + structure_label().value_or("null") + ", iface length doesn't match function impl list");
    return out;
  }
  std::map<Address, GoIMethodPtr> by_address;
  std::vector<Address> order;
  const AddressSet loaded = mapper->program().loaded_and_initialized();
  for (std::size_t i = 0; i < funcs.size(); ++i) {
    if (funcs[i] == 0) continue;
    const Address a = mapper->code_address(funcs[i]);
    if (!loaded.contains(a)) continue;
    if (!by_address.contains(a)) order.push_back(a);
    by_address.insert_or_assign(a, methods[i]);
  }
  for (const Address& a : program::java_hash_order(order)) out.push_back(MethodInfo{a, nullptr, nullptr, self, by_address.at(a)});
  return out;
}

void GoItab::discover(std::set<std::uint64_t>& discovered) {
  try {
    if (auto iface = interface_type()) iface->discover(discovered);
    if (auto t = type()) t->discover(discovered);
  } catch (const IoError&) {
  }
}

std::optional<std::string> GoItab::structure_name() {
  auto t = type();
  auto iface = interface_type();
  if (t == nullptr || iface == nullptr) throw JavaError("NullPointerException", "");
  return t->symbol_name().str() + "__implements__" + iface->name();
}

std::optional<std::string> GoItab::structure_label() { return *structure_name() + "__itab"; }

std::optional<std::string> GoItab::structure_namespace() {
  auto t = type();
  if (t == nullptr) throw JavaError("NullPointerException", "");
  return t->structure_namespace();
}

std::string GoItab::to_string() {
  try {
    auto iface = interface_type();
    auto t = type();
    if (iface == nullptr || t == nullptr) throw JavaError("NullPointerException", "");
    std::string s = "itab for " + t->name() + " implements " + iface->name();
    const std::string methods = iface->method_list_string();
    if (!methods.empty()) s += "\n// Methods\n" + methods;
    return s;
  } catch (const IoError&) {
    return "ghidra.app.util.bin.format.golang.rtti.GoItab@" + hex(start);  // Object.toString, its hash unknowable
  }
}

void GoItab::markup_fields(MarkupSession& s) {
  s.field_reference(*this, "inter", [&] { return address_of(interface_type()); });
  s.field_reference(*this, "_type", [&] { return address_of(type()); });
  s.markup(interface_type(), false);
  s.markup(type(), false);
  // @PlateComment: toString.
  s.structure_comment(*this, edit::CommentKind::Plate, "", to_string(), "\n");
}

void GoItab::additional_markup(MarkupSession& s) {
  GoSlicePtr slice = fun_slice();
  std::vector<std::optional<Address>> funcs;
  for (const std::uint64_t off : slice->read_uint_list(mapper->ptr_size())) funcs.emplace_back(mapper->code_address(off));
  slice->markup_element_references(mapper->ptr_size(), funcs, s);
  GoSlicePtr extra = slice->sub_slice(1, slice->len - 1, mapper->ptr_size());
  extra->markup_array(*structure_name() + "_extra_itab_functions", structure_namespace(), nullptr, true, s);
}


// GoPcValueEvaluator.

namespace {

/// GoPcValueEvaluator: a pc-value table of a function, stepped through.
class PcValueEvaluator {
 public:
  PcValueEvaluator(GoFuncData& func, std::int64_t offset)
      : g_(*func.mapper), reader_(open(func, offset)), start_(reader_.index()), table_offset_(offset), entry_(static_cast<std::int64_t>(func.func_address->offset)), pc_(entry_) {
    quantum_ = g_.min_lc();
  }
  [[nodiscard]] std::int64_t pc() const { return pc_; }
  void reset() {
    reader_.set_index(start_);
    value_ = -1;
    pc_ = entry_;
  }
  std::int64_t max_pc() {
    (void)eval(INT64_MAX);
    return pc_;
  }
  std::int32_t eval(std::int64_t target) {
    while (pc_ <= target) {
      if (!step()) return -1;
    }
    return value_;
  }
  std::int32_t eval_next() { return eval(pc_); }

  void markup(MarkupSession& s) {
    const Address at = g_.data_address(start_);
    if (s.marked_up().contains(at)) return;
    char label[48];
    std::snprintf(label, sizeof label, "pctab[0x%llx]", static_cast<unsigned long long>(table_offset_));
    s.label_address(at, label);
    int count = 0;
    while (markup_step(s)) ++count;
    const std::uint64_t size = reader_.index() - start_;
    append_comment(g_, at, edit::CommentKind::Pre, "", "stepcount=" + std::to_string(count) + ",size=" + std::to_string(size), ",");
  }

 private:
  static Reader open(GoFuncData& func, std::int64_t offset) {
    GoModuledata* m = func.moduledata();
    if (m == nullptr) throw JavaError("NullPointerException", "");
    return func.mapper->reader(static_cast<std::uint64_t>(m->pc_value_table()->element_offset(1, static_cast<std::int32_t>(offset))));
  }
  bool step() {
    const std::int32_t uvdelta = reader_.next_uvarint_exact();
    if (uvdelta == 0 && pc_ != entry_) return false;  // a delta of 0 is only valid first
    value_ += -(uvdelta & 1) ^ (uvdelta >> 1);
    const std::int32_t pcdelta = reader_.next_uvarint_exact();
    pc_ += static_cast<std::int32_t>(static_cast<std::uint32_t>(pcdelta) * static_cast<std::uint32_t>(quantum_));
    return true;
  }
  /// LEB128Info.asUInt32: past an int's range an InvalidDataException (an IOException), which ends
  /// the function's pc table markup after the value's data is laid down.
  static std::int32_t as_uint32(std::int64_t v) {
    if (v < 0 || v > INT32_MAX) throw IoError("Value out of range for positive java 32 bit unsigned int: " + std::to_string(static_cast<std::uint64_t>(v)));
    return static_cast<std::int32_t>(v);
  }
  bool markup_step(MarkupSession& s) {
    const Reader::Leb128 uv = reader_.next_leb128();
    const Address uv_at = g_.data_address(uv.offset);
    if (s.marked_up().contains(uv_at)) return false;
    s.markup_address(uv_at, g_.uleb128(), uv.length);
    const std::int32_t uvdelta = as_uint32(uv.value);
    if (uvdelta == 0 && pc_ != entry_) {
      append_comment(g_, uv_at, edit::CommentKind::Eol, "", "end", ",");
      return false;
    }
    const std::int32_t vdelta = -(uvdelta & 1) ^ (uvdelta >> 1);
    value_ += vdelta;
    char msg[64];
    std::snprintf(msg, sizeof msg, "value+%d=0x%x", vdelta, static_cast<unsigned>(value_));
    append_comment(g_, uv_at, edit::CommentKind::Eol, "", msg, ",");
    const Reader::Leb128 pcd = reader_.next_leb128();
    const Address pc_at = g_.data_address(pcd.offset);
    s.markup_address(pc_at, g_.uleb128(), pcd.length);
    const std::int32_t pcdelta = as_uint32(pcd.value);
    const auto step = static_cast<std::int32_t>(static_cast<std::uint32_t>(pcdelta) * static_cast<std::uint32_t>(quantum_));
    pc_ += step;
    std::snprintf(msg, sizeof msg, "pc+0x%x=+0x%08llx", static_cast<unsigned>(step), static_cast<unsigned long long>(pc_ - entry_));
    append_comment(g_, pc_at, edit::CommentKind::Eol, "", msg, ",");
    return true;
  }

  Mapper& g_;
  Reader reader_;
  std::uint64_t start_;
  std::int64_t table_offset_;
  std::int64_t entry_;
  std::int64_t pc_;
  std::int32_t value_ = -1;
  int quantum_ = 1;
};

/// RecoveredArg: an argument's size, or an aggregate's.
struct RecoveredArg {
  std::optional<std::vector<RecoveredArg>> sub;
  int size = 0;
  bool partial = false;
  [[nodiscard]] bool has_partial() const {
    if (partial) return true;
    if (sub) {
      for (const RecoveredArg& a : *sub) {
        if (a.has_partial()) return true;
      }
    }
    return false;
  }
  void text(std::string& out) const {
    if (sub) {
      out += "struct? {";
      for (std::size_t i = 0; i < sub->size(); ++i) {
        if (i != 0) out += ", ";
        (*sub)[i].text(out);
      }
      out += "}";
    } else {
      out += size == -1 ? "..." : size == -2 ? "\?\?\?" : std::to_string(size);
    }
  }
};

}  // namespace

std::pair<Address, Address> GoFuncData::body() {
  try {
    const std::int64_t max = PcValueEvaluator(*this, pcfile).max_pc() - 1;
    if (max > entry) return {*func_address, Address{func_address->space, static_cast<std::uint64_t>(max)}};
  } catch (const IoError&) {
  }
  return {*func_address, *func_address};
}

std::optional<std::pair<std::string, int>> GoFuncData::source_file_info() {
  if (moduledata() == nullptr) return std::nullopt;
  const std::int32_t fileno = PcValueEvaluator(*this, pcfile).eval(entry);
  const std::int32_t line = PcValueEvaluator(*this, pcln).eval(entry);
  if (fileno < 0) return std::nullopt;
  const std::optional<std::string> file = source_filename(fileno);
  if (!file) return std::nullopt;
  return std::pair{*file, line};
}

std::string GoFuncData::recover_function_signature() {
  // RecoveredSignature.read: the ArgInfo funcdata's sizes, aggregates nested.
  constexpr int kEnd = 0xff, kStartAgg = 0xfe, kEndAgg = 0xfd, kDots = 0xfc, kTooLarge = 0xfb;
  std::vector<RecoveredArg> results;
  bool error = false;
  const std::int64_t at = funcdata_value(5);  // FUNCDATA_ArgInfo
  if (at != -1) {
    Reader r = mapper->reader(static_cast<std::uint64_t>(at));
    std::vector<std::vector<RecoveredArg>*> stack;
    std::vector<RecoveredArg>* parent = nullptr;
    std::vector<RecoveredArg>* current = &results;
    std::vector<std::unique_ptr<std::vector<RecoveredArg>>> owned;
    try {
      while (true) {
        const int b = r.next_u8();
        if (b == kEnd) break;
        if (b == kStartAgg) {
          parent = current;
          owned.push_back(std::make_unique<std::vector<RecoveredArg>>());
          current = owned.back().get();
          stack.push_back(current);
        } else if (b == kEndAgg) {
          if (parent == nullptr) throw IoError("no parent");
          parent->push_back(RecoveredArg{*current, 0, false});
          current = parent;
          // resultStack.pollLast: the last pushed, or none.
          if (!stack.empty()) {
            parent = stack.back();
            stack.pop_back();
          } else {
            parent = nullptr;
          }
        } else if (b == kDots) {
          current->push_back(RecoveredArg{std::nullopt, -1, true});
        } else if (b == kTooLarge) {
          current->push_back(RecoveredArg{std::nullopt, -2, true});
        } else {
          current->push_back(RecoveredArg{std::nullopt, r.next_u8(), false});
        }
      }
    } catch (const IoError&) {
      error = true;
    }
  }
  // RecoveredArg(results, 0, error).hasPartialFlag(): the error flag is that argument's partial
  // one, so an error is "[partial] [error]".
  bool partial = error;
  for (const RecoveredArg& a : results) partial = partial || a.has_partial();
  std::string out;
  if (partial) out += "[partial] ";
  if (error) out += "[error] ";
  out += "func " + name() + "(";
  for (std::size_t i = 0; i < results.size(); ++i) {
    if (i != 0) out += ", ";
    results[i].text(out);
  }
  return out + ") \?\?\?";
}

void GoFuncData::markup_source_file_info() {
  if (moduledata() == nullptr) return;
  try {
    PcValueEvaluator files(*this, pcfile);
    PcValueEvaluator lines(*this, pcln);
    std::int64_t pc = entry;
    std::int64_t prev = -1;
    std::int32_t line = 0;
    while ((line = lines.eval_next()) > 0) {
      const std::int32_t file_no = files.eval(pc);
      if (file_no < 0) break;
      files.reset();
      // A line's entry only where the file changes, as Java has it.
      if (file_no != prev) {
        prev = file_no;
        std::optional<std::string> name = source_filename(file_no);
        if (!name) throw JavaError("NullPointerException", "");
        if (*name != kAutogenerated) {
          // FSUtilities.normalizeNativePath.
          std::string path = *name;
          std::ranges::replace(path, '\\', '/');
          path = formats::dwarf::append_path("/", path);
          // Java writes it here; the mapper does, with all the functions' (write_source_lines).
          mapper->source_lines.push_back({std::move(path), line, mapper->code_address(static_cast<std::uint64_t>(pc)), lines.pc() - pc, mapper->log.size()});
        }
      }
      pc = lines.pc();
    }
  } catch (const IoError& e) {
    mapper->log.push_back(std::string("ERROR Failed to set source file info ") + e.what());
  }
}

void GoFuncData::markup_fields(MarkupSession& s) {
  if (mapping->field("entryoff")) {
    s.field_comment(*this, "entryoff", edit::CommentKind::Eol, description(), ";");
    s.field_reference(*this, "entryoff", [&] { return func_address; });
  }
  if (mapping->field("entry")) {
    s.field_comment(*this, "entry", edit::CommentKind::Eol, description(), ";");
    s.field_reference(*this, "entry", [&] { return func_address; });
  }
  s.field_reference(*this, "nameoff", [&] { return name_address(); });
  s.field_reference(*this, "deferreturn", [&] { return deferreturn_address(); });
  s.field_reference(*this, "pcfile", [&] { return pctab_ref(pcfile); });
  s.field_reference(*this, "pcln", [&] { return pctab_ref(pcln); });
  s.field_reference(*this, "pcsp", [&] { return pctab_ref(pcsp); });
  if (mapping->field("flag") && !flags_empty()) s.field_comment(*this, "flag", edit::CommentKind::Eol, flags_string(), ";");
}

void GoFuncData::additional_markup(MarkupSession& s) {
  TypeManager& types = mapper->types();
  edit::TypeMaker& mk = mapper->maker();
  const auto array = [&](int n) {
    auto t = mk.array(types.data_type("uint32"), n, -1);
    if (!t) throw JavaError("IllegalArgumentException", t.error().message);
    return *t;
  };
  if (npcdata > 0) {
    const Address a{address().space, address().offset + pcdata_start_offset(0)};
    s.markup_address(a, array(npcdata));
    s.label_address(a, *structure_label() + "___pcdata", structure_namespace());
  }
  if (nfuncdata > 0) {
    const Address a{address().space, address().offset + pcdata_start_offset(npcdata)};
    s.markup_address(a, array(nfuncdata));
    s.label_address(a, *structure_label() + "___array", structure_namespace());
  }
  if (const auto defer = deferreturn_address()) {
    const SymbolName n = symbol_name();
    s.label_address(*defer, n.str() + "_deferreturn", n.package_path);
  }
  try {
    PcValueEvaluator(*this, pcfile).markup(s);
    PcValueEvaluator(*this, pcln).markup(s);
    PcValueEvaluator(*this, pcsp).markup(s);
  } catch (const IoError&) {
  }
}

bool GoString::is_valid(const AddressSet& chars, const std::function<bool(const std::string&)>& validator) {
  if (len <= 0 || len > kMaxSaneLength) return false;
  const Address start_at = address();
  const auto range = data_range();
  if (!range || !chars.contains(range->first, range->second)) return false;
  if (!data_type_fits(*mapper, structure_type(), start_at, true)) return false;
  const std::int64_t max_valid = static_cast<std::int64_t>(chars.last().offset - range->first.offset) - 1;
  if (len > max_valid) return false;
  if (!data_type_fits(*mapper, char_array_type(), range->first, true)) return false;
  // hasOffcutReferences: an address referred to inside the characters, past their first.
  const auto& to = mapper->model().references().to();
  auto it = to.lower_bound(range->first);
  if (it != to.end() && it->first == range->first) ++it;
  if (it != to.end() && it->first <= range->second) return false;
  return validator(value());
}

bool GoString::is_valid_inline(const AddressSet& chars, const std::function<bool(const std::string&)>& validator) {
  if (len <= 0 || len > kMaxSaneLength) return false;
  const Address start_at = string_address();
  const std::uint64_t end_offset = start_at.offset + static_cast<std::uint64_t>(len - 1);
  if (end_offset < start_at.offset || end_offset > start_at.space->max_offset()) return false;  // addNoWrap
  const Address end_at{start_at.space, end_offset};
  if (!chars.contains(start_at) || !chars.contains(end_at)) return false;
  const std::int64_t max_valid = static_cast<std::int64_t>(chars.last().offset - start_at.offset) - 1;
  if (len > max_valid) return false;
  if (!data_type_fits(*mapper, char_array_type(), start_at, true)) return false;
  return validator(value());
}

}  // namespace geryon::analysis::golang
