// GoRttiMapper and the DataTypeMapper it is (ghidra.app.util.bin.format.golang.rtti and
// structmapping): finding a Go binary's build info, version and API snapshot, its structure
// mappings, its first moduledata, functions, types and methods, and the function definitions the
// Golang Symbols analyzer applies.

#include <algorithm>
#include <cstdio>
#include <utility>

#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"
#include "golang.hh"

namespace geryon::analysis::golang {

namespace {

using K = DataType::Kind;

/// GoRttiMapper.SUPPORTED_VERSIONS.
const fg::GoVerRange& supported_versions() {
  static const fg::GoVerRange kSupported = fg::GoVerRange::parse("1.15-1.26");
  return kSupported;
}

/// GOLANG_STRUCTMAPPED_CLASSES, in registration order, with their mapped fields in the order
/// StructureMappingInfo reads them (a superclass's first).
const std::vector<ClassSpec>& class_specs() {
  static const std::vector<ClassSpec> kSpecs = [] {
    const FieldSpec typ{"typ", {"typ", "Type"}};
    std::vector<ClassSpec> s;
    s.push_back({"GoModuledata",
                 {"runtime.moduledata"},
                 {{"pcHeader", {}, "1.16+"}, {"funcnametab", {}, "1.16+"}, {"cutab", {}, "1.16+"}, {"filetab"}, {"pctab", {}, "1.16+"},
                  {"pclntable"}, {"ftab"}, {"data"}, {"edata"}, {"bss"}, {"ebss"}, {"noptrbss"}, {"enoptrbss"}, {"text"}, {"etext"},
                  {"noptrdata"}, {"enoptrdata"}, {"typesOffset", {"types"}}, {"typesEndOffset", {"etypes"}}, {"gofunc", {}, {}, true},
                  {"end"}, {"typeLinks", {"typelinks"}}, {"itablinks"}, {"textsectmap"}}});
    s.push_back({"GoName", {"GoName"}, {{"flags"}, {"name"}, {"tag"}, {"pkgPath"}}, true});
    s.push_back({"GoVarlenString", {"GoVarlenString"}, {{"strlenLen", {"strlen"}}, {"bytes", {"value"}}}, true});
    s.push_back({"GoSlice", {"runtime.slice"}, {{"array"}, {"len"}, {"cap"}}});
    s.push_back({"GoBaseType",
                 {"runtime._type", "internal/abi.Type"},
                 {{"size", {"size", "Size_"}, {}, false, -1, Sign::Unsigned}, {"ptrdata", {"ptrdata", "PtrBytes"}}, {"tflag"}, {"kind", {"kind", "Kind_"}}, {"str"}, {"ptrToThis"}}});
    s.push_back({"GoTypeDetector", {"runtime._type", "internal/abi.Type"}, {{"kind", {"kind", "Kind_"}}}});
    s.push_back({"GoPlainType", {"runtime._type", "internal/abi.Type"}, {typ}, true});
    s.push_back({"GoUncommonType", {"runtime.uncommontype", "internal/abi.UncommonType"}, {{"pkgpath_nameOff", {"pkgpath"}}, {"mcount"}, {"xcount"}, {"moff"}}});
    s.push_back({"GoArrayType", {"runtime.arraytype", "internal/abi.ArrayType"}, {typ, {"elem"}, {"slice"}, {"len"}}});
    s.push_back({"GoChanType", {"runtime.chantype", "internal/abi.ChanType"}, {typ, {"elem"}, {"dir"}}});
    s.push_back({"GoFuncType", {"runtime.functype", "internal/abi.FuncType"}, {typ, {"inCount"}, {"outCount"}}});
    s.push_back({"GoInterfaceType", {"runtime.interfacetype", "internal/abi.InterfaceType"}, {typ, {"pkgpath"}, {"mhdr", {"mhdr", "Methods"}}}});
    s.push_back({"GoMapType",
                 {"runtime.maptype", "internal/abi.MapType", "internal/abi.OldMapType"},
                 {typ, {"key"}, {"elem"}, {"bucket", {}, "-1.25"}, {"group", {}, "1.26-"}, {"hasher"}, {"keysize", {}, "-1.25"},
                  {"elemsize", {"elemsize", "ValueSize"}, "-1.25"}, {"bucketsize", {}, "-1.25"}, {"flags"}}});
    s.push_back({"GoPointerType", {"runtime.ptrtype", "internal/abi.PtrType"}, {typ, {"elem"}}});
    s.push_back({"GoSliceType", {"runtime.slicetype", "internal/abi.SliceType"}, {typ, {"elem"}}});
    s.push_back({"GoIface", {"runtime.iface"}, {{"tab"}, {"data"}}});
    s.push_back({"GoStructType", {"runtime.structtype", "internal/abi.StructType"}, {typ, {"pkgPath"}, {"fields"}}});
    s.push_back({"GoMethod", {"runtime.method", "internal/abi.Method"}, {{"name"}, {"mtyp"}, {"ifn"}, {"tfn"}}});
    s.push_back({"GoStructField", {"runtime.structfield", "internal/abi.StructField"}, {{"name"}, {"typ"}, {"offsetAnon", {}, "-1.18"}, {"offset", {}, "1.19+"}}});
    s.push_back({"GoIMethod", {"runtime.imethod", "internal/abi.Imethod"}, {{"name"}, {"ityp", {"ityp", "Typ"}}}});
    s.push_back({"GoFunctabEntry", {"runtime.functab"}, {{"entryoff", {}, "1.18+"}, {"entry", {}, "-1.17"}, {"funcoff"}}});
    s.push_back({"GoFuncData",
                 {"runtime._func"},
                 {{"entryoff", {"entryoff", "entryOff"}, "1.18+"}, {"entry", {}, "-1.17"}, {"nameoff", {"nameoff", "nameOff"}}, {"deferreturn"},
                  {"pcfile"}, {"pcln"}, {"pcsp"}, {"npcdata"}, {"cuOffset", {}, "1.16+"}, {"funcID"}, {"flag", {}, "1.17+"}, {"nfuncdata"}}});
    s.push_back({"GoItab", {"runtime.itab", "internal/abi.ITab"}, {{"inter", {"inter", "Inter"}}, {"_type", {"_type", "Type"}}, {"fun"}}});
    s.push_back({"GoString", {"string"}, {{"str"}, {"len"}}});
    s.push_back({"GoPcHeader",
                 {"runtime.pcHeader"},
                 {{"magic"}, {"minLC"}, {"ptrSize"}, {"textStart", {}, "1.18-1.25"}, {"funcnameOffset", {}, "1.16+"}, {"cuOffset", {}, "1.16+"},
                  {"filetabOffset", {}, "1.16+"}, {"pctabOffset", {}, "1.16+"}, {"pclnOffset", {}, "1.16+"}}});
    return s;
  }();
  return kSpecs;
}

std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
  return s;
}

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// MemoryByteProvider.createMemoryBlockByteProvider's bytes: none for a block without them.
std::optional<std::vector<std::byte>> block_bytes(const program::Program& p, const program::MemoryBlock& b) {
  if (!b.initialized()) return std::nullopt;
  std::vector<std::byte> out(static_cast<std::size_t>(b.length));
  if (!p.read_block(b, 0, out)) return std::nullopt;
  return out;
}

/// String.hashCode, over the UTF-16 a UTF-8 string is.
std::int32_t java_string_hash(std::string_view s) {
  std::uint32_t h = 0;
  for (std::size_t i = 0; i < s.size();) {
    const auto c = static_cast<unsigned char>(s[i]);
    std::uint32_t cp = c;
    int n = 1;
    if (c >= 0xf0 && i + 3 < s.size() + 0) {
      cp = ((c & 0x07u) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3fu) << 12) | ((static_cast<unsigned char>(s[i + 2]) & 0x3fu) << 6) | (static_cast<unsigned char>(s[i + 3]) & 0x3fu);
      n = 4;
    } else if (c >= 0xe0 && i + 2 < s.size()) {
      cp = ((c & 0x0fu) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3fu) << 6) | (static_cast<unsigned char>(s[i + 2]) & 0x3fu);
      n = 3;
    } else if (c >= 0xc0 && i + 1 < s.size()) {
      cp = ((c & 0x1fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3fu);
      n = 2;
    }
    i += static_cast<std::size_t>(n);
    if (cp >= 0x10000) {
      cp -= 0x10000;
      h = 31 * h + (0xd800 + (cp >> 10));
      h = 31 * h + (0xdc00 + (cp & 0x3ff));
    } else {
      h = 31 * h + cp;
    }
  }
  return static_cast<std::int32_t>(h);
}

/// ElfLoader.isElf and the other loaders' names, as Program.getExecutableFormat gives them.
std::string executable_format(const program::Program& p) { return p.option("Program Information", "Executable Format").value_or(""); }

}  // namespace

bool is_golang_program(const program::Program& p) { return p.compiler_spec_id() == kCspecName; }

// Mapping.

int Mapping::length(edit::TypeMaker& maker) const {
  if (structure == nullptr) throw JavaError("IllegalArgumentException", "");
  return maker.length(*structure);
}

const Mapping::Field* Mapping::field(std::string_view java) const {
  for (const Field& f : fields) {
    if (f.java == java) return &f;
  }
  return nullptr;
}

std::string Mapping::description() const { return std::string(spec->java) + "-" + structure_name; }

// Mapped.

Address Mapped::address() const { return mapper->data_address(start); }

int Mapped::length() const { return structure != nullptr ? mapper->maker().length(*structure) : 0; }

std::uint64_t Mapped::end() const { return start + static_cast<std::uint64_t>(length()); }

DataTypePtr Mapped::structure_type() {
  if (structure == nullptr && mapping != nullptr) {
    // createStructureDataType: the FieldOutput fields added in turn to a structure named for the
    // class's structure, a varlen field's size added to the name.
    edit::TypeMaker& maker = mapper->maker();
    DataTypePtr s = maker.structure(kGolangCategory, mapping->structure_name, 0);
    std::string suffix;
    output_fields(*s, suffix);
    if (!suffix.empty()) s->name = mapping->structure_name + suffix;
    structure = s;
  }
  return structure;
}

std::optional<int> Mapped::field_offset(std::string_view java) {
  const Mapping::Field* f = mapping != nullptr ? mapping->field(java) : nullptr;
  if (f == nullptr) return std::nullopt;
  if (f->dtc) return f->dtc->offset;
  // A late binding's component, by name, in the context's structure.
  if (structure == nullptr) return std::nullopt;
  for (const DataType::Component& c : structure->components) {
    if (c.name && *c.name == f->name) return c.offset;
  }
  return std::nullopt;
}

std::optional<std::string> Mapped::structure_label() {
  const std::optional<std::string> name = structure_name();
  if (!name) return std::nullopt;
  return *name + "___" + mapping->structure_name;
}

// Mapper.

Mapper::Mapper(Manager& m, fg::BuildInfo info, GoVer ver, fg::ApiSnapshot snapshot)
    : m_(m),
      maker_(std::make_unique<edit::TypeMaker>(m.editor())),
      memory_(std::make_unique<MemoryProvider>(m)),
      build_info_(std::move(info)),
      ver_(ver),
      ptr_size_(build_info_.pointer_size),
      little_(!m.program().big_endian()),
      snapshot_(std::move(snapshot)) {
  std::vector<std::string> warnings;
  reg_info_ = register_info_for(m.program(), ver_, m.model().sleigh().instruction_alignment(), warnings);
  for (std::string& w : warnings) log.push_back("WARN " + std::move(w));
  if (reg_info_.has_abi_internal_param_registers() && has_calling_convention(kAbiInternal)) default_cc_ = std::string(kAbiInternal);
  types_ = std::make_unique<TypeManager>(*this, snapshot_);
  // initStructMappings.
  try {
    register_structures();
  } catch (const IoError& e) {
    if (snapshot_.is_invalid()) throw BootstrapInfo("Missing Go bootstrap type info, unable to extract Go RTTI info.");
    throw IoError("Invalid Go bootstrap struct mapping info: " + ver_.str());
  }
}

Mapper::~Mapper() {
  types_.reset();
  maker_->release();
}

std::unique_ptr<Mapper> Mapper::create(Manager& m, const std::function<void(const std::string&)>& log) {
  const program::Program& p = m.program();
  // GoBuildInfo.fromProgram: the buildinfo section's, else one in the first 512 bytes of .data.
  fg::Memory memory;
  memory.read = [&](std::uint64_t at, std::uint64_t length) {
    const Address a{p.addresses().default_space(), at};
    const std::vector<std::uint8_t> got = m.model().bytes(a, static_cast<int>(length));
    if (got.size() != length) throw IoError("Unable to read bytes at " + program::ghidra_address_string(a));
    std::vector<std::byte> out(got.size());
    std::ranges::transform(got, out.begin(), [](std::uint8_t b) { return static_cast<std::byte>(b); });
    return out;
  };
  memory.unsigned_type = [](int) { return std::string("undefined"); };  // the structure isn't laid down here
  const auto read_at = [&](const program::MemoryBlock* b, std::uint64_t offset) -> std::optional<fg::BuildInfo> {
    if (b == nullptr) return std::nullopt;
    const auto bytes = block_bytes(p, *b);
    if (!bytes) return std::nullopt;
    const formats::ByteProvider provider = formats::ByteProvider::from_bytes(*bytes, b->name);
    try {
      formats::BinaryReader r(provider, !p.big_endian(), offset);
      return fg::read_build_info(r, !p.big_endian(), memory);
    } catch (const IoError&) {
      return std::nullopt;
    } catch (const fg::Failure& e) {
      throw JavaError("IndexOutOfBoundsException", e.message);
    }
  };
  std::optional<fg::BuildInfo> info;
  {
    // getFirstGoSection("go.buildinfo", "go_buildinfo"): ".x" then "__x" for each.
    const program::MemoryBlock* section = nullptr;
    for (std::string_view name : {"go.buildinfo", "go_buildinfo"}) {
      for (std::string_view prefix : {".", "__"}) {
        for (const program::MemoryBlock& b : p.blocks()) {
          if (section == nullptr && b.name == std::string(prefix) + std::string(name)) section = &b;
        }
      }
    }
    info = read_at(section, 0);
    if (!info) {
      const program::MemoryBlock* data = nullptr;
      for (std::string_view prefix : {".", "__"}) {
        for (const program::MemoryBlock& b : p.blocks()) {
          if (data == nullptr && b.name == std::string(prefix) + "data") data = &b;
        }
      }
      if (data != nullptr) {
        if (const auto bytes = block_bytes(p, *data)) {
          const std::int64_t offset = fg::find_build_info(*bytes, 512);
          if (offset != -1) info = read_at(data, static_cast<std::uint64_t>(offset));
        }
      }
    }
  }
  if (!info || GoVer::parse(info->version).is_invalid()) {
    // GoBuildInfo.fromFallbackInfo: the Program Information option, if it's a version.
    const std::string fallback = p.option("Program Information", fg::kFallbackVersionOption).value_or("");
    if (!fallback.empty() && !GoVer::parse(fallback).is_invalid()) {
      fg::BuildInfo f;
      f.pointer_size = p.pointer_size();
      f.big_endian = p.big_endian();
      f.version = fallback;
      f.path = "unknown path";
      info = std::move(f);
    }
  }
  if (!info) return nullptr;
  const GoVer ver = GoVer::parse(info->version);
  if (ver.is_invalid()) throw BootstrapInfo("Invalid Go version string [" + info->version + "]");
  if (!supported_versions().contains(ver)) log("ERROR Untested Go version [" + ver.str() + "]");

  // getGOARCH and getGOOS: the build settings, else what the program is.
  std::string goarch = info->setting("GOARCH").value_or("");
  if (!info->setting("GOARCH")) {
    const std::string& id = p.language_id();
    std::string arch = lower(id.substr(0, id.find(':') == std::string::npos || id.find(':') == 0 ? id.size() : id.find(':')));
    arch += "_" + std::to_string(p.pointer_size() * 8);
    static const std::map<std::string, std::string> kArch = {{"aarch64_64", "arm64"}, {"arm_32", "arm"}, {"mips_64", "mips64"},
                                                             {"mips_32", "mips"},     {"x86_64", "amd64"}, {"x86_32", "386"}};
    const auto it = kArch.find(arch);
    goarch = it != kArch.end() ? it->second : "unknown";
    if ((goarch == "mips" || goarch == "mips64" || goarch == "ppc64") && !p.big_endian()) goarch += "le";
  }
  std::string goos = info->setting("GOOS").value_or("");
  if (!info->setting("GOOS")) {
    const std::string format = executable_format(p);
    if (format == "Executable and Linking Format (ELF)") {
      goos = "linux";
    } else if (format == "Portable Executable (PE)") {
      goos = "windows";
    } else if (format == "Mac OS X Mach-O") {
      goos = "darwin";
    } else {
      goos = "unknown";
    }
  }
  const std::filesystem::path dir = m.install() / "Ghidra" / "Features" / "Base" / "data" / "typeinfo" / "golang";
  auto snapshot = fg::load_api_snapshot(dir, ver, goarch, goos, [&](bool warning, const std::string& message) {
    log((warning ? "WARN " : "INFO ") + message);
  });
  if (!snapshot) throw IoError(snapshot.error().message);
  if (!snapshot->ver().is_invalid()) log("INFO Using Go API snapshot for version " + snapshot->ver().str());
  std::unique_ptr<Mapper> mapper(new Mapper(m, std::move(*info), ver, std::move(*snapshot)));
  for (const std::string& line : mapper->log) log(line);
  mapper->log.clear();
  mapper->init();
  for (const std::string& line : mapper->log) log(line);
  mapper->log.clear();
  return mapper;
}

void Mapper::register_structures() {
  for (const ClassSpec& spec : class_specs()) {
    Mapping mapping;
    mapping.spec = &spec;
    // getType(structNames, Structure.class): the first that's a structure.
    for (std::string_view name : spec.structures) {
      DataTypePtr t = type_named(std::string(name));
      if (t != nullptr && t->kind == K::Structure) {
        mapping.structure = t;
        break;
      }
    }
    if (mapping.structure == nullptr) {
      std::string names;
      for (std::string_view n : spec.structures) names += (names.empty() ? "" : "|") + std::string(n);
      if (!spec.reader) throw IoError("Missing struct definition for class " + std::string(spec.java) + ", structure name: [" + names + "]");
      if (spec.structures.size() != 1) throw IoError("Bad StructMapping,StructureReader definition for class " + std::string(spec.java) + ", structure name: [" + names + "]");
    }
    mapping.structure_name = mapping.structure != nullptr ? mapping.structure->name : std::string(spec.structures.front());
    // indexStructFields: the defined components by lower-cased name.
    std::map<std::string, DataType::Component> lookup;
    if (mapping.structure != nullptr) {
      for (const DataType::Component& c : mapping.structure->components) {
        if (c.name) lookup.insert_or_assign(lower(*c.name), c);
      }
    }
    for (const FieldSpec& f : spec.fields) {
      if (!f.present_when.empty()) {
        auto present = fg::GoVerSet::parse(f.present_when);
        if (!present || present->is_empty()) throw IoError("Invalid 'presentWhen' value [" + std::string(f.present_when) + "]");
        if (!present->contains(ver_)) continue;
      }
      std::vector<std::string_view> names = f.names;
      if (names.empty()) names.push_back(f.java);
      std::optional<DataType::Component> dtc;
      for (std::string_view n : names) {
        if (const auto it = lookup.find(lower(std::string(n))); it != lookup.end()) {
          dtc = it->second;
          break;
        }
      }
      Mapping::Field field;
      field.java = std::string(f.java);
      if (!spec.reader) {
        if (!dtc) {
          if (f.optional) continue;
          std::string list = "[";
          for (std::size_t i = 0; i < names.size(); ++i) list += (i ? ", " : "") + std::string(names[i]);
          throw IoError("Missing structure field: " + mapping.structure_name + "." + list + "] for " + std::string(spec.java) + "." + std::string(f.java));
        }
        // createEarlyBinding: signedness from the component's type unless given, its length.
        field.name = dtc->name.value_or("");
        field.dtc = dtc;
        Sign sign = f.sign;
        if (sign == Sign::Unspecified) {
          const DataTypePtr base = edit::TypeMaker::typedef_base(dtc->type);
          sign = base != nullptr && edit::TypeMaker::is_integer(*base) && base->builtin != nullptr && base->builtin->is_signed == 0 ? Sign::Unsigned : Sign::Signed;
        }
        field.is_unsigned = sign == Sign::Unsigned;
        field.length = f.length != -1 ? f.length : dtc->length;
      } else {
        field.name = std::string(names.front());
        field.is_unsigned = f.sign == Sign::Unsigned;
        field.length = f.length;
      }
      mapping.fields.push_back(std::move(field));
    }
    mappings_.insert_or_assign(std::string(spec.java), std::move(mapping));
  }
}

const Mapping* Mapper::mapping(std::string_view java) const {
  const auto it = mappings_.find(java);
  return it != mappings_.end() ? &it->second : nullptr;
}

const Mapping& Mapper::require_mapping(std::string_view java) const {
  const Mapping* m = mapping(java);
  if (m == nullptr) throw JavaError("IllegalArgumentException", "Unknown structure mapped class: " + std::string(java));
  return *m;
}

DataTypePtr Mapper::type_named(const std::string& name) {
  try {
    DataTypePtr result = types_->find_data_type(name);
    if (result == nullptr && name == "runtime.pcHeader") {
      // createArtificialGoPcHeaderStructure: for 1.15 and before, so a moduledata can refer to one.
      if (artificial_pcheader_ == nullptr) {
        edit::TypeMaker& mk = *maker_;
        DataTypePtr s = mk.structure(kGolangCategory, "runtime.pcHeader", 0);
        s->description = "Artificial structure created by Ghidra to represent the header of the pclntable";
        mk.set_default_packing(*s);
        const auto add = [&](int size, const char* field) {
          auto t = mk.unsigned_integer(size, false);
          if (!t || !mk.add(*s, *t, -1, std::string(field), std::nullopt)) throw IoError("artificial pcHeader");
        };
        add(4, "magic");
        add(1, "pad1");
        add(1, "pad2");
        add(1, "minLC");
        add(1, "ptrSize");
        artificial_pcheader_ = s;
      }
      result = artificial_pcheader_;
    }
    return result;
  } catch (const IoError& e) {
    log.push_back("WARN Unable to find Go type " + name);
    return nullptr;
  }
}

Address Mapper::data_address(std::uint64_t offset) const { return Address{memory_->space(), offset}; }

bool Mapper::has_calling_convention(std::string_view name) { return model().functions().conventions().find(std::string(name)) != nullptr; }

std::int8_t Mapper::min_lc() const {
  if (min_lc_ == 0) throw IoError("Unknown Go minLC value");
  return min_lc_;
}

GoModuledata* Mapper::containing_module(std::uint64_t offset) const {
  for (const GoModuledataPtr& m : modules_) {
    if (static_cast<std::uint64_t>(m->types) <= offset && offset < static_cast<std::uint64_t>(m->etypes)) return m.get();
  }
  return nullptr;
}

GoModuledata* Mapper::containing_module_by_funcdata(std::uint64_t offset) const {
  for (const GoModuledataPtr& m : modules_) {
    if (m->pclntable->contains_offset(static_cast<std::int64_t>(offset), 1)) return m.get();
  }
  return nullptr;
}

StorageAllocator Mapper::new_storage_allocator() { return StorageAllocator(reg_info_, m_.program()); }

GoFuncDataPtr Mapper::function_data(Address a) const {
  const auto it = funcdata_by_addr_.find(a);
  return it != funcdata_by_addr_.end() ? it->second : nullptr;
}

GoFuncDataPtr Mapper::function_by_name(const std::string& name) const {
  const auto it = funcdata_by_name_.find(name);
  return it != funcdata_by_name_.end() ? it->second : nullptr;
}

std::vector<GoFuncDataPtr> Mapper::functions_matching(const std::function<bool(const std::string&)>& pattern) const {
  // HashMap<String, GoFuncData>'s entrySet order.
  std::vector<std::int32_t> hashes;
  for (const std::string& name : funcdata_name_order_) {
    hashes.push_back(java_string_hash(name));
  }
  std::vector<GoFuncDataPtr> out;
  for (const std::size_t i : program::java_hash_set_order(hashes)) {
    const std::string& name = funcdata_name_order_[i];
    if (pattern(name)) out.push_back(funcdata_by_name_.at(name));
  }
  return out;
}

std::vector<GoFuncDataPtr> Mapper::all_functions() const {
  // new ArrayList<>(funcdataByAddr.values()): the HashMap's order of the addresses put in it.
  std::vector<GoFuncDataPtr> out;
  for (const Address& a : program::java_hash_order(funcdata_addr_order_)) out.push_back(funcdata_by_addr_.at(a));
  return out;
}

const MethodInfo* Mapper::method_info_for(Address func) const {
  const auto it = methods_by_addr_.find(func);
  if (it == methods_by_addr_.end()) return nullptr;
  for (const MethodInfo& mi : it->second) {
    if (mi.is_type_method() && mi.is_tfn(func)) return &mi;
  }
  return nullptr;
}

std::optional<Address> Mapper::address_of(const Mapped* obj) {
  if (obj == nullptr || obj->mapping == nullptr || obj->artificial) return std::nullopt;
  return obj->address();
}

GoNamePtr Mapper::go_name(std::uint64_t offset) { return offset != 0 ? read<GoName>(offset) : nullptr; }

GoNamePtr Mapper::resolve_name_off(std::uint64_t ptr_in_module, std::int64_t off) {
  if (off == 0) return nullptr;
  const GoModuledata* module = containing_module(ptr_in_module);
  if (module == nullptr) throw IoError("Unable to find containing module for structure at 0x" + hex(ptr_in_module));
  return go_name(static_cast<std::uint64_t>(module->types + off));
}

std::optional<Address> Mapper::resolve_text_off(std::uint64_t ptr_in_module, std::int64_t off) {
  if (off == -1 || off == 0xffffffffLL) return std::nullopt;
  const GoModuledata* module = containing_module(ptr_in_module);
  if (module == nullptr) return std::nullopt;
  // getText().add(off): AddressOutOfBoundsException past the space.
  const Address text = module->text_address();
  const std::uint64_t to = text.offset + static_cast<std::uint64_t>(off);
  if ((off >= 0 && (to < text.offset || to > text.space->max_offset())) || (off < 0 && static_cast<std::uint64_t>(-off) > text.offset)) {
    throw JavaError("AddressOutOfBoundsException", "Address Overflow in add: " + program::ghidra_address_string(text) + " + 0x" + hex(static_cast<std::uint64_t>(off)));
  }
  return Address{text.space, to};
}

GoNamePtr Mapper::safe_name(const std::function<GoNamePtr()>& supplier, Mapped& instance, const std::optional<std::string>& default_value) {
  std::optional<std::string> fallback = default_value;
  try {
    if (GoNamePtr result = supplier()) return result;
  } catch (const IoError&) {
    fallback = std::nullopt;  // where reading failed, the default isn't used
  }
  // A quirk kept: Java's ternary gives "invalid_object" for any default that isn't null, so the
  // default is never the name; only a failed read with a context names the structure and offset.
  std::string name = "invalid_object";
  if (!fallback && instance.mapping != nullptr) name = instance.mapping->structure_name + "_" + hex(instance.start);
  auto fake = std::make_shared<GoName>();
  fake->fake = name;
  return fake;
}

const program::MemoryBlock* Mapper::go_section(std::string_view name) {
  for (std::string_view prefix : {".", "__"}) {
    for (const program::MemoryBlock& b : program().blocks()) {
      if (b.name.size() == prefix.size() + name.size() && b.name.starts_with(prefix) && b.name.ends_with(name)) return &b;
    }
  }
  return nullptr;
}

const program::MemoryBlock* Mapper::first_go_section(std::initializer_list<std::string_view> names) {
  for (std::string_view n : names) {
    if (const program::MemoryBlock* b = go_section(n)) return b;
  }
  return nullptr;
}

std::optional<Address> Mapper::go_symbol(const std::string& name) {
  // getSymbols(prefix + name, null): the global namespace's, exactly one.
  for (std::string_view prefix : {"", "_"}) {
    const std::string wanted = std::string(prefix) + name;
    std::optional<Address> found;
    int count = 0;
    for (const program::Symbol& s : model().symbols().all()) {
      if (s.parent == 0 && model().symbols().name(s) == wanted) {
        ++count;
        found = s.address;
      }
    }
    if (count == 1) return found;
  }
  return std::nullopt;
}

AddressSet Mapper::string_struct_range() const {
  AddressSet out;
  for (const GoModuledataPtr& m : modules_) {
    out.add(code_address(static_cast<std::uint64_t>(m->data)), code_address(static_cast<std::uint64_t>(m->edata)));
    out.add(code_address(static_cast<std::uint64_t>(m->etext)), code_address(static_cast<std::uint64_t>(m->end_)));
  }
  return out;
}

AddressSet Mapper::string_data_range() const {
  AddressSet out;
  for (const GoModuledataPtr& m : modules_) out.add(code_address(static_cast<std::uint64_t>(m->etext)), code_address(static_cast<std::uint64_t>(m->end_)));
  return out;
}

AddressSet Mapper::text_addresses() const {
  AddressSet out;
  for (const GoModuledataPtr& m : modules_) out.add(code_address(static_cast<std::uint64_t>(m->text)), code_address(static_cast<std::uint64_t>(m->etext)));
  return out;
}

AddressSet Mapper::uninitialized_noptr_data_range() const {
  AddressSet out;
  for (const GoModuledataPtr& m : modules_) out.add(code_address(static_cast<std::uint64_t>(m->noptrbss)), code_address(static_cast<std::uint64_t>(m->enoptrbss)));
  return out;
}

std::optional<Address> Mapper::zerobase_address() {
  // getZerobaseAddress: runtime.zerobase, the artificial one, else the image base space's start.
  if (auto a = go_symbol("runtime.zerobase")) return a;
  if (auto a = go_symbol(std::string(kArtificialZerobase))) return a;
  const Address base = program().image_base();
  log.push_back("WARN Unable to find Go runtime.zerobase, using " + program::ghidra_address_string(Address{base.space, 0}));
  return Address{base.space, 0};
}

void Mapper::edit(const std::function<Result<void>()>& body) {
  if (auto r = m_.step("Golang", body); !r) throw EditFailure(r.error());
}

Result<void> Mapper::attempt(const std::function<Result<void>()>& body) {
  auto r = m_.step("Golang", body);
  if (!r && (r.error().code == Errc::Internal || r.error().code == Errc::Io)) throw EditFailure(r.error());
  return r;
}

DataTypePtr Mapper::resolve(const DataTypePtr& t, edit::ConflictHandler handler) {
  if (t->program_id) return t;
  // A built-in is the program's same type however often it's resolved.
  if (t == uleb128_made_ && uleb128_stored_ != nullptr) return uleb128_stored_;
  DataTypePtr resolved;
  edit([&]() -> Result<void> {
    auto r = maker_->resolve(t, handler);
    if (!r) return std::unexpected(r.error());
    resolved = *r;
    return {};
  });
  if (t == uleb128_made_) uleb128_stored_ = resolved;
  return resolved;
}

const DataTypePtr& Mapper::uleb128() {
  if (uleb128_made_ == nullptr) uleb128_made_ = maker_->builtin("UnsignedLeb128DataType");
  return uleb128_made_;
}

void Mapper::write_source_lines() {
  if (source_lines.empty()) return;
  const std::vector<SourceLine> lines = std::exchange(source_lines, {});
  edit::Editor& ed = editor();
  std::size_t logged = 0;
  edit([&]() -> Result<void> {
    for (const SourceLine& l : lines) {
      // new SourceFile, addSourceFile, addSourceMapEntry: an IllegalArgumentException or an
      // AddressOverflowException of any of them is logged, the file kept if it was added. (Once
      // the program has a file, adding it again changes nothing, so it's left out.)
      Result<void> r;
      if (auto file = program::SourceFile::make(l.path, 0 /* NONE */, ""); !file) {
        r = std::unexpected(file.error());
      } else {
        if (!source_files_added.contains(file->path)) {
          if (auto added = ed.add_source_file(*file); !added) {
            r = std::unexpected(added.error());
          } else {
            source_files_added.insert(file->path);
          }
        }
        if (r) r = ed.add_source_map_entry(*file, l.line, l.at, l.length);
      }
      if (!r) {
        // The editor's own failure ends the analysis, as it does anywhere (attempt).
        if (r.error().code == Errc::Internal || r.error().code == Errc::Io) return r;
        log.insert(log.begin() + static_cast<std::ptrdiff_t>(std::min(log.size(), l.log_at + logged)), "ERROR Failed to add source file mapping: " + r.error().message);
        ++logged;
      }
    }
    return {};
  });
}

void Mapper::check_canceled() {
  if (m_.monitor().canceled()) throw Canceled();
}

// init.

void Mapper::init() {
  GoModuledataPtr first = find_first_moduledata();
  if (first != nullptr) {
    std::shared_ptr<GoPcHeader> header = first->pc_header_struct();
    if (header != nullptr) {
      min_lc_ = header->min_lc;
      if (header->ptr_size != ptr_size_) throw IoError("Mismatched ptrSize: " + std::to_string(header->ptr_size) + " vs " + std::to_string(ptr_size_));
      if (header->go_version().is_invalid()) {
        char buf[32];
        std::snprintf(buf, sizeof buf, "0x%x", static_cast<unsigned>(header->magic));
        log.push_back(std::string("WARN Unknown Go pcheader magic value: ") + buf);
      }
    }
    modules_.push_back(first);
  }
  init_funcdata();
  types_->init();
  init_method_info();
}

void Mapper::init_funcdata() {
  for (const GoModuledataPtr& module : modules_) {
    for (const GoFuncDataPtr& f : module->all_function_data()) {
      // HashMap.put: a later one replaces, keeping the key's place.
      const Address a = *f->func_address;
      if (!funcdata_by_addr_.contains(a)) funcdata_addr_order_.push_back(a);
      funcdata_by_addr_.insert_or_assign(a, f);
      const std::string name = f->name();
      if (!funcdata_by_name_.contains(name)) funcdata_name_order_.push_back(name);
      funcdata_by_name_.insert_or_assign(name, f);
    }
  }
}

void Mapper::init_method_info() {
  for (const GoTypePtr& t : types_->all_types()) {
    for (MethodInfo& mi : t->method_infos()) methods_by_addr_[mi.address].push_back(std::move(mi));
  }
  for (const GoModuledataPtr& module : modules_) {
    for (const GoItabPtr& itab : module->itabs()) {
      for (MethodInfo& mi : itab->method_infos(itab)) methods_by_addr_[mi.address].push_back(std::move(mi));
    }
  }
}

GoModuledataPtr Mapper::find_first_moduledata() {
  // GoModuledata.getFirstModuledata: the go.module section's, else runtime.firstmoduledata's.
  GoModuledataPtr result;
  if (const program::MemoryBlock* b = first_go_section({"go.module", "go_module"})) {
    result = read<GoModuledata>(b->start.offset);
  } else if (const auto sym = go_symbol("runtime.firstmoduledata")) {
    result = read<GoModuledata>(sym->offset);
  }
  std::optional<Address> header_address;
  if (result != nullptr) {
    header_address = result->pc_header_address();
  } else {
    // GoPcHeader.getPcHeaderAddress: the gopclntab section's start, else runtime.pclntab.
    if (const program::MemoryBlock* b = go_section("gopclntab")) {
      header_address = b->start;
    } else {
      header_address = go_symbol("runtime.pclntab");
    }
  }
  if (!header_address) {
    // findPcHeaderAddress in noptrdata or rdata.
    if (const program::MemoryBlock* b = first_go_section({"noptrdata", "rdata"})) {
      const std::vector<std::uint8_t> want = {0xff, 0xff, 0xff, 0xff, 0, 0, 0, static_cast<std::uint8_t>(ptr_size_)};
      const std::vector<std::uint8_t> mask = {0xf0, 0xff, 0xff, 0xf0, 0xff, 0xff, 0, 0xff};
      for (std::uint64_t at = b->start.offset; at + 8 <= b->start.offset + b->length && !header_address; ++at) {
        const std::vector<std::uint8_t> got = model().bytes(Address{b->start.space, at}, 8);
        if (got.size() != 8) continue;
        bool match = true;
        for (int i = 0; i < 8 && match; ++i) match = (got[static_cast<std::size_t>(i)] & mask[static_cast<std::size_t>(i)]) == (want[static_cast<std::size_t>(i)] & mask[static_cast<std::size_t>(i)]);
        if (!match) continue;
        // isPcHeader over the rest of the range.
        const std::uint64_t remaining = b->start.offset + b->length - at;
        if (remaining < 16) continue;
        if (got[4] != 0 || got[5] != 0 || (got[6] != 1 && got[6] != 2 && got[6] != 4) || (got[7] != 4 && got[7] != 8)) continue;
        const std::uint32_t le = got[0] | (got[1] << 8) | (got[2] << 16) | (static_cast<std::uint32_t>(got[3]) << 24);
        const std::uint32_t be = (static_cast<std::uint32_t>(got[0]) << 24) | (got[1] << 16) | (got[2] << 8) | got[3];
        if (GoPcHeader::magic_to_ver(static_cast<std::int32_t>(le)).is_invalid() && GoPcHeader::magic_to_ver(static_cast<std::int32_t>(be)).is_invalid()) continue;
        header_address = Address{b->start.space, at};
      }
    }
  }
  if (result == nullptr && header_address) {
    // findFirstModule: a pointer to the header in noptrdata or data, whose moduledata matches it.
    std::shared_ptr<GoPcHeader> header = read<GoPcHeader>(header_address->offset);
    if (const program::MemoryBlock* b = first_go_section({"noptrdata", "data"})) {
      std::vector<std::uint8_t> want(static_cast<std::size_t>(ptr_size_));
      for (int i = 0; i < ptr_size_; ++i) {
        const int shift = little_ ? i * 8 : (ptr_size_ - 1 - i) * 8;
        want[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(header_address->offset >> shift);
      }
      const std::uint64_t last = b->start.offset + b->length;
      const std::vector<std::uint8_t> got = model().bytes(b->start, static_cast<int>(b->length));
      for (std::uint64_t at = b->start.offset; at + want.size() <= last; ++at) {
        const std::size_t i = static_cast<std::size_t>(at - b->start.offset);
        if (i + want.size() > got.size()) break;
        if (!std::equal(want.begin(), want.end(), got.begin() + static_cast<std::ptrdiff_t>(i))) continue;
        GoModuledataPtr candidate = read<GoModuledata>(at);
        if (candidate->matches(*header)) {
          result = candidate;
          break;
        }
      }
    }
  }
  if (result != nullptr && !result->is_valid()) throw IoError("Invalid Go moduledata at " + program::ghidra_address_string(result->address()));
  return result;
}

// Function definitions.

std::string FuncDefResult::flags_string() const {
  static const char* kNames[] = {"recv_missing",       "recv_artificial",  "params_partial", "param_substitution", "params_missing",
                                 "return_info_partial", "result_substitution", "return_info_missing", "from_rtti_method", "from_snapshot",
                                 "from_analysis",      "closure",          "method_wrapper"};
  std::string out = "[";
  bool first = true;
  for (const FuncDefFlag f : set_of_order.empty() ? std::vector<FuncDefFlag>(flags.begin(), flags.end()) : set_of_order) {
    if (!first) out += ", ";
    first = false;
    out += kNames[static_cast<int>(f)];
  }
  return out + "]";
}

std::optional<FuncDefResult> Mapper::func_def_for(GoFuncData& f) {
  SymbolName name = f.symbol_name();
  const MethodInfo* method = method_info_for(*f.func_address);
  if (method != nullptr) {
    if (name.is_non_ptr_receiver_candidate()) {
      const GoTypePtr recv = method->type;  // never null
      const auto nonptr = name.as_non_ptr_receiver();
      if (nonptr && recv->symbol_name().base_type_name() == nonptr->receiver_string().value_or("null")) name = *nonptr;
    }
    if (method->method_func_type() != nullptr) return from_method(name, *method);
  }
  if (name.prefix) {
    const std::string sub = name.type_prefix_sub_keyword().value_or("");
    if (sub == "eq") return dot_equals(name);
    if (sub == "hash") return dot_hash(name);
    return std::nullopt;
  }
  if (name.str() == "runtime.morestack") return closure(name);
  if (name.is_non_ptr_receiver_candidate()) {
    const auto nonptr = name.as_non_ptr_receiver();
    if (nonptr && types_->find_receiver_type(*nonptr) != nullptr) name = *nonptr;
  }
  const GoTypePtr recv = method != nullptr ? method->type : nullptr;
  const fg::SymbolNameType type = name.type.value_or(fg::SymbolNameType::Unknown);
  if (name.type && type == fg::SymbolNameType::MethodWrapper) return method_wrapper(name);
  if (name.type && fg::is_closure(type)) return closure(name);
  if (const fg::FuncDef* def = snapshot_.funcdef(name.stripped_symbol_string())) {
    try {
      return from_snapshot(name, recv, *def);
    } catch (const IoError&) {
      // the catch-all below
    }
  }
  return missing_info(name, recv);
}

std::optional<FuncDefResult> Mapper::dot_equals(const SymbolName& name) {
  SymbolName type_name = SymbolName::parse_type_name(name.base_name.value_or("null"), std::nullopt);
  if (type_name.str().starts_with("[...]")) type_name = SymbolName::parse_type_name(type_name.str().substr(5));
  DataTypePtr typ;
  try {
    typ = types_->find_data_type(type_name.str());
    if (typ != nullptr && typ->kind == K::Array) typ = typ->target;
  } catch (const IoError&) {
    typ = nullptr;
  }
  const DataTypePtr dt = *maker_->pointer(typ);
  std::vector<DataType::Parameter> params = {*maker_->parameter("o1", dt, std::nullopt), *maker_->parameter("o2", dt, std::nullopt)};
  std::set<FuncDefFlag> flags = {FuncDefFlag::FromAnalysis};
  if (typ == nullptr) flags.insert(FuncDefFlag::ParamSubstitution);
  DataTypePtr def = types_->create_func_def(params, maker_->builtin("BooleanDataType"), name, false);
  FuncDefResult out{def, nullptr, flags, "func(*o1, *o2) bool", name, {}};
  if (typ == nullptr) out.set_of_order = {FuncDefFlag::FromAnalysis, FuncDefFlag::ParamSubstitution};
  return out;
}

std::optional<FuncDefResult> Mapper::dot_hash(const SymbolName& name) {
  const SymbolName type_name = SymbolName::parse_type_name(name.base_name.value_or("null"), std::nullopt);
  const DataTypePtr typ = types_->find_data_type(type_name.str());
  const DataTypePtr dt = *maker_->pointer(typ);
  const DataTypePtr uintptr = types_->data_type("uintptr");
  std::vector<DataType::Parameter> params = {*maker_->parameter(std::nullopt, dt, std::nullopt), *maker_->parameter("seed", types_->data_type("uintptr"), std::nullopt)};
  std::set<FuncDefFlag> flags = {FuncDefFlag::FromAnalysis};
  if (typ == nullptr) flags.insert(FuncDefFlag::ParamSubstitution);
  DataTypePtr def = types_->create_func_def(params, uintptr, name, false);
  FuncDefResult out{def, nullptr, flags, "func(val*, seed) uintptr", name, {}};
  if (typ == nullptr) out.set_of_order = {FuncDefFlag::FromAnalysis, FuncDefFlag::ParamSubstitution};
  return out;
}

std::optional<FuncDefResult> Mapper::method_wrapper(const SymbolName& name) {
  const std::string s = name.str();
  const std::string base = s.substr(0, s.size() - 3);
  if (GoFuncDataPtr method = function_by_name(base)) {
    const SymbolName recv_name = name.receiver_type_name();
    const DataTypePtr closure_dt = types_->method_closure_type(recv_name.str());
    std::optional<FuncDefResult> result = func_def_for(*method);
    if (closure_dt != nullptr && result) {
      // The definition's own first parameter becomes the closure's context.
      DataType& def = *result->func_def;
      if (def.parameters.empty()) throw JavaError("ArrayIndexOutOfBoundsException", "Index 0 out of bounds for length 0");
      def.parameters[0].name = std::string(kClosureContext);
      def.parameters[0].type = *maker_->pointer(closure_dt);
      result->flags.insert(FuncDefFlag::MethodWrapper);  // EnumSet.copyOf: ordinal order
      result->set_of_order.clear();
      return result;
    }
  }
  const DataTypePtr closure_dt = types_->default_method_wrapper_type();
  const DataTypePtr ptr_f = closure_dt != nullptr && !closure_dt->components.empty() ? closure_dt->components.front().type : nullptr;
  if (ptr_f != nullptr && ptr_f->kind == K::Pointer && ptr_f->target != nullptr && ptr_f->target->kind == K::Function) {
    return FuncDefResult{ptr_f->target, nullptr, {FuncDefFlag::MethodWrapper, FuncDefFlag::ParamsMissing, FuncDefFlag::ReturnInfoMissing}, "func-fm(.context, \?\?\?) \?\?\?", name, {}};
  }
  return std::nullopt;
}

std::optional<FuncDefResult> Mapper::closure(const SymbolName& name) {
  std::vector<DataType::Parameter> params = {*maker_->parameter(std::string(kClosureContext), *maker_->pointer(types_->default_closure_type()), std::nullopt)};
  DataTypePtr def = types_->create_func_def(params, DataTypePtr(), name, false);
  return FuncDefResult{def, nullptr, {FuncDefFlag::ParamsMissing, FuncDefFlag::ReturnInfoMissing, FuncDefFlag::Closure}, "func(.context, \?\?\?) \?\?\?", name, {}};
}

std::optional<FuncDefResult> Mapper::from_method(const SymbolName& name, const MethodInfo& info) {
  const GoTypePtr recv = info.type;
  const std::shared_ptr<GoFuncType> func = info.method_func_type();
  const DataTypePtr sig = func->function_signature();
  DataTypePtr def = types_->create_func_def(sig->parameters, sig->target, name, false);
  std::vector<DataType::Parameter> args = def->parameters;
  args.insert(args.begin(), *maker_->parameter(std::string(kReceiverParam), types_->data_type(recv), std::nullopt));
  if (name.has_generics()) args.insert(args.begin() + 1, *maker_->parameter(std::string(kGenericsParam), types_->generic_dict(), std::nullopt));
  maker_->set_arguments(*def, std::move(args));
  return FuncDefResult{def, recv, {FuncDefFlag::FromRttiMethod}, info.str(), name, {}};
}

std::optional<FuncDefResult> Mapper::missing_info(const SymbolName& name, GoTypePtr recv) {
  std::string def_str;
  std::set<FuncDefFlag> flags = {FuncDefFlag::ParamsMissing, FuncDefFlag::ReturnInfoMissing};
  std::vector<DataType::Parameter> params;
  if (name.has_receiver()) {
    DataTypePtr recv_dt = types_->data_type(recv);
    if (recv_dt == nullptr) recv_dt = types_->find_receiver_type(name);
    if (recv == nullptr) {
      recv = types_->substitution_type(name.receiver_string().value_or("null"));
      flags.insert(FuncDefFlag::RecvArtificial);
    }
    if (recv == nullptr) return std::nullopt;
    def_str = recv->method_prototype(name.base_name.value_or("null"), nullptr);
    params.push_back(*maker_->parameter(std::string(kReceiverParam), types_->data_type(recv), std::nullopt));
  }
  if (name.has_generics()) params.push_back(*maker_->parameter(std::string(kGenericsParam), types_->generic_dict(), std::nullopt));
  if (!params.empty()) {
    DataTypePtr def = types_->create_func_def(params, DataTypePtr(), name, false);
    return FuncDefResult{def, recv, flags, def_str, name, {}};
  }
  return std::nullopt;
}

std::optional<FuncDefResult> Mapper::from_snapshot(const SymbolName& name, GoTypePtr recv, const fg::FuncDef& def) {
  std::set<FuncDefFlag> flags = {FuncDefFlag::FromSnapshot};
  std::vector<DataType::Parameter> params;
  std::vector<DataType::Parameter> returns;
  for (std::size_t i = 0; i < def.params.size(); ++i) {
    const fg::NameTypePair& p = def.params[i];
    const DataTypePtr dt = types_->find_data_type(p.data_type.value_or("null"));
    if (dt == nullptr) break;
    if (!types_->has_go_type(p.data_type.value_or("null"))) flags.insert(i == 0 && name.has_receiver() ? FuncDefFlag::RecvArtificial : FuncDefFlag::ParamSubstitution);
    const std::optional<std::string> param_name = (!p.name || p.name->empty()) && i == 0 ? std::optional<std::string>(std::string(kReceiverParam)) : p.name;
    params.push_back(*maker_->parameter(param_name, dt, std::nullopt));
  }
  for (const fg::NameTypePair& p : def.results) {
    const DataTypePtr dt = types_->find_data_type(p.data_type.value_or("null"));
    if (dt == nullptr) break;
    if (!types_->has_go_type(p.data_type.value_or("null"))) flags.insert(FuncDefFlag::ResultSubstitution);
    returns.push_back(*maker_->parameter(p.name, dt, std::nullopt));
  }
  if (params.size() < def.params.size()) flags.insert(params.empty() ? FuncDefFlag::ParamsMissing : FuncDefFlag::ParamsPartial);
  std::optional<std::vector<DataType::Parameter>> results = returns;
  if (returns.size() < def.results.size()) {
    if (returns.empty()) results = std::nullopt;
    flags.insert(!results ? FuncDefFlag::ReturnInfoMissing : FuncDefFlag::ReturnInfoPartial);
  }
  if (name.has_generics()) {
    const std::size_t index = name.has_receiver() && !params.empty() ? 1 : 0;
    if (params.size() >= index) params.insert(params.begin() + static_cast<std::ptrdiff_t>(index), *maker_->parameter(std::string(kGenericsParam), types_->generic_dict(), std::nullopt));
  }
  DataTypePtr made = types_->create_func_def(params, results, name, (def.flags & fg::func_flags::kNoReturn) != 0);
  return FuncDefResult{made, recv, flags, def.definition_string(name), name, {}};
}

namespace {
constexpr const char* kSharedKey = "GoRttiMapper";
}

std::shared_ptr<Mapper> shared_go_binary(Manager& m, std::string_view analyzer) {
  std::shared_ptr<void>& held = m.session(kSharedKey);
  if (held != nullptr) return std::static_pointer_cast<Mapper>(held);
  m.log(analyzer, "Reading Go binary info: " + m.program().name());
  try {
    auto made = Mapper::create(m, [&](const std::string& line) { m.log(analyzer, line); });
    if (made != nullptr) held = std::shared_ptr<Mapper>(std::move(made));
  } catch (const BootstrapInfo& e) {
    m.log(analyzer, std::string("WARN ") + e.what());
    m.log(e.what());  // logAnalyzerMsg
  } catch (const IoError& e) {
    m.log(analyzer, std::string("ERROR Failed to read Go info ") + e.what());
    m.log(e.what());
  }
  return std::static_pointer_cast<Mapper>(held);
}

void forget_shared_go_binary(Manager& m) { m.session(kSharedKey).reset(); }

}  // namespace geryon::analysis::golang
