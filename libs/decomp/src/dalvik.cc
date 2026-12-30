#include <algorithm>
#include <cstdio>
#include <stdexcept>

#include "geryon/decomp/computed.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::decomp {

namespace {

using lang::PcodeOpData;
using lang::PcodeVarnode;

constexpr int kCopy = 1;  // opcodes.hh
constexpr std::uint64_t kInputRegisterStart = 0x100, kRegisterStart = 0x1000;  // InjectPayloadDexParameters
constexpr std::uint64_t kMethodAddress = 0x50000000ULL, kLookupAddress = 0xE0000000ULL;  // DexUtil
constexpr std::uint32_t kAccStatic = 0x8;

/// Reads little-endian fields out of the .dex (BinaryReader).
struct Reader {
  const std::vector<std::uint8_t>& bytes;
  std::size_t at = 0;

  std::uint32_t u1() {
    if (at >= bytes.size()) throw std::out_of_range("the dex file ends early");
    return bytes[at++];
  }
  std::uint32_t u2() {
    const std::uint32_t lo = u1();
    return lo | (u1() << 8);
  }
  std::uint32_t u4() {
    const std::uint32_t lo = u2();
    return lo | (u2() << 16);
  }
  std::uint32_t uleb() {
    std::uint32_t out = 0;
    for (int shift = 0; shift < 35; shift += 7) {
      const std::uint32_t b = u1();
      out |= (b & 0x7f) << shift;
      if ((b & 0x80) == 0) break;
    }
    return out;
  }
};

class Dalvik final : public ComputedPayloads {
 public:
  Dalvik(const listing::ListingModel& model, const lang::SleighDisassembler& sleigh) : ComputedPayloads(model, sleigh) {}

  [[nodiscard]] Result<void> read_dex();
  void forget_dex();
  void types_read() { index_types(); }

  [[nodiscard]] Result<std::vector<PcodeOpData>> callother(std::string_view name, const lang::SnippetSite& site, program::Address base) const override;
  [[nodiscard]] Result<std::vector<PcodeOpData>> parameters(program::Address base) const override;

 private:
  struct Member {
    std::uint32_t owner = 0, type = 0, name = 0;  ///< a method's `type` is its prototype
  };
  struct Prototype {
    std::uint32_t returned = 0;
    std::vector<std::uint32_t> params;
  };
  struct Encoded {
    bool is_static = false;
    int registers = 0, ins = 0;
    std::uint32_t method = 0;
  };

  [[nodiscard]] Result<PoolRecord> record(const std::vector<std::uint64_t>& refs) const override;
  [[nodiscard]] std::string string_at(std::uint32_t index) const;
  [[nodiscard]] std::string type_string(std::uint32_t index) const;
  [[nodiscard]] std::vector<std::string> class_path(std::string_view prefix, std::uint32_t type) const;
  [[nodiscard]] PoolType data_type(std::uint32_t index) const;
  [[nodiscard]] PoolType described(std::string_view descriptor) const;
  [[nodiscard]] std::optional<program::Address> method_address(std::uint32_t id) const;
  void fill_method(std::uint32_t id, bool is_static, PoolRecord& out) const;
  void fill_field(std::uint32_t id, bool is_static, PoolRecord& out) const;

  std::vector<std::string> strings_;
  std::vector<std::uint32_t> types_;
  std::vector<Prototype> prototypes_;
  std::vector<Member> fields_, methods_;
  std::map<program::Address, Encoded> encoded_;
};

/// ConstantPoolDex.removeUniquifier: the loader's _5xxxxxxx and _exxxxxxx endings.
std::string remove_uniquifier(std::string name) {
  const std::size_t length = name.size();
  if (length < 10 || name[length - 9] != '_') return name;
  const char match = name[length - 8];
  if ((match != '5' && match != 'e') || name[length - 7] != '0') return name;
  name.resize(length - 9);
  return name;
}

}  // namespace

bool is_dalvik(const program::Program& program) {
  auto it = program.language_properties().find("pcodeInjectLibraryClass");
  return it != program.language_properties().end() && it->second.ends_with("PcodeInjectLibraryDex");
}

Result<std::unique_ptr<ComputedPayloads>> open_dalvik(const listing::ListingModel& model, const lang::SleighDisassembler& sleigh) {
  auto out = std::make_unique<Dalvik>(model, sleigh);
  // A file that can't be read gives no parameters to anything, as analysisStateRecoverable does.
  if (!out->read_dex()) out->forget_dex();
  out->types_read();
  return std::unique_ptr<ComputedPayloads>(std::move(out));
}

Result<void> Dalvik::read_dex() {
  // DexHeader over the file the loader put at address 0.
  const program::Program& program = model_.program();
  const program::AddressSpace* space = program.addresses().default_space();
  const program::Address start{space, 0};
  const program::MemoryBlock* block = program.block_at(start);
  if (block == nullptr) return fail(Errc::Parse, "no dex file in memory");
  const std::vector<std::uint8_t> bytes = model_.bytes(start, static_cast<int>(block->length));
  try {
    Reader in{bytes, 0x38};
    const std::uint32_t strings = in.u4(), string_ids = in.u4(), types = in.u4(), type_ids = in.u4(), protos = in.u4(), proto_ids = in.u4();
    const std::uint32_t fields = in.u4(), field_ids = in.u4(), methods = in.u4(), method_ids = in.u4(), classes = in.u4(), class_defs = in.u4();
    in.at = string_ids;
    for (std::uint32_t i = 0; i < strings; ++i) {
      const std::uint32_t offset = in.u4();
      Reader text{bytes, offset};
      (void)text.uleb();
      const std::size_t first = text.at;
      while (text.at < bytes.size() && bytes[text.at] != 0) ++text.at;
      strings_.emplace_back(reinterpret_cast<const char*>(bytes.data()) + first, text.at - first);
    }
    in.at = type_ids;
    for (std::uint32_t i = 0; i < types; ++i) types_.push_back(in.u4());
    const auto type_list = [&](std::uint32_t offset) {
      std::vector<std::uint32_t> out;
      if (offset == 0) return out;
      Reader list{bytes, offset};
      for (std::uint32_t n = list.u4(); n > 0; --n) out.push_back(list.u2());
      return out;
    };
    in.at = proto_ids;
    for (std::uint32_t i = 0; i < protos; ++i) {
      in.at += 4;
      Prototype p;
      p.returned = in.u4();
      p.params = type_list(in.u4());
      prototypes_.push_back(std::move(p));
    }
    const auto member = [&] {
      Member m;
      m.owner = in.u2();
      m.type = in.u2();
      m.name = in.u4();
      return m;
    };
    in.at = field_ids;
    for (std::uint32_t i = 0; i < fields; ++i) fields_.push_back(member());
    in.at = method_ids;
    for (std::uint32_t i = 0; i < methods; ++i) methods_.push_back(member());
    in.at = class_defs;
    for (std::uint32_t i = 0; i < classes; ++i) {
      in.at += 24;
      const std::uint32_t class_data = in.u4();
      in.at += 4;
      if (class_data == 0) continue;
      // ClassDataItem and its EncodedMethods.
      Reader data{bytes, class_data};
      const std::uint32_t static_fields = data.uleb(), instance_fields = data.uleb(), direct = data.uleb(), virtuals = data.uleb();
      for (std::uint32_t n = static_fields + instance_fields; n > 0; --n) {
        (void)data.uleb();
        (void)data.uleb();
      }
      const auto encoded = [&](std::uint32_t count) {
        std::uint32_t index = 0;
        for (std::uint32_t n = 0; n < count; ++n) {
          index += data.uleb();
          const std::uint32_t access = data.uleb(), code = data.uleb();
          if (code == 0) continue;
          Reader item{bytes, code};
          Encoded e;
          e.is_static = (access & kAccStatic) != 0;
          e.registers = static_cast<int>(item.u2());
          e.ins = static_cast<int>(item.u2());
          e.method = index;
          encoded_.emplace(program::Address{space, kMethodAddress + code}, e);
        }
      };
      encoded(direct);
      encoded(virtuals);
    }
  } catch (const std::out_of_range& e) {
    return fail(Errc::Parse, std::string("dex: ") + e.what());
  }
  return {};
}

void Dalvik::forget_dex() { encoded_.clear(); }

Result<std::vector<PcodeOpData>> Dalvik::parameters(program::Address base) const {
  // InjectPayloadDexParameters.getPcode.
  std::vector<PcodeOpData> ops;
  const program::Function* function = model_.function_containing(base);
  if (function == nullptr) return ops;
  auto encoded = encoded_.find(function->entry);
  if (encoded == encoded_.end()) return ops;
  const Encoded& e = encoded->second;
  std::uint64_t from = kInputRegisterStart;
  std::uint64_t to = kRegisterStart + 4 * static_cast<std::uint64_t>(e.registers - e.ins);
  const auto copy = [&](int size) {
    PcodeOpData op;
    op.code = kCopy;
    op.output = PcodeVarnode{"register", to, size, false};
    op.inputs.push_back(PcodeVarnode{"register", from, size, false});
    ops.push_back(std::move(op));
    from += static_cast<std::uint64_t>(size);
    to += static_cast<std::uint64_t>(size);
  };
  if (!e.is_static) copy(4);
  if (e.method < methods_.size()) {
    for (const std::uint32_t parameter : prototypes_.at(methods_[e.method].type).params) {
      const std::string type = type_string(parameter);
      copy(type.starts_with("D") || type.starts_with("J") ? 8 : 4);
    }
  }
  return ops;
}

Result<std::vector<PcodeOpData>> Dalvik::callother(std::string_view name, const lang::SnippetSite& site, program::Address) const {
  // InjectPayloadDexRange.getPcode.
  if (name != "moveRangeToIV" || site.inputs.size() != 2) return fail(Errc::NotFound, "No p-code injection with name: " + std::string(name));
  std::vector<PcodeOpData> ops;
  std::uint64_t from = site.inputs[1].offset, to = kInputRegisterStart;
  for (std::uint64_t i = 0; i < site.inputs[0].offset; ++i) {
    PcodeOpData op;
    op.code = kCopy;
    op.output = PcodeVarnode{"register", to, 4, false};
    op.inputs.push_back(PcodeVarnode{"register", from, 4, false});
    ops.push_back(std::move(op));
    from += 4;
    to += 4;
  }
  return ops;
}

std::string Dalvik::string_at(std::uint32_t index) const { return index < strings_.size() ? strings_[index] : std::string(); }

std::string Dalvik::type_string(std::uint32_t index) const { return index < types_.size() ? string_at(types_[index]) : std::string(); }

std::vector<std::string> Dalvik::class_path(std::string_view prefix, std::uint32_t type) const {
  // DexUtil.convertClassStringToPathArray.
  const std::string text = type_string(type);
  std::vector<std::string> out;
  if (text.size() < 2 || text.front() != 'L' || text.back() != ';') return out;
  std::string path = std::string(prefix) + text.substr(1, text.size() - 2);
  std::size_t start = 0;
  for (std::size_t slash = path.find('/'); slash != std::string::npos; slash = path.find('/', start)) {
    out.push_back(path.substr(start, slash - start));
    start = slash + 1;
  }
  out.push_back(path.substr(start));
  return out;
}

PoolType Dalvik::described(std::string_view descriptor) const {
  // DexUtil.toDataType.
  if (descriptor.empty()) return {};
  switch (descriptor.front()) {
    case 'B': return PoolType::core("sbyte");
    case 'C': return PoolType::core("char");
    case 'D': return PoolType::core("double");
    case 'F': return PoolType::core("float");
    case 'I': return PoolType::core("int");
    case 'J': return PoolType::core("long");
    case 'S': return PoolType::core("short");
    case 'Z': return PoolType::core("bool");
    case 'V': return PoolType::void_type();
    case '[': return PoolType::pointer_to(described(descriptor.substr(1)));
    case 'L': {
      const std::string path = "/classes/" + std::string(descriptor.substr(1, descriptor.size() - 2));
      const auto stored = type_at(path);
      return PoolType::pointer_to(stored ? PoolType::stored_type(*stored) : PoolType::core("undefined4"));
    }
    default: return {};
  }
}

PoolType Dalvik::data_type(std::uint32_t index) const {
  // DexHeader.getDataType: a class has a handle typedef, if it's been analyzed.
  const std::string text = type_string(index);
  if (text.starts_with("L")) {
    if (const auto handle = type_at("/handles/group" + std::to_string(index / 100) + "/type" + std::to_string(index))) {
      if (const program::DataTypeRecord* t = model_.types().find(*handle); t != nullptr && t->kind == program::TypeKind::Typedef) {
        return PoolType::pointer_to(PoolType::stored_type(t->target));
      }
    }
  }
  return described(text);
}

std::optional<program::Address> Dalvik::method_address(std::uint32_t id) const {
  // DexHeader.getMethodAddress: -1 in the table leaves the lookup address standing in for it.
  if (id >= methods_.size()) return std::nullopt;
  const program::AddressSpace* space = model_.program().addresses().default_space();
  const program::Address lookup{space, kLookupAddress + 4ULL * id};
  const std::vector<std::uint8_t> word = model_.bytes(lookup, 4);
  if (word.size() != 4) return std::nullopt;
  const std::uint32_t value = word[0] | (word[1] << 8) | (word[2] << 16) | (static_cast<std::uint32_t>(word[3]) << 24);
  return value == 0xffffffffU ? lookup : program::Address{space, value};
}

void Dalvik::fill_field(std::uint32_t id, bool is_static, PoolRecord& out) const {
  const Member& field = fields_.at(id);
  out.tag = "field";
  out.token = string_at(field.name);
  if (is_static) {
    const std::vector<std::string> path = class_path("", field.owner);
    if (!path.empty()) out.token = path.back() + '.' + out.token;
  }
  out.type = PoolType::pointer_to(data_type(field.type));
}

void Dalvik::fill_method(std::uint32_t id, bool is_static, PoolRecord& out) const {
  const Member& method = methods_.at(id);
  const program::SymbolTable& symbols = model_.symbols();
  std::string space;
  if (const auto address = method_address(id)) {
    const program::Symbol* symbol = model_.primary_symbol(*address);
    if (symbol != nullptr && symbol->source != symbols.default_source) {
      out.token = remove_uniquifier(symbols.name(*symbol));
      const program::Symbol* parent = symbols.find(symbols.parent_namespace(*symbol));
      space = parent != nullptr ? symbols.name(*parent) : std::string("Global");
    }
  }
  if (out.token.empty()) out.token = string_at(method.name);
  if (is_static) {
    if (space.empty()) {
      const std::vector<std::string> path = class_path("", method.owner);
      if (!path.empty()) space = path.back();
    }
    if (!space.empty()) out.token = space + '.' + out.token;
  }
  out.tag = "method";
  char hex[16];
  std::snprintf(hex, sizeof hex, "%x", id);
  PoolType function;
  function.kind = PoolType::Kind::Function;
  function.name = out.token + '_' + hex;
  function.convention = is_static ? "__stdcall" : "__thiscall";
  const Prototype& prototype = prototypes_.at(method.type);
  function.target = std::make_shared<PoolType>(data_type(prototype.returned));
  if (!is_static) function.params.push_back({"ref", PoolType::core("undefined4")});
  for (const std::uint32_t parameter : prototype.params) function.params.push_back({std::string(), data_type(parameter)});
  out.type = PoolType::pointer_to(std::move(function));
}

Result<PoolRecord> Dalvik::record(const std::vector<std::uint64_t>& refs) const {
  // ConstantPoolDex.getRecord.
  PoolRecord out;
  const auto id = static_cast<std::uint32_t>(refs[0]);
  const auto type_id = static_cast<std::int16_t>(refs[0]);
  try {
    switch (refs[1]) {
      case 0: fill_method(id, false, out); return out;
      case 1: fill_field(id, false, out); return out;
      case 2: fill_field(id, true, out); return out;
      case 3: fill_method(id, true, out); return out;
      case 4:
        out.tag = "string";
        out.bytes = strings_.at(id);
        out.type = PoolType::pointer_to({});
        return out;
      case 5:
        out.tag = "classref";
        out.token = "<none>";
        if (type_id != -1) {
          out.type = data_type(static_cast<std::uint16_t>(type_id));
          if (out.type.kind == PoolType::Kind::Pointer && out.type.target->kind == PoolType::Kind::Stored) {
            if (const program::DataTypeRecord* t = model_.types().find(out.type.target->stored)) out.token = t->name;
          }
        }
        return out;
      case 6:
        out.tag = "arraylength";
        out.token = "length";
        out.type = PoolType::core("int");
        return out;
      case 7:
        out.tag = "method";
        out.token = "super";
        return out;
      case 8:
        out.tag = "instanceof";
        out.token = "instanceof";
        if (type_id != -1) out.type = data_type(static_cast<std::uint16_t>(type_id));
        return out;
      default:
        break;
    }
  } catch (const std::out_of_range&) {
    return fail(Errc::Parse, "no constant " + std::to_string(id));
  }
  return fail(Errc::Parse, "no constant pool operation " + std::to_string(refs[1]));
}

}  // namespace geryon::decomp
