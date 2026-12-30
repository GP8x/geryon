#include <algorithm>
#include <array>
#include <cstdio>
#include <stdexcept>

#include "geryon/decomp/computed.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"

namespace geryon::decomp {

namespace {

using lang::PcodeOpData;
using lang::PcodeVarnode;

// The opcodes it emits (opcodes.hh).
constexpr int kCopy = 1, kLoad = 2, kStore = 3, kCallInd = 8, kCallOther = 9, kIntZext = 17, kIntSext = 18, kIntAdd = 19, kIntSub = 20, kSubPiece = 63, kCpoolRef = 68;
// PcodeInjectLibraryJava's payloads, in the order they take their unique space.
constexpr std::array<std::string_view, 13> kPayloads = {"getFieldCallOther", "getStaticCallOther", "invokedynamicCallOther", "invokeinterfaceCallOther", "invokespecialCallOther",
                                                        "invokestaticCallOther", "invokevirtualCallOther", "ldcCallOther", "ldc2_wCallOther", "ldc_wCallOther",
                                                        "multianewarrayCallOther", "putFieldCallOther", "putStaticCallOther"};
constexpr std::uint64_t kCallMechanismType = 3;  // InjectPayload.CALLMECHANISM_TYPE, which is its unique base
constexpr std::uint64_t kLookupAddress = 0xE0000000ULL;  // JavaClassUtil.LOOKUP_ADDRESS

// JavaClassConstants, for the tags told apart here.
constexpr int kUtf8 = 1, kInteger = 3, kFloat = 4, kLong = 5, kDouble = 6, kClass = 7, kString = 8, kField = 9, kMethodRef = 10, kInterfaceMethod = 11, kNameAndType = 12,
              kMethodHandle = 15, kMethodType = 16, kDynamic = 17, kInvokeDynamic = 18, kModule = 19, kPackage = 20;
// ConstantPoolJava.CPOOL_*.
enum Op { kANewArray, kCheckCast, kGetField, kGetStatic, kLdc, kLdc2W, kInstanceOf, kInvokeDynamicOp, kInvokeInterface, kInvokeSpecial, kInvokeStatic, kInvokeVirtual, kMultiANewArray, kNew, kNewArray, kPutStatic, kPutField, kArrayLength };

std::string decimal(std::uint64_t v) { return std::to_string(v); }

/// PcodeOpEmitter: named temporaries and registers, and the stack machine's ops.
class Emitter {
 public:
  Emitter(const program::Program& program, const lang::SleighDisassembler& sleigh, std::uint64_t unique_base) : program_(program), sleigh_(sleigh), unique_(unique_base) {
    space_ = program.addresses().default_space()->name;
    sp_ = find_register("SP");
    default_space_ = constant(0, 4);
    default_space_.space = space_;
    default_space_.space_ref = true;
  }

  std::vector<PcodeOpData> ops;

  void push(std::string_view value, int size) {
    op(kIntSub, sp_, {sp_, constant(static_cast<std::uint64_t>(size), sp_.size)});
    op(kStore, std::nullopt, {default_space_, sp_, find_register(value)});
  }
  void pop(std::string_view dest, int size) {
    op(kLoad, find_varnode(dest, size), {default_space_, sp_});
    op(kIntAdd, sp_, {sp_, constant(static_cast<std::uint64_t>(size), sp_.size)});
  }
  void assign_from_call(std::string_view dest, int size, std::string_view pcodeop, std::initializer_list<std::string_view> args) { call(find_varnode(dest, size), pcodeop, args); }
  void assign_register_from_call(std::string_view dest, std::string_view pcodeop, std::initializer_list<std::string_view> args) { call(find_register(dest), pcodeop, args); }
  void write_memory(std::string_view space, int size, std::string_view offset, std::string_view value) {
    PcodeVarnode id = constant(0, 4);
    id.space = std::string(space);
    id.space_ref = true;
    const PcodeVarnode at = offset.front() <= '9' ? constant(std::stoull(std::string(offset.substr(0, offset.find(':')))), std::stoi(std::string(offset.substr(offset.find(':') + 1))))
                                                  : find_register(offset);
    op(kStore, std::nullopt, {id, at, find_varnode(value, size)});
  }
  void indirect_call(std::string_view target) { op(kCallInd, std::nullopt, {find_register(target)}); }
  void sign_extend(std::string_view dest, int size, std::string_view src) { op(kIntSext, find_varnode(dest, size), {find_register(src)}); }
  void zero_extend(std::string_view dest, int size, std::string_view src) { op(kIntZext, find_varnode(dest, size), {find_register(src)}); }
  void truncate(std::string_view dest, int size, std::string_view src) { op(kSubPiece, find_varnode(dest, size), {find_register(src), constant(0, 4)}); }
  void dereference(std::string_view dest, int size, std::string_view src) { op(kLoad, find_varnode(dest, size), {default_space_, find_register(src)}); }

 private:
  static PcodeVarnode constant(std::uint64_t value, int size) { return {"const", value, size, false}; }

  void op(int code, std::optional<PcodeVarnode> output, std::vector<PcodeVarnode> inputs) {
    PcodeOpData out;
    out.code = code;
    out.output = std::move(output);
    out.inputs = std::move(inputs);
    ops.push_back(std::move(out));
  }

  void call(const PcodeVarnode& out, std::string_view pcodeop, std::initializer_list<std::string_view> args) {
    std::vector<PcodeVarnode> in;
    const std::vector<std::string> names = sleigh_.user_op_names();
    const auto user = std::ranges::find(names, pcodeop);
    if (user != names.end()) in.push_back(constant(static_cast<std::uint64_t>(user - names.begin()), 4));
    for (const std::string_view arg : args) in.push_back(arg.front() <= '9' ? constant(std::stoull(std::string(arg)), 8) : find_register(arg));
    op(user != names.end() ? kCallOther : pcodeop == "cpool" ? kCpoolRef : kCopy, out, std::move(in));
  }

  PcodeVarnode find_register(std::string_view name) {
    if (auto it = names_.find(name); it != names_.end()) return it->second;
    const program::Register* reg = program_.registers().find(name);
    if (reg == nullptr) throw std::invalid_argument("Register must already exist: " + std::string(name));
    PcodeVarnode v{reg->space->name, reg->offset, reg->bit_length / 8, false};
    names_.emplace(std::string(name), v);
    return v;
  }

  PcodeVarnode find_varnode(std::string_view name, int size) {
    if (auto it = names_.find(name); it != names_.end()) {
      if (it->second.size != size) throw std::invalid_argument("Cannot find varnode: " + std::string(name));
      return it->second;
    }
    if (const program::Register* reg = program_.registers().find(name); reg != nullptr && reg->bit_length == size * 8) {
      PcodeVarnode v{reg->space->name, reg->offset, size, false};
      names_.emplace(std::string(name), v);
      return v;
    }
    PcodeVarnode v{"unique", unique_, size, false};
    unique_ += 16;
    names_.emplace(std::string(name), v);
    return v;
  }

  const program::Program& program_;
  const lang::SleighDisassembler& sleigh_;
  std::uint64_t unique_;
  std::string space_;
  PcodeVarnode sp_, default_space_;
  std::map<std::string, PcodeVarnode, std::less<>> names_;
};

/// DescriptorDecoder.getParameterCategories: each parameter's slots, 1 or 2.
std::vector<int> parameter_slots(std::string_view descriptor) {
  std::vector<int> out;
  const std::string_view args = descriptor.substr(1, descriptor.find(')') - 1);
  for (std::size_t at = 0; at < args.size();) {
    const char c = args[at];
    out.push_back(c == 'D' || c == 'J' ? 2 : 1);
    if (c == '[') {
      while (at < args.size() && args[at] == '[') ++at;
    }
    if (at < args.size() && args[at] == 'L') {
      at = args.find(';', at) + 1;
    } else {
      ++at;
    }
  }
  return out;
}

std::string class_name_of(std::string_view path) {
  const std::size_t slash = path.rfind('/');
  return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

/// getTypeNameFromDescriptor, for a class or array descriptor, unqualified.
std::string type_name(std::string_view descriptor) {
  if (descriptor.starts_with("L")) return class_name_of(descriptor.substr(1, descriptor.size() - 2));
  if (descriptor.starts_with("[")) {
    const std::size_t dimensions = descriptor.rfind('[') + 1;
    std::string out = type_name(descriptor.substr(dimensions));
    for (std::size_t i = 0; i < dimensions; ++i) out += "[]";
    return out;
  }
  switch (descriptor.empty() ? 'V' : descriptor.front()) {
    case 'B': return "byte";
    case 'C': return "char";
    case 'F': return "float";
    case 'I': return "int";
    case 'S': return "short";
    case 'Z': return "boolean";
    case 'D': return "double";
    case 'J': return "long";
    default: return "void";
  }
}

class Jvm final : public ComputedPayloads {
 public:
  Jvm(const listing::ListingModel& model, const lang::SleighDisassembler& sleigh) : ComputedPayloads(model, sleigh) {}

  [[nodiscard]] Result<void> read_class();
  void set_unique_base(std::uint64_t unique_base);
  void types_read() { index_types(); }

  [[nodiscard]] Result<std::vector<PcodeOpData>> callother(std::string_view name, const lang::SnippetSite& site, program::Address base) const override;
  [[nodiscard]] Result<std::vector<PcodeOpData>> parameters(program::Address base) const override;

 private:
  struct Constant {
    int tag = 0;
    std::string text;            ///< Utf8
    std::uint32_t a = 0, b = 0;  ///< the indices an entry holds
    std::uint64_t value = 0;     ///< Integer, Float, Long, Double
  };
  struct Method {
    bool is_static = false;
    std::uint32_t descriptor = 0;
  };

  [[nodiscard]] Result<PoolRecord> record(const std::vector<std::uint64_t>& refs) const override;
  [[nodiscard]] const Constant* entry(std::uint64_t index) const;
  [[nodiscard]] std::string utf8(std::uint64_t index) const;
  [[nodiscard]] std::string descriptor_of(std::uint64_t reference) const;
  [[nodiscard]] PoolType reference_type(std::string_view class_name) const;
  [[nodiscard]] PoolType type_of(std::string_view descriptor) const;
  [[nodiscard]] PoolType pointer_type_of(std::string_view descriptor) const;
  [[nodiscard]] std::vector<PoolType> parameter_types(std::string_view descriptor) const;
  [[nodiscard]] PoolType class_pointer(std::string_view name) const;

  std::vector<Constant> pool_;
  std::vector<Method> methods_;
  std::map<program::Address, std::size_t> method_at_;
  std::map<std::string, std::uint64_t, std::less<>> unique_base_;  ///< by op
};

}  // namespace

bool is_jvm(const program::Program& program) {
  auto it = program.language_properties().find("pcodeInjectLibraryClass");
  return it != program.language_properties().end() && it->second.ends_with("PcodeInjectLibraryJava");
}

Result<std::unique_ptr<ComputedPayloads>> open_jvm(const listing::ListingModel& model, const lang::SleighDisassembler& sleigh, std::uint64_t unique_base) {
  auto out = std::make_unique<Jvm>(model, sleigh);
  out->set_unique_base(unique_base);
  if (auto r = out->read_class(); !r) return std::unexpected(r.error());
  out->types_read();
  return std::unique_ptr<ComputedPayloads>(std::move(out));
}

void Jvm::set_unique_base(std::uint64_t unique_base) {
  for (const std::string_view name : kPayloads) {
    unique_base_.emplace(std::string(name), unique_base);
    unique_base += 0x100;
  }
}

Result<void> Jvm::read_class() {
  // ClassFileJava: all that's wanted of it is the constant pool and the methods.
  const program::Program& program = model_.program();
  const program::AddressSpace* space = program.addresses().find("constantPool");
  if (space == nullptr) return fail(Errc::Parse, "Not a valid class file");
  const program::Address start{space, 0};
  const program::MemoryBlock* block = program.block_at(start);
  if (block == nullptr) return fail(Errc::Parse, "Not a valid class file");
  const std::vector<std::uint8_t> bytes = model_.bytes(start, static_cast<int>(block->length));
  std::size_t at = 0;
  const auto need = [&](std::size_t n) {
    if (at + n > bytes.size()) throw std::out_of_range("the class file ends early");
  };
  const auto u1 = [&] {
    need(1);
    return bytes[at++];
  };
  const auto u2 = [&] {
    need(2);
    const std::uint32_t v = (static_cast<std::uint32_t>(bytes[at]) << 8) | bytes[at + 1];
    at += 2;
    return v;
  };
  const auto u4 = [&] {
    const std::uint64_t hi = u2();
    return (hi << 16) | u2();
  };
  try {
    at = 8;  // magic and versions
    const std::uint32_t count = u2();
    pool_.resize(count);
    for (std::uint32_t i = 1; i < count; ++i) {
      Constant& c = pool_[i];
      c.tag = u1();
      switch (c.tag) {
        case kUtf8: {
          const std::uint32_t length = u2();
          need(length);
          c.text.assign(reinterpret_cast<const char*>(bytes.data()) + at, length);
          at += length;
          break;
        }
        case kInteger:
          c.value = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(u4())));
          break;
        case kFloat:
          c.value = u4();
          break;
        case kLong:
        case kDouble: {
          const std::uint64_t hi = u4();
          c.value = (hi << 32) | u4();
          ++i;  // these take two entries
          break;
        }
        case kClass:
        case kString:
        case kMethodType:
        case kModule:
        case kPackage:
          c.a = u2();
          break;
        case kField:
        case kMethodRef:
        case kInterfaceMethod:
        case kNameAndType:
        case kDynamic:
        case kInvokeDynamic:
          c.a = u2();
          c.b = u2();
          break;
        case kMethodHandle:
          c.a = u1();
          c.b = u2();
          break;
        default:
          return fail(Errc::Parse, "class file: unknown constant pool tag " + std::to_string(c.tag));
      }
    }
    at += 6;  // access, this and super
    at += 2 * static_cast<std::size_t>(u2());
    const auto skip_attributes = [&] {
      for (std::uint32_t n = u2(); n > 0; --n) {
        at += 2;
        const std::uint64_t length = u4();
        at += static_cast<std::size_t>(length);
      }
    };
    for (std::uint32_t n = u2(); n > 0; --n) {
      at += 6;
      skip_attributes();
    }
    const std::uint32_t methods = u2();
    for (std::uint32_t n = 0; n < methods; ++n) {
      const std::uint32_t access = u2();
      at += 2;
      Method m;
      m.is_static = (access & 0x0008) != 0;
      m.descriptor = u2();
      methods_.push_back(m);
      skip_attributes();
    }
  } catch (const std::out_of_range& e) {
    return fail(Errc::Parse, std::string("class file: ") + e.what());
  }
  // ClassFileAnalysisState.buildMethodMap: the loader left each method's address in a table.
  const program::AddressSpace* code = program.addresses().default_space();
  for (std::size_t i = 0; i < methods_.size(); ++i) {
    const std::vector<std::uint8_t> word = model_.bytes(program::Address{code, kLookupAddress + 4 * i}, 4);
    if (word.size() != 4) continue;
    const std::uint32_t offset = (static_cast<std::uint32_t>(word[0]) << 24) | (static_cast<std::uint32_t>(word[1]) << 16) | (static_cast<std::uint32_t>(word[2]) << 8) | word[3];
    method_at_.emplace(program::Address{code, offset}, i);
  }
  return {};
}

const Jvm::Constant* Jvm::entry(std::uint64_t index) const { return index < pool_.size() && pool_[index].tag != 0 ? &pool_[index] : nullptr; }

std::string Jvm::utf8(std::uint64_t index) const {
  const Constant* c = entry(index);
  return c != nullptr && c->tag == kUtf8 ? c->text : std::string();
}

std::string Jvm::descriptor_of(std::uint64_t reference) const {
  // getDescriptorForFieldRef and getDescriptorForInvoke: both name a NameAndType.
  const Constant* ref = entry(reference);
  const Constant* name_and_type = ref != nullptr ? entry(ref->b) : nullptr;
  return name_and_type != nullptr ? utf8(name_and_type->b) : std::string();
}

Result<std::vector<PcodeOpData>> Jvm::callother(std::string_view name, const lang::SnippetSite& site, program::Address) const {
  auto base = unique_base_.find(name);
  if (base == unique_base_.end() || site.inputs.empty()) return fail(Errc::NotFound, "No p-code injection with name: " + std::string(name));
  const std::uint64_t index = site.inputs.front().offset;
  Emitter pcode(model_.program(), sleigh_, base->second);
  const std::string text = decimal(index);
  const std::string_view at = text;
  try {
    if (name == "getFieldCallOther" || name == "getStaticCallOther") {
      // ReferenceMethods: what's pushed follows the field's type.
      const bool is_static = name == "getStaticCallOther";
      const std::string descriptor = descriptor_of(index);
      if (descriptor.empty()) return fail(Errc::Parse, "no field at constant " + text);
      const std::string_view object = is_static ? std::string_view("0") : std::string_view("objectRef");
      const std::string_view op = is_static ? "3" : "2";
      if (!is_static) pcode.pop("objectRef", 4);
      switch (descriptor.front()) {
        case 'B':
        case 'Z':
        case 'C':
        case 'S': {
          const int size = descriptor.front() == 'B' || descriptor.front() == 'Z' ? 1 : 2;
          pcode.assign_from_call("temp_1", size, "cpool", {object, at, op});
          pcode.dereference("temp_2", size, "temp_1");
          if (descriptor.front() == 'B' || descriptor.front() == 'S') {
            pcode.sign_extend("value", 4, "temp_2");
          } else {
            pcode.zero_extend("value", 4, "temp_2");
          }
          pcode.push("value", 4);
          break;
        }
        case 'D':
        case 'J':
          pcode.assign_from_call("temp_1", 8, "cpool", {object, at, op});
          pcode.dereference("value", 8, "temp_1");
          pcode.push("value", 8);
          break;
        default:
          pcode.assign_from_call("temp_1", 4, "cpool", {object, at, op});
          pcode.dereference("value", 4, "temp_1");
          pcode.push("value", 4);
          break;
      }
    } else if (name == "putFieldCallOther" || name == "putStaticCallOther") {
      const bool is_static = name == "putStaticCallOther";
      const std::string descriptor = descriptor_of(index);
      if (descriptor.empty()) return fail(Errc::Parse, "no field at constant " + text);
      const char kind = descriptor.front();
      const std::string_view offset = is_static ? "staticOffset" : "fieldOffset";
      const std::string_view object = is_static ? std::string_view("0") : std::string_view("objectRef");
      const std::string_view op = is_static ? "15" : "16";
      pcode.pop("newValue", kind == 'D' || kind == 'J' ? 8 : 4);
      if (!is_static) pcode.pop("objectRef", 4);
      pcode.assign_from_call(offset, 4, "cpool", {object, at, op});
      if (kind == 'B' || kind == 'Z' || kind == 'C' || kind == 'S') {
        const int size = kind == 'B' || kind == 'Z' ? 1 : 2;
        pcode.truncate("temp_1", size, "newValue");
        pcode.write_memory("ram", size, offset, "temp_1");
      } else {
        pcode.write_memory("ram", kind == 'D' || kind == 'J' ? 8 : 4, offset, "newValue");
      }
    } else if (name == "ldcCallOther" || name == "ldc_wCallOther" || name == "ldc2_wCallOther") {
      // LdcMethods.
      const Constant* c = entry(index);
      if (c == nullptr) return fail(Errc::Parse, "no constant " + text);
      if (c->tag == kDouble || c->tag == kLong) {
        pcode.assign_from_call("value", 8, "cpool", {"0", at, "5"});
        pcode.push("value", 8);
      } else {
        pcode.assign_from_call("value", 4, "cpool", {"0", at, "4"});
        pcode.push("value", 4);
      }
    } else if (name == "multianewarrayCallOther") {
      // ArrayMethods.getPcodeForMultiANewArray.
      constexpr int kMaxArgs = 7;
      const int dimensions = site.inputs.size() > 1 ? static_cast<int>(site.inputs[1].offset) : 0;
      for (int i = dimensions; i >= 1; --i) pcode.pop("dim" + std::to_string(i), 4);
      pcode.assign_from_call("className", 4, "cpool", {"0", at, "12"});
      pcode.assign_from_call("arrayref", 4, "multianewarrayOp", {"className", "dim1", "dim2"});
      for (int i = kMaxArgs; i <= dimensions; ++i) {
        const std::string dimension = "dim" + std::to_string(i);
        pcode.assign_from_call("unused", 4, "multianewarrayProcessAdditionalDimensionsOp", {"arrayref", dimension});
      }
      pcode.push("arrayref", 4);
    } else {
      // InvokeMethods.
      const bool dynamic = name == "invokedynamicCallOther", is_static = name == "invokestaticCallOther";
      const bool with_this = !dynamic && !is_static;
      const std::string descriptor = descriptor_of(index);
      if (descriptor.empty()) return fail(Errc::Parse, "no method at constant " + text);
      const std::vector<int> slots = parameter_slots(descriptor);
      int total = with_this ? 4 : 0;
      for (const int slot : slots) total += 4 * slot;
      for (int i = static_cast<int>(slots.size()) - 1; i >= 0; --i) {
        const std::string param = "param" + std::to_string(i);
        if (slots[static_cast<std::size_t>(i)] == 1) {
          pcode.pop(param, 4);
          total -= 4;
          pcode.write_memory("parameterSpace", 4, std::to_string(total) + ":4", param);
        } else {
          const std::string part = "parampart" + std::to_string(i);
          pcode.pop(param, 4);
          pcode.write_memory("parameterSpace", 4, std::to_string(total - 8) + ":4", param);
          pcode.pop(part, 4);
          pcode.write_memory("parameterSpace", 4, std::to_string(total - 4) + ":4", part);
          total -= 8;
        }
      }
      if (with_this) {
        pcode.pop("this", 4);
        total -= 4;
        pcode.write_memory("parameterSpace", 4, std::to_string(total) + ":4", "this");
      }
      const std::string_view op = dynamic ? "7" : is_static ? "10" : name == "invokeinterfaceCallOther" ? "8" : name == "invokespecialCallOther" ? "9" : "11";
      pcode.assign_register_from_call("call_target", "cpool", {with_this ? std::string_view("this") : std::string_view("0"), at, op});
      pcode.indirect_call("call_target");
      const char returned = descriptor[descriptor.find(')') + 1];
      if (returned == 'D' || returned == 'J') {
        pcode.push("cat2_return_value", 8);
      } else if (returned != 'V') {
        pcode.push("return_value", 4);
      }
    }
  } catch (const std::exception& e) {
    return fail(Errc::Parse, e.what());
  }
  return std::move(pcode.ops);
}

Result<std::vector<PcodeOpData>> Jvm::parameters(program::Address base) const {
  // InjectPayloadJavaParameters.getPcode.
  std::vector<PcodeOpData> ops;
  auto method = method_at_.find(base);
  if (method == method_at_.end()) return ops;
  const Method& m = methods_[method->second];
  std::vector<int> slots = parameter_slots(utf8(m.descriptor));
  if (!m.is_static) slots.insert(slots.begin(), 1);
  if (slots.empty()) return ops;
  const program::Register* lva_register = model_.program().registers().find("LVA");
  if (lva_register == nullptr) return fail(Errc::NotFound, "no LVA register");
  const PcodeVarnode lva{lva_register->space->name, lva_register->offset, lva_register->bit_length / 8, false};
  const PcodeVarnode zero{"const", 0, 4, false}, four{"const", 4, 4, false}, eight{"const", 8, 4, false};
  const PcodeVarnode temp4{"unique", kCallMechanismType, 4, false}, temp8{"unique", kCallMechanismType + 0x10, 8, false};
  const PcodeVarnode parameter_space{"parameterSpace", 0, 4, true}, locals{"localVariableArray", 0, 4, true};
  const auto add = [&](int code, std::optional<PcodeVarnode> out, std::vector<PcodeVarnode> in) {
    PcodeOpData op;
    op.code = code;
    op.output = std::move(out);
    op.inputs = std::move(in);
    ops.push_back(std::move(op));
  };
  add(kCopy, lva, {zero});
  for (const int slot : slots) {
    const PcodeVarnode& temp = slot == 1 ? temp4 : temp8;
    add(kLoad, temp, {parameter_space, lva});
    add(kStore, std::nullopt, {locals, lva, temp});
    add(kIntAdd, lva, {lva, slot == 1 ? four : eight});
  }
  return ops;
}

PoolType Jvm::class_pointer(std::string_view path) const {
  // dtManager.getDataType(new DataTypePath("/a/b/C", "C")): its own category holds it.
  const auto stored = type_at("/" + std::string(path) + "/" + class_name_of(path));
  return PoolType::pointer_to(stored ? PoolType::stored_type(*stored) : PoolType{});
}

PoolType Jvm::reference_type(std::string_view class_name) const { return class_pointer(class_name); }

PoolType Jvm::type_of(std::string_view descriptor) const {
  // getDataTypeOfDescriptor.
  if (descriptor.starts_with("[")) return pointer_type_of(descriptor);
  PoolType t;
  t.kind = PoolType::Kind::Core;
  switch (descriptor.empty() ? 'V' : descriptor.front()) {
    case 'B': t.name = "sbyte"; break;
    case 'C': t.name = "char"; break;
    case 'I': t.name = "int"; break;
    case 'S': t.name = "short"; break;
    case 'Z': t.name = "bool"; break;
    case 'F': t.name = "float"; break;
    case 'D': t.name = "double"; break;
    case 'J': t.name = "long"; break;
    case 'L': return reference_type(descriptor.substr(1, descriptor.size() - 2));
    default: t.kind = PoolType::Kind::Void; break;
  }
  return t;
}

PoolType Jvm::pointer_type_of(std::string_view descriptor) const {
  // getPointerType: one pointer however many dimensions, as Ghidra has it.
  return PoolType::pointer_to(type_of(descriptor.substr(descriptor.rfind('[') + 1)));
}

std::vector<PoolType> Jvm::parameter_types(std::string_view descriptor) const {
  // getDataTypeList.
  std::vector<PoolType> out;
  const std::string_view args = descriptor.substr(1, descriptor.find(')') - 1);
  for (std::size_t at = 0; at < args.size();) {
    int dimensions = 0;
    while (at < args.size() && args[at] == '[') {
      ++dimensions;
      ++at;
    }
    std::string_view one;
    if (at < args.size() && args[at] == 'L') {
      const std::size_t end = args.find(';', at) + 1;
      one = args.substr(at, end - at);
      at = end;
    } else {
      one = args.substr(at, 1);
      ++at;
    }
    PoolType t = type_of(one);
    out.push_back(dimensions > 0 ? PoolType::pointer_to(std::move(t)) : std::move(t));
  }
  return out;
}

Result<PoolRecord> Jvm::record(const std::vector<std::uint64_t>& refs) const {
  // ConstantPoolJava.getRecord.
  const std::uint64_t index = refs[0];
  const auto op = static_cast<int>(refs[1]);
  PoolRecord out;
  std::string& tag = out.tag;
  std::string& token = out.token;
  std::optional<std::uint64_t>& value = out.value;
  std::optional<std::string>& bytes = out.bytes;
  PoolType& type = out.type;
  const Constant* poolref = entry(index);
  const auto pointer_to = [](PoolType t) { return PoolType::pointer_to(std::move(t)); };
  const auto core = [](std::string name) { return PoolType::core(std::move(name)); };
  const auto method = [&](int kind) {
    // fillinMethod.
    const Constant* name_and_type = entry(poolref->b);
    if (name_and_type == nullptr) return;
    const bool is_static = kind == kInvokeStatic, dynamic = kind == kInvokeDynamicOp;
    tag = "method";
    token = utf8(name_and_type->a);
    if (is_static) {
      const Constant* owner = entry(poolref->a);
      if (owner != nullptr) token = class_name_of(utf8(owner->a)) + "." + token;
    }
    const std::string descriptor = utf8(name_and_type->b);
    char hex[24];
    std::snprintf(hex, sizeof hex, "%llx", static_cast<unsigned long long>(index));
    PoolType function;
    function.kind = PoolType::Kind::Function;
    function.name = std::string(hex) + "_" + token;
    const std::string_view returned = std::string_view(descriptor).substr(descriptor.find(')') + 1);
    function.target = std::make_shared<PoolType>(returned.starts_with("[") ? pointer_type_of(returned) : type_of(returned));
    if (is_static || dynamic) {
      function.convention = "__stdcall";
    } else {
      function.convention = "__thiscall";
      PoolType self = pointer_to(PoolType::void_type());
      self.pointer_size = 4;
      function.params.emplace_back("objectRef", std::move(self));
    }
    for (PoolType& t : parameter_types(descriptor)) function.params.emplace_back(std::string(), std::move(t));
    type = pointer_to(std::move(function));
  };
  const auto type_info = [&] {
    // setTypeNameInfo.
    type = class_pointer(utf8(poolref->a));
  };
  if (op == kArrayLength) {
    tag = "arraylength";
    token = "length";
    type = core("int");
  } else if (poolref == nullptr) {
    return fail(Errc::Parse, "no constant " + std::to_string(index));
  } else {
    switch (op) {
      case kANewArray:
      case kNew: {
        tag = "classref";
        const std::string name = utf8(poolref->a);
        token = class_name_of(name);
        type = class_pointer(name);
        break;
      }
      case kCheckCast: {
        type_info();
        tag = "checkcast";
        const PoolType& target = *type.target;
        token = "checkcast(" + (target.kind == PoolType::Kind::Stored ? model_.types().display_name(target.stored) : std::string()) + ")";
        break;
      }
      case kInstanceOf:
        tag = "instanceof";
        token = "instanceof";
        type_info();
        break;
      case kGetField:
      case kPutField:
      case kGetStatic:
      case kPutStatic: {
        // handlePutAndGetOps.
        const Constant* name_and_type = entry(poolref->b);
        if (name_and_type == nullptr) return fail(Errc::Parse, "no field at constant " + std::to_string(index));
        token = utf8(name_and_type->a);
        if (op == kGetStatic || op == kPutStatic) {
          if (const Constant* owner = entry(poolref->a)) token = class_name_of(utf8(owner->a)) + "." + token;
        }
        tag = "field";
        type = pointer_to(type_of(utf8(name_and_type->b)));
        break;
      }
      case kInvokeDynamicOp:
      case kInvokeInterface:
      case kInvokeSpecial:
      case kInvokeStatic:
      case kInvokeVirtual:
        method(op);
        break;
      case kLdc:
        switch (poolref->tag) {
          case kInteger:
            token = "int";
            value = poolref->value;
            type = core("int");
            break;
          case kFloat:
            token = "float";
            value = poolref->value;
            type = core("float");
            break;
          case kString:
            tag = "string";
            bytes = utf8(poolref->a);
            type = reference_type("java/lang/String");
            break;
          case kClass: {
            tag = "classref";
            const std::string name = utf8(poolref->a);
            token = class_name_of(name) + ".class";
            type = reference_type(name);
            break;
          }
          case kMethodType:
            tag = "method";
            token = utf8(poolref->a);
            type = pointer_to(core("uint"));
            break;
          case kMethodHandle:
            tag = "method";
            type = pointer_to(core("uint"));
            break;
          default:
            break;
        }
        break;
      case kLdc2W:
        token = poolref->tag == kLong ? "long" : "double";
        value = poolref->value;
        type = core(token);
        break;
      case kMultiANewArray: {
        tag = "classref";
        type = pointer_to(PoolType::void_type());
        token = type_name(utf8(poolref->a));
        break;
      }
      default:
        break;
    }
  }
  return out;
}

}  // namespace geryon::decomp
