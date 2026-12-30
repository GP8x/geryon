// Go's calling conventions as Ghidra 12.2 models them (ghidra.app.util.bin.format.golang):
// GoRegisterInfo and GoRegisterInfoManager (the language's .register.info file),
// GoParamStorageAllocator, and GoFunctionMultiReturn's structures for several return values.

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <filesystem>

#include "geryon/lang/sleigh.hh"
#include "geryon/program/program.hh"
#include "geryon/program/registers.hh"
#include "golang.hh"

namespace geryon::analysis::golang {

namespace {

using K = DataType::Kind;

constexpr std::string_view kRegisterInfoFile = "Golang.register.info.file";  // REGISTER_INFO_EXTERNAL_NAME
constexpr std::string_view kTempName = "--TEMP_NAME_REPLACE_ASAP--";
constexpr std::string_view kOrdinalPrefix = "ordinal: ";

bool builtin_is(const DataTypePtr& t, std::string_view cls) {
  return t != nullptr && t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->class_name == std::string("ghidra.program.model.data.") + std::string(cls);
}
bool is_float(const DataTypePtr& t) { return t != nullptr && t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->repr == "AbstractFloatDataType"; }

/// GoRegisterInfo.isIntType: an integer (bool included), a wide char or an enum.
bool is_int_type(const DataTypePtr& t) {
  if (t == nullptr) return false;
  if (t->kind == K::Enum) return true;
  return edit::TypeMaker::is_integer(*t) || builtin_is(t, "WideCharDataType") || builtin_is(t, "WideChar16DataType") || builtin_is(t, "WideChar32DataType");
}

std::uint64_t aligned(std::uint64_t value, std::uint64_t align) {
  if (align == 0) return value;
  const std::uint64_t rem = value % align;
  return rem == 0 ? value : value + (align - rem);
}

/// The register's children, in the order the model has them (getChildRegisters).
const program::Register* first_child(const program::RegisterModel& model, const program::Register& r) {
  const std::vector<program::Register>& all = model.all();
  const auto index = static_cast<int>(&r - all.data());
  for (const program::Register& c : all) {
    if (c.parent == index) return &c;
  }
  return nullptr;
}

/// XmlUtilities.parseBoundedIntAttr.
std::optional<int> bounded(const lang::XmlNode& n, const char* attr, std::int64_t min, std::int64_t max) {
  const std::string* text = n.attr(attr);
  if (text == nullptr || text->empty()) return std::nullopt;
  std::string_view s = *text;
  const bool negative = s.starts_with('-');
  if (negative) s.remove_prefix(1);
  int base = 10;
  if (s.starts_with("0x")) {
    s.remove_prefix(2);
    base = 16;
  }
  std::int64_t v = 0;
  const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v, base);
  if (ec != std::errc() || end != s.data() + s.size()) return std::nullopt;
  if (negative) v = -v;
  if (v < min || v > max) return std::nullopt;
  return static_cast<int>(v);
}

}  // namespace

bool zero_byte_type(edit::TypeMaker& maker, const DataTypePtr& dt) {
  // DWARFUtil.isZeroByteDataType: void, or zero length (an array's base element's when it isn't).
  (void)maker;
  if (dt == nullptr) return false;
  if (is_void(dt)) return true;
  DataTypePtr t = dt;
  if (!t->zero_length() && t->kind == K::Array) {
    while (t != nullptr && t->kind == K::Array) t = t->target;
    if (t == nullptr) return false;
  }
  return t->zero_length();
}

bool empty_array(const DataTypePtr& dt) { return dt != nullptr && dt->kind == K::Array && dt->count == 0; }

bool is_void(const DataTypePtr& dt) { return builtin_is(dt, "VoidDataType"); }

// GoRegisterInfo.

int RegisterInfo::alignment_for(edit::TypeMaker& maker, const DataTypePtr& type) const {
  DataTypePtr dt = type;
  while (dt != nullptr && (dt->kind == K::Typedef || dt->kind == K::Array)) {
    if (dt->kind == K::Typedef) dt = edit::TypeMaker::typedef_base(dt);
    if (dt != nullptr && dt->kind == K::Array) dt = dt->target;
  }
  if (dt == nullptr) return max_align;
  const int len = maker.length(*dt);
  if (is_int_type(dt) && len > 0 && (len & (len - 1)) == 0) return std::min(max_align, len);
  if (builtin_is(dt, "Complex8DataType")) return 4;
  if (is_float(dt)) return std::min(max_align, len);
  return max_align;
}

RegisterInfo register_info_for(const program::Program& p, const GoVer& ver, int instruction_alignment, std::vector<std::string>& warnings) {
  const auto default_info = [&] {
    // getDefault: abi0, the instruction alignment for the stack's offset and alignment.
    const int size = instruction_alignment;
    warnings.push_back("Missing Go register info for: " + p.language().id + ", defaulting to abi0, size=" + std::to_string(size));
    RegisterInfo info;
    info.versions = fg::GoVerSet::all();
    info.stack_initial_offset = size;
    info.max_align = size;
    return info;
  };
  const auto& names = p.language().external_names;
  const auto it = names.find(std::string(kRegisterInfoFile));
  if (it == names.end() || it->second.empty()) {
    warnings.push_back("Missing Go register info file for: " + p.language().id);
    return default_info();
  }
  const std::filesystem::path file = p.language().ldefs_file.parent_path() / it->second.front();
  auto xml = lang::read_xml(file);
  if (!xml) {
    warnings.push_back("Failed to read Go register info file");
    return default_info();
  }
  const program::RegisterModel& regs = p.registers();
  std::vector<RegisterInfo> infos;
  try {
    const auto child = [](const lang::XmlNode& n, std::string_view tag) -> const lang::XmlNode* {
      for (const lang::XmlNode& c : n.children) {
        if (c.name == tag) return &c;
      }
      return nullptr;
    };
    const auto reg = [&](const std::string* name) -> const program::Register* {
      if (name == nullptr || name->find_first_not_of(" \t\r\n") == std::string::npos) return nullptr;
      const program::Register* r = regs.find(*name);
      if (r == nullptr) throw IoError("Unknown register: " + *name);
      return r;
    };
    const auto reg_list = [&](const std::string* list) {
      std::vector<const program::Register*> out;
      if (list == nullptr) throw JavaError("NullPointerException", "");
      std::size_t from = 0;
      while (from <= list->size()) {
        const std::size_t comma = list->find(',', from);
        std::string part = list->substr(from, comma == std::string::npos ? std::string::npos : comma - from);
        const auto first = part.find_first_not_of(" \t\r\n");
        part = first == std::string::npos ? "" : part.substr(first, part.find_last_not_of(" \t\r\n") - first + 1);
        if (!part.empty()) {
          if (const program::Register* r = reg(&part)) out.push_back(r);
        }
        if (comma == std::string::npos) break;
        from = comma + 1;
      }
      return out;
    };
    for (const lang::XmlNode& e : xml->children) {
      if (e.name != "register_info") continue;
      const std::string* versions = e.attr("versions");
      if (versions == nullptr) throw IoError("Missing versions");
      auto set = fg::GoVerSet::parse(*versions);
      if (!set) throw IoError(set.error().message);
      const lang::XmlNode* ints = child(e, "int_registers");
      const lang::XmlNode* floats = child(e, "float_registers");
      const lang::XmlNode* stack = child(e, "stack");
      const lang::XmlNode* goroutine = child(e, "current_goroutine");
      const lang::XmlNode* zero = child(e, "zero_register");
      const lang::XmlNode* duff = child(e, "duffzero");
      const lang::XmlNode* closure = child(e, "closurecontext");
      if (!ints || !floats || !stack || !goroutine || !zero || !duff || !closure) throw IoError("Bad format");
      RegisterInfo info;
      info.versions = *set;
      info.int_registers = reg_list(ints->attr("list"));
      info.float_registers = reg_list(floats->attr("list"));
      const auto offset = bounded(*stack, "initialoffset", 0, INT32_MAX);
      const auto max_align = bounded(*stack, "maxalign", 1, INT32_MAX);
      if (!offset || !max_align) throw IoError("Bad stack attribute");
      info.stack_initial_offset = *offset;
      info.max_align = *max_align;
      info.current_goroutine = reg(goroutine->attr("register"));
      info.zero = reg(zero->attr("register"));
      const std::string* builtin = zero->attr("builtin");
      info.zero_builtin = builtin != nullptr && (*builtin == "true" || *builtin == "y" || *builtin == "yes");
      info.duffzero_dest = reg(duff->attr("dest"));
      info.duffzero_zero = reg(duff->attr("zero_arg"));
      const std::string* zero_type = duff->attr("zero_type");
      std::string zt = zero_type != nullptr ? *zero_type : "int";
      for (char& c : zt) c = static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
      info.duffzero_zero_float = zt == "float";
      info.closure_context = reg(closure->attr("register"));
      infos.push_back(std::move(info));
    }
  } catch (const IoError&) {
    warnings.push_back("Failed to read Go register info file");
    infos.clear();
  }
  for (RegisterInfo& info : infos) {
    if (info.versions.contains(ver)) return std::move(info);
  }
  return default_info();
}

// GoParamStorageAllocator.

StorageAllocator::StorageAllocator(const RegisterInfo& info, const program::Program& p)
    : info_(&info), stack_offset_(info.stack_initial_offset), big_endian_(p.big_endian()) {
  regs_[0] = info.int_registers;
  regs_[1] = info.float_registers;
  arch_ = p.language().processor + "_" + std::to_string(p.language().size);
  model_ = &p.registers();
}

const program::Register* StorageAllocator::next_int_param_register(const program::Register* reg) const {
  const auto& ints = regs_[0];
  for (std::size_t i = 0; i + 1 < ints.size(); ++i) {
    if (ints[i] == reg) return ints[i + 1];
  }
  return nullptr;
}

bool StorageAllocator::allocate(int count, int type, edit::TypeMaker& maker, const DataTypePtr& dt, std::vector<const program::Register*>& out) {
  const int next = next_[type] + count;
  if (next > static_cast<int>(regs_[type].size())) return false;
  int remaining = maker.length(*dt);
  for (int i = next_[type]; i < next; ++i) {
    // getBestFitRegister: down the first children while they're bigger than what's left.
    const program::Register* r = regs_[type][static_cast<std::size_t>(i)];
    while (r->min_bytes() > remaining) {
      const program::Register* c = first_child(*model_, *r);
      if (c == nullptr) break;
      r = c;
    }
    remaining -= r->min_bytes();
    out.push_back(r);
  }
  next_[type] = next;
  return true;
}

bool StorageAllocator::count_registers(edit::TypeMaker& maker, const DataTypePtr& type, std::vector<const program::Register*>& out) {
  if (zero_byte_type(maker, type)) return false;
  DataTypePtr dt = type;
  if (dt->kind == K::Typedef) dt = edit::TypeMaker::typedef_base(dt);
  if (dt->kind == K::Pointer) return allocate(1, 0, maker, dt, out);
  if (is_int_type(dt)) {
    const int size = maker.length(*dt);
    const int reg_size = info_->max_align;  // getIntRegisterSize
    if (size <= reg_size * 2) return allocate(static_cast<int>(aligned(static_cast<std::uint64_t>(size), static_cast<std::uint64_t>(reg_size)) / static_cast<std::uint64_t>(reg_size)), 0, maker, dt, out);
  }
  if (is_float(dt)) return allocate(1, 1, maker, dt, out);
  if (dt->kind == K::Array) {
    if (dt->count == 0) return true;
    return dt->count == 1 && count_registers(maker, dt->target, out);
  }
  if (dt->kind == K::Structure) {
    for (const DataType::Component& c : dt->components) {
      if (!count_registers(maker, c.type, out)) return false;
    }
    return true;
  }
  return false;
}

std::optional<std::vector<const program::Register*>> StorageAllocator::registers_for(edit::TypeMaker& maker, const DataTypePtr& dt, bool endian_fixups) {
  const int saved[2] = {next_[0], next_[1]};
  std::vector<const program::Register*> out;
  if (!count_registers(maker, dt, out)) {
    next_[0] = saved[0];
    next_[1] = saved[1];
    return std::nullopt;
  }
  if (endian_fixups && !big_endian_ && out.size() > 1) std::ranges::reverse(out);
  return out;
}

std::int64_t StorageAllocator::stack_allocation(edit::TypeMaker& maker, const DataTypePtr& dt) {
  if (dt->zero_length()) return stack_offset_;
  align_stack_for(maker, dt);
  const std::int64_t at = stack_offset_;
  stack_offset_ += maker.length(*dt);
  return at;
}

void StorageAllocator::align_stack_for(edit::TypeMaker& maker, const DataTypePtr& dt) {
  stack_offset_ = static_cast<std::int64_t>(aligned(static_cast<std::uint64_t>(stack_offset_), static_cast<std::uint64_t>(info_->alignment_for(maker, dt))));
}

void StorageAllocator::align_stack() {
  stack_offset_ = static_cast<std::int64_t>(aligned(static_cast<std::uint64_t>(stack_offset_), static_cast<std::uint64_t>(info_->max_align)));
}

// GoFunctionMultiReturn.

bool MultiReturn::is_multi_return(const DataTypePtr& dt) {
  return dt != nullptr && dt->kind == K::Structure && (dt->name.ends_with("_multivalue_return_type") || dt->name.starts_with("multireturn{"));
}

std::vector<DataType::Component> MultiReturn::original_order(const DataType& s) {
  // getOrdinalNumber: the number after "ordinal: " in the comment (ORDINAL_REGEX), else -1.
  const auto ordinal = [](const DataType::Component& c) -> int {
    const std::string comment = c.comment.value_or("");
    const std::size_t at = comment.rfind(kOrdinalPrefix);
    if (at == std::string::npos) return -1;
    std::size_t i = at + kOrdinalPrefix.size();
    const std::size_t digits = i;
    while (i < comment.size() && comment[i] >= '0' && comment[i] <= '9') ++i;
    if (i == digits) return -1;
    for (std::size_t j = i; j < comment.size(); ++j) {
      if (comment[j] >= '0' && comment[j] <= '9') return -1;
    }
    try {
      return std::stoi(comment.substr(digits, i - digits));
    } catch (...) {
      return -1;
    }
  };
  std::vector<DataType::Component> out = s.components;
  std::ranges::stable_sort(out, [&](const DataType::Component& a, const DataType::Component& b) { return ordinal(a) < ordinal(b); });
  return out;
}

namespace {

edit::DataTypePtr multi_return_struct(Mapper& g, const std::vector<std::string>& category) {
  edit::TypeMaker& mk = g.maker();
  DataTypePtr s = mk.structure(category, std::string(kTempName), 0);
  mk.set_default_packing(*s);
  if (auto r = mk.set_explicit_packing(*s, 1); !r) throw JavaError("IllegalArgumentException", r.error().message);
  s->description = "Artificial data type to hold a function's return values";
  return s;
}

MultiReturn regenerate(Mapper& g, const DataTypePtr& made, std::optional<StorageAllocator> allocator) {
  edit::TypeMaker& mk = g.maker();
  MultiReturn out;
  std::string name = "multireturn{";
  bool first = true;
  for (const DataType::Component& c : MultiReturn::original_order(*made)) {
    if (!first) name += ";";
    first = false;
    name += edit::TypeMaker::name_of(*c.type);
  }
  name += "}";
  if (made->name == kTempName) made->name = name;
  if (!allocator) {
    out.structure = made;
    out.stack = MultiReturn::original_order(*made);
    return out;
  }
  DataTypePtr adjusted = mk.structure(made->category, name + "_" + allocator->arch_description(), 0);
  mk.set_default_packing(*adjusted);
  if (auto r = mk.set_explicit_packing(*adjusted, 1); !r) throw JavaError("IllegalArgumentException", r.error().message);
  StorageAllocator alloc = *allocator;  // clone
  struct StackItem {
    DataType::Component dtc;
    std::string comment;
  };
  std::vector<StackItem> stack;
  int num = 0;
  for (const DataType::Component& c : MultiReturn::original_order(*made)) {
    const auto regs = alloc.registers_for(mk, c.type);
    if (!regs || regs->empty()) {
      const std::int64_t offset = alloc.stack_allocation(mk, c.type);
      stack.push_back({c, "stack[" + std::to_string(offset) + "] " + std::string(kOrdinalPrefix) + std::to_string(num)});
    } else {
      std::string list = "[";
      for (std::size_t i = 0; i < regs->size(); ++i) list += (i ? ", " : "") + (*regs)[i]->name;
      list += "]";
      if (auto r = mk.add(*adjusted, c.type, -1, c.name, list + " " + std::string(kOrdinalPrefix) + std::to_string(num)); !r) throw JavaError("IllegalArgumentException", r.error().message);
      out.normal.push_back(adjusted->components.back());
    }
    ++num;
  }
  for (std::size_t i = 0; i < stack.size(); ++i) {
    const StackItem& item = stack[i];
    if (alloc.big_endian()) {
      if (auto r = mk.add(*adjusted, item.dtc.type, -1, item.dtc.name, item.comment); !r) throw JavaError("IllegalArgumentException", r.error().message);
      out.stack.push_back(adjusted->components.back());
    } else {
      if (auto r = mk.insert(*adjusted, static_cast<int>(i), item.dtc.type, -1, item.dtc.name, item.comment); !r) throw JavaError("IllegalArgumentException", r.error().message);
      out.stack.push_back(adjusted->components[i]);
    }
  }
  bool equivalent = false;
  g.edit([&]() -> Result<void> {
    auto r = mk.dwarf_conflict_uses_existing(adjusted, made);
    if (!r) return std::unexpected(r.error());
    equivalent = *r;
    return {};
  });
  out.structure = equivalent ? made : adjusted;
  return out;
}

}  // namespace

MultiReturn make_multi_return(Mapper& g, const std::vector<std::string>& category, const std::vector<DataTypePtr>& types, std::optional<StorageAllocator> allocator) {
  DataTypePtr s = multi_return_struct(g, category);
  int n = 0;
  for (const DataTypePtr& t : types) {
    if (auto r = g.maker().add(*s, t, -1, "~r" + std::to_string(n), std::string(kOrdinalPrefix) + std::to_string(n)); !r) throw JavaError("IllegalArgumentException", r.error().message);
    ++n;
  }
  return regenerate(g, s, std::move(allocator));
}

MultiReturn make_multi_return(Mapper& g, const std::vector<std::string>& category, const std::vector<DataType::Parameter>& params, std::optional<StorageAllocator> allocator) {
  DataTypePtr s = multi_return_struct(g, category);
  int n = 0;
  for (const DataType::Parameter& p : params) {
    const std::string name = p.name && p.name->find_first_not_of(" \t\r\n") != std::string::npos ? *p.name : "~r" + std::to_string(n);
    if (auto r = g.maker().add(*s, p.type, -1, name, std::string(kOrdinalPrefix) + std::to_string(n)); !r) throw JavaError("IllegalArgumentException", r.error().message);
    ++n;
  }
  return regenerate(g, s, std::move(allocator));
}

MultiReturn regenerate_multi_return(Mapper& g, const DataTypePtr& existing, std::optional<StorageAllocator> allocator) { return regenerate(g, existing, std::move(allocator)); }

}  // namespace geryon::analysis::golang
