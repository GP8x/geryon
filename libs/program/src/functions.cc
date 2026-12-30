#include "geryon/program/functions.hh"

#include <algorithm>
#include <charconv>
#include <future>
#include <list>
#include <map>
#include <set>

#include "geryon/base/process.hh"
#include "geryon/db/writer.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"

namespace geryon::program {

namespace {

template <class F>
Result<void> scan(const db::Database& d, std::string_view table, F&& f) {
  const db::TableInfo* t = d.find_table(table);
  if (t == nullptr) return {};
  return d.scan(*t, [&](const db::Record& rec) {
    f(rec);
    return true;
  });
}

std::optional<std::uint64_t> parse_hex(std::string_view s) {
  if (s.starts_with("0x") || s.starts_with("0X")) s.remove_prefix(2);
  if (s.empty()) return std::nullopt;
  std::uint64_t v = 0;
  auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v, 16);
  if (ec != std::errc() || p != s.data() + s.size()) return std::nullopt;
  return v;
}

/// AddressFactory.getAddress for the forms Address.toString(true) writes.
std::optional<Address> parse_address(std::string_view s, const AddressFactory& f) {
  if (s.starts_with("Stack[") && s.ends_with("]")) {
    std::string_view body = s.substr(6, s.size() - 7);
    const bool neg = body.starts_with("-");
    if (neg) body.remove_prefix(1);
    auto v = parse_hex(body);
    if (!v || f.stack_space() == nullptr) return std::nullopt;
    const std::int64_t off = neg ? -static_cast<std::int64_t>(*v) : static_cast<std::int64_t>(*v);
    return Address{f.stack_space(), static_cast<std::uint64_t>(off)};
  }
  const std::size_t colon = s.find(':');
  if (colon == std::string_view::npos) return std::nullopt;
  std::string_view space = s.substr(0, colon);
  std::string_view rest = s.substr(colon + 1);
  if (rest.starts_with(":")) rest.remove_prefix(1);  // overlays: "name::offset"
  const AddressSpace* sp = f.find(space);
  auto v = parse_hex(rest);
  if (sp == nullptr || !v || *v > sp->max_offset()) return std::nullopt;
  return Address{sp, *v};
}

// The namespace's ranges in order, joined where they touch.
std::vector<std::pair<Address, Address>> merged_body(std::vector<std::pair<Address, Address>> ranges) {
  std::vector<std::pair<Address, Address>> out;
  std::ranges::sort(ranges);
  for (const auto& x : ranges) {
    if (!out.empty() && out.back().second.space == x.first.space &&
        (x.first.offset <= out.back().second.offset || x.first.offset == out.back().second.offset + 1)) {
      if (out.back().second < x.second) out.back().second = x.second;
    } else {
      out.push_back(x);
    }
  }
  return out;
}

// Integer.parseInt: whether it would read `text`.
bool java_int(std::string_view text, int radix) {
  const bool negative = text.starts_with('-');
  if (negative || text.starts_with('+')) text.remove_prefix(1);
  if (text.empty()) return false;
  std::int64_t value = 0;
  for (const char c : text) {
    const int digit = c >= '0' && c <= '9' ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : 99;
    if (digit >= radix) return false;
    value = value * radix + digit;
    if (value > std::int64_t{1} << 31) return false;
  }
  return negative || value < std::int64_t{1} << 31;
}

// SymbolUtilities.removeFirstUseOffset.
std::string_view without_first_use(std::string_view text) {
  const auto index = text.rfind('_');
  return index != std::string_view::npos && java_int(text.substr(index + 1), 10) ? text.substr(0, index) : text;
}

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

}  // namespace

int VariableStorage::size() const {
  int n = 0;
  for (const auto& v : varnodes) n += v.size;
  return n;
}

bool VariableStorage::is_stack() const {
  return kind == Kind::Varnodes && varnodes.size() == 1 && varnodes[0].address.space->is_stack();
}

bool VariableStorage::is_hash() const {
  return kind == Kind::Varnodes && !varnodes.empty() && varnodes[0].address.space->name == "HASH";
}

std::optional<std::int64_t> VariableStorage::stack_offset() const {
  if (kind != Kind::Varnodes || varnodes.empty()) return std::nullopt;
  if (varnodes.front().address.space->is_stack()) return static_cast<std::int64_t>(varnodes.front().address.offset);
  if (varnodes.size() > 1 && varnodes.back().address.space->is_stack()) return static_cast<std::int64_t>(varnodes.back().address.offset);
  return std::nullopt;
}

VariableStorage parse_storage(std::string_view text, const AddressFactory& factory) {
  VariableStorage s;
  if (text == "<UNASSIGNED>") return s;
  if (text == "<VOID>") {
    s.kind = VariableStorage::Kind::Void;
    return s;
  }
  s.kind = VariableStorage::Kind::Bad;
  if (text == "<BAD>") return s;
  std::vector<Varnode> list;
  while (!text.empty()) {
    const std::size_t comma = text.find(',');
    std::string_view piece = text.substr(0, comma);
    text = comma == std::string_view::npos ? std::string_view{} : text.substr(comma + 1);
    const std::size_t colon = piece.rfind(':');
    if (colon == std::string_view::npos || colon == 0) return s;
    auto a = parse_address(piece.substr(0, colon), factory);
    int size = 0;
    const auto sz = piece.substr(colon + 1);
    auto [p, ec] = std::from_chars(sz.data(), sz.data() + sz.size(), size);
    if (!a || ec != std::errc() || p != sz.data() + sz.size()) return s;
    list.push_back({*a, size});
  }
  if (list.empty()) return s;
  s.kind = VariableStorage::Kind::Varnodes;
  s.varnodes = std::move(list);
  return s;
}

std::string default_local_name(const Program& program, const VariableStorage& storage, int first_use) {
  const auto magnitude = [](std::int32_t off) { return hex(static_cast<std::uint32_t>(off < 0 ? -static_cast<std::int64_t>(off) : off)); };
  if (storage.is_hash()) {
    const std::uint64_t h = storage.varnodes[0].address.offset;
    return "temp_" + (h != 0 ? hex(h) : "_" + std::to_string(first_use));
  }
  std::string name;
  if (storage.is_stack()) {
    const auto off = static_cast<std::int32_t>(storage.varnodes[0].address.offset);
    const bool reserved = program.stack_grows_negative() ? off >= 0 : off < 0;
    name = std::string(reserved ? "local_res" : "local_") + magnitude(off);
  } else {
    name = "local_";
    bool first = true;
    for (const auto& v : storage.varnodes) {
      if (!first) name += '_';
      first = false;
      if (v.address.space->is_stack()) {
        name += magnitude(static_cast<std::int32_t>(v.address.offset));
      } else if (const Register* reg = program.registers().at(v.address.space, v.address.offset, v.size)) {
        name += reg->name;
      } else {
        name += v.address.space->name + hex(v.address.offset);
      }
    }
  }
  if (first_use != 0) name += "_" + std::to_string(first_use);
  return name;
}

Result<VariableStorage> parse_storage_text(const Program& program, std::string_view text) {
  std::string out;
  while (!text.empty()) {
    const auto comma = text.find(',');
    std::string_view piece = text.substr(0, comma);
    text = comma == std::string_view::npos ? std::string_view() : text.substr(comma + 1);
    while (!piece.empty() && piece.front() == ' ') piece.remove_prefix(1);
    while (!piece.empty() && piece.back() == ' ') piece.remove_suffix(1);
    const auto colon = piece.rfind(':');
    const std::string_view name = piece.substr(0, colon);
    if (!out.empty()) out += ',';
    if (const Register* r = program.registers().find(name)) {
      const std::string size = colon == std::string_view::npos ? std::to_string(r->num_bytes) : std::string(piece.substr(colon + 1));
      char offset[24];
      std::snprintf(offset, sizeof offset, "%08llx", static_cast<unsigned long long>(r->offset));
      out += "register:" + std::string(offset) + ":" + size;
    } else {
      out += piece;
    }
  }
  VariableStorage storage = parse_storage(out, program.addresses());
  if (storage.kind == VariableStorage::Kind::Bad || out.empty()) return fail(Errc::InvalidArgument, "that isn't storage: write a register or Stack[-0x10]:8");
  return storage;
}

bool is_default_parameter_name(std::string_view name) {
  return name.empty() || (name.starts_with("param_") && java_int(name.substr(6), 10));
}

bool is_default_local_name(const Program& program, std::string_view name, const VariableStorage& storage) {
  if (name.empty()) return true;
  if (storage.kind == VariableStorage::Kind::Bad) return false;
  // isDefaultLocalStackName: its test for "local_res" sits behind the one for "local_", which
  // takes everything, so those aren't default names.
  if (storage.is_stack()) return name.starts_with("local_") && java_int(without_first_use(name.substr(6)), 16);
  return name.starts_with(default_local_name(program, storage, 0));
}

std::string serialize_storage(const VariableStorage& storage) {
  if (storage.kind == VariableStorage::Kind::Unassigned) return "<UNASSIGNED>";
  if (storage.kind == VariableStorage::Kind::Void) return "<VOID>";
  if (storage.kind == VariableStorage::Kind::Bad) return "<BAD>";
  std::string out;
  for (const Varnode& v : storage.varnodes) {
    if (!out.empty()) out += ",";
    // Address.toString(true): always the space's name, except the stack's own form.
    if (v.address.space->is_stack()) {
      out += ghidra_address_string(v.address);
    } else {
      const std::string digits = hex(v.address.offset);
      const std::size_t room = static_cast<std::size_t>((v.address.space->bits - 1) / 4 + 1);
      out += v.address.space->name + ":" + std::string(digits.size() < std::min<std::size_t>(8, room) ? std::min<std::size_t>(8, room) - digits.size() : 0, '0') + digits;
    }
    out += ":" + std::to_string(v.size);
  }
  return out;
}

std::string storage_string(const VariableStorage& s, const RegisterModel& registers) {
  std::string out;
  switch (s.kind) {
    case VariableStorage::Kind::Bad: out = "<BAD>"; break;
    case VariableStorage::Kind::Unassigned: out = "<UNASSIGNED>"; break;
    case VariableStorage::Kind::Void: out = "<VOID>"; break;
    case VariableStorage::Kind::Varnodes:
      for (const auto& v : s.varnodes) {
        if (!out.empty()) out += ",";
        const Register* r = registers.at(v.address.space, v.address.offset, v.size);
        out += r != nullptr ? r->name : ghidra_address_string(v.address);
        out += ":" + std::to_string(v.size);
      }
      break;
  }
  // DynamicVariableStorage.toString.
  if (s.forced_indirect && s.kind == VariableStorage::Kind::Varnodes) out += " (ptr)";
  if (s.auto_param != VariableStorage::Auto::None) out += " (auto)";
  return out;
}

VarType VarType::stored(std::int64_t id) {
  VarType t;
  t.id = id;
  return t;
}

VarType VarType::undefined(int size) {
  if (size < 1) return stored(0);
  VarType t;
  t.kind = Kind::Undefined;
  t.size = size;
  return t;
}

VarType VarType::void_type() {
  VarType t;
  t.kind = Kind::Void;
  return t;
}

VarType VarType::pointer(VarType target, int size) {
  VarType t;
  t.kind = Kind::Pointer;
  t.size = size > 0 ? size : 0;
  t.target = std::make_shared<const VarType>(std::move(target));
  return t;
}

VarType VarType::pointer_to_nothing() {
  VarType t;
  t.kind = Kind::Pointer;
  return t;
}

VarType VarType::placeholder(std::string category, std::string name) {
  VarType t;
  t.kind = Kind::Placeholder;
  t.category = std::move(category);
  t.name = std::move(name);
  return t;
}

bool VarType::same(const VarType& o) const {
  if (kind != o.kind || id != o.id || size != o.size || category != o.category || name != o.name) return false;
  if (kind != Kind::Pointer) return true;
  if (!target || !o.target) return !target && !o.target;
  return target->same(*o.target);
}

namespace {

std::string type_name(const DataTypeManager& types, const VarType& t, bool display) {
  switch (t.kind) {
    case VarType::Kind::Stored: return display ? types.display_name(t.id) : types.name(t.id);
    case VarType::Kind::Undefined:
      return t.size > 8 ? "undefined1[" + std::to_string(t.size) + "]" : "undefined" + std::to_string(t.size);
    case VarType::Kind::Void: return "void";
    case VarType::Kind::Placeholder: return t.name;
    case VarType::Kind::Pointer: {
      // PointerDataType: "<target> *", with its bit size when one was given (never shown
      // in display names).
      const std::string bits = t.size > 0 && !display ? std::to_string(8 * t.size) : std::string();
      if (!t.target) return "pointer" + bits;
      return type_name(types, *t.target, display) + " *" + bits;
    }
  }
  return "?";
}

std::string type_category(const DataTypeManager& types, const VarType& t) {
  switch (t.kind) {
    case VarType::Kind::Stored: return types.type_category(t.id);
    case VarType::Kind::Placeholder: return t.category;
    case VarType::Kind::Pointer: return t.target ? type_category(types, *t.target) : "/";  // in its target's category
    default: return "/";
  }
}

}  // namespace

std::string var_type_path(const DataTypeManager& types, const VarType& t) {
  if (t.kind == VarType::Kind::Stored) return types.path(t.id);
  const std::string cat = type_category(types, t);
  return (cat == "/" ? "" : cat) + "/" + type_name(types, t, false);
}

std::string var_type_display(const DataTypeManager& types, const VarType& t) { return type_name(types, t, true); }

std::string var_type_name(const DataTypeManager& types, const VarType& t) { return type_name(types, t, false); }

void sort_locals(std::vector<Variable>& locals) {
  // VariableUtilities.compare.
  const auto stack_var = [](const Variable& v) { return v.storage.is_stack(); };
  const auto precedence = [](const Variable& v) {
    if (v.storage.kind == VariableStorage::Kind::Unassigned) return 2;
    return v.storage.kind == VariableStorage::Kind::Varnodes && !v.storage.varnodes.empty() ? 1 : 3;
  };
  std::ranges::stable_sort(locals, [&](const Variable& a, const Variable& b) {
    if (const int d = precedence(a) - precedence(b)) return d < 0;
    if (stack_var(a) && stack_var(b)) {
      const auto oa = static_cast<std::int32_t>(a.storage.varnodes[0].address.offset);
      const auto ob = static_cast<std::int32_t>(b.storage.varnodes[0].address.offset);
      if (oa != ob) return ob - oa < 0;
    }
    if (a.first_use != b.first_use) {
      if (a.first_use == 0) return true;
      if (b.first_use == 0) return false;
      return a.first_use < b.first_use;
    }
    if (!a.storage.varnodes.empty() && !b.storage.varnodes.empty()) {
      const Varnode& x = a.storage.varnodes[0];
      const Varnode& y = b.storage.varnodes[0];
      if (x.address != y.address) return x.address < y.address;
      return x.size < y.size;
    }
    return false;
  });
}

std::vector<Variable> FunctionManager::local_variables(const Function& f) const {
  if (f.thunked) return {};
  std::vector<Variable> locals = f.locals;
  sort_locals(locals);
  return locals;
}

namespace {

/// What index_types files for a function: the types its variables and return are under, and the
/// class its auto `this` is for. It only reads.
struct TypeUses {
  std::vector<std::int64_t> types;
  std::optional<std::string> this_class;
};

TypeUses type_uses(const Function& f, const SymbolTable& symbols, const DataTypeManager& types) {
  TypeUses out;
  const auto use = [&](std::int64_t type) {
    if (std::ranges::find(out.types, type) == out.types.end()) out.types.push_back(type);
  };
  // A variable's type as it was read, or as its symbol stores it (one read while its type was
  // gone has a made-up type, and the type may be back: an undo).
  const auto variable = [&](const Variable& v) {
    if (v.type.kind == VarType::Kind::Stored) use(v.type.id);
    if (const Symbol* s = v.symbol != 0 ? symbols.find(v.symbol) : nullptr; s != nullptr && s->data_type) use(*s->data_type);
  };
  for (const Variable& v : f.params) variable(v);
  for (const Variable& v : f.locals) variable(v);
  for (const Variable& v : f.auto_params) variable(v);
  // return_value(f).type where it's a stored one; a thunk's is its thunked function's.
  if (!f.thunked && (f.return_type == 0 || types.find(f.return_type) != nullptr)) use(f.return_type);
  if (f.symbol != nullptr && std::ranges::any_of(f.auto_params, [](const Variable& v) { return v.storage.auto_param == VariableStorage::Auto::This; })) {
    if (const Symbol* cls = symbols.find(symbols.parent_namespace(*f.symbol)); cls != nullptr && cls->type == symbols.class_type) {
      out.this_class = symbols.name(*cls);
    }
  }
  return out;
}

}  // namespace

Result<FunctionManager> FunctionManager::load(const Program& program, const SymbolTable& symbols, const DataTypeManager& types) {
  FunctionManager m;
  m.program_ = &program;
  m.symbols_ = &symbols;
  m.types_ = &types;
  const db::Database& d = program.db();
  // Work over every function is done in parts, one a CPU, each of this many functions or more.
  constexpr std::size_t kSmallest = 16384;
  const auto in_parts = [](std::size_t n, const auto& work) {
    const std::size_t parts = std::clamp<std::size_t>(n / kSmallest, 1, static_cast<std::size_t>(std::max(usable_cpus(), 1)));
    std::vector<std::future<void>> running;
    for (std::size_t p = 1; p < parts; ++p) {
      running.push_back(std::async(std::launch::async, [&work, n, p, parts] { work(n * p / parts, n * (p + 1) / parts); }));
    }
    work(0, n / parts);
    for (auto& r : running) r.get();
  };

  // The tables beside the functions' own, and theirs, each read on a thread of its own (the
  // database reads from many at once), each into its own part.
  const auto task = [](auto f) { return std::async(std::launch::async, std::move(f)); };
  // Bodies: the namespace address ranges of each function, by namespace in the order read.
  struct Range {
    std::int64_t id = 0;
    Address first, last;
  };
  std::vector<Range> ranges;
  auto bodies = task([&]() -> Result<void> {
    auto r = scan(d, "Range Map - SCOPE ADDRESSES", [&](const db::Record& rec) {
      const Address a = program.decode(rec.key.integer), b = program.decode(rec.values.at(0).integer);
      if (a.valid() && b.valid()) ranges.push_back({rec.values.at(1).integer, a, b});
    });
    std::ranges::stable_sort(ranges, {}, &Range::id);
    return r;
  });
  std::map<std::int64_t, std::vector<std::string>> tags;
  auto tagged = task([&]() -> Result<void> {
    std::map<std::int64_t, std::string> tag_names;
    auto all = program.function_tags();
    if (!all) return std::unexpected(all.error());
    for (const auto& t : *all) tag_names[t.id] = t.name;
    return scan(d, "Function Tag Map", [&](const db::Record& rec) {
      if (auto it = tag_names.find(rec.values.at(1).integer); it != tag_names.end()) tags[rec.values.at(0).integer].push_back(it->second);
    });
  });
  auto fixups = task([&]() -> Result<void> {
    auto props = program.property_values();
    if (!props) return std::unexpected(props.error());
    for (const auto& p : *props) {
      if (p.map == "CallFixup") m.fixups_[p.address] = p.text;
    }
    return {};
  });
  auto storages = task([&]() -> Result<void> {
    return scan(d, "Variable Storage", [&](const db::Record& rec) { m.storages_[rec.key.integer] = rec.values.at(1).bytes; });
  });
  auto variables = task([&]() -> Result<void> {
    for (const Symbol& s : symbols.all()) {
      if (s.type == symbols.parameter_type || s.type == symbols.local_type) m.variables_[s.parent].push_back(s.id);
    }
    return {};
  });
  // Function Data V3: return type, purge, return offset, local size, flags, convention,
  // return storage; keyed by the function's symbol id. Each made as it's read, in id order (the
  // table's), into the list; where each went kept, in that order.
  std::vector<std::list<Function>::iterator> by_id;
  auto functions = task([&]() -> Result<void> {
    return scan(d, "Function Data", [&](const db::Record& rec) {
      const Symbol* s = symbols.find(rec.key.integer);
      if (s == nullptr || s->type != symbols.function_type) return;
      Function f = m.make_function(rec, *s);
      if (!f.external && (!f.entry.valid() || program.block_at(f.entry) == nullptr)) return;
      by_id.push_back(m.functions_.insert(m.functions_.end(), std::move(f)));
    });
  });
  // Every task finishes before any error returns: they write into the manager.
  std::optional<Error> failed;
  for (auto* f : {&bodies, &tagged, &fixups, &storages, &variables, &functions}) {
    if (auto done = f->get(); !done && !failed) failed = done.error();
  }
  if (failed) return std::unexpected(*failed);

  // Their bodies, tags and call fixups, in parts. The functions are in id order, as the ranges and
  // tags are: those are walked beside them (looked for again should an id come out of order).
  const auto range_of = [&](std::int64_t id) { return std::ranges::lower_bound(ranges, id, {}, &Range::id); };
  in_parts(by_id.size(), [&](std::size_t from, std::size_t to) {
    if (from == to) return;
    auto range = range_of(by_id[from]->id);
    auto tag = tags.lower_bound(by_id[from]->id);
    for (std::size_t i = from; i < to; ++i) {
      Function& f = *by_id[i];
      if (i > from && f.id < by_id[i - 1]->id) {
        range = range_of(f.id);
        tag = tags.lower_bound(f.id);
      }
      while (range != ranges.end() && range->id < f.id) ++range;
      std::vector<std::pair<Address, Address>> body;
      for (; range != ranges.end() && range->id == f.id; ++range) body.emplace_back(range->first, range->last);
      if (!body.empty()) f.body = merged_body(std::move(body));
      while (tag != tags.end() && tag->first < f.id) ++tag;
      if (tag != tags.end() && tag->first == f.id) {
        f.tags = std::move(tag->second);
        std::ranges::sort(f.tags);
      }
      if (m.fixups_.empty()) continue;
      if (auto fx = m.fixups_.find(f.entry); fx != m.fixups_.end()) f.call_fixup = fx->second;
    }
  });

  // Memory functions by entry, then external ones: their places sorted, with what they're sorted
  // by beside them, and the functions moved to theirs in the list (not moved themselves: they're
  // big and far apart). Usually in order already for an analyzed program, not for an import.
  struct Place {
    bool external = false;
    Address entry;
    std::size_t index = 0;  // in by_id
  };
  std::vector<Place> order;
  order.reserve(by_id.size());
  for (std::size_t i = 0; i < by_id.size(); ++i) order.push_back({by_id[i]->external, by_id[i]->entry, i});
  const auto before = [](const Place& a, const Place& b) {
    if (a.external != b.external) return !a.external;
    return a.entry < b.entry;
  };
  if (!std::ranges::is_sorted(order, before)) {
    std::ranges::stable_sort(order, before);
    std::list<Function> read;
    read.splice(read.end(), m.functions_);
    for (const Place& p : order) m.functions_.splice(m.functions_.end(), read, by_id[p.index]);
  }
  order = {};

  // The indexes, each on a thread of its own, each filled in an order that puts most keys at the
  // end: by id as read, by entry and body in the list's order, the ranges by namespace sorted.
  const auto put = [](auto& map, const auto& key, auto value) {
    if (map.empty() || map.rbegin()->first < key) {
      map.emplace_hint(map.end(), key, std::move(value));
    } else {
      map.insert_or_assign(key, std::move(value));
    }
  };
  auto ids = task([&] {
    for (const auto& it : by_id) put(m.by_id_, it->symbol->id, it);
  });
  auto entries = task([&] {
    for (const Function& f : m.functions_) put(f.external ? m.external_entries_ : m.entries_, f.entry, &f);
  });
  auto scopes = task([&] {
    for (const Range& r : ranges) {
      const auto at = m.scope_ranges_.empty() || m.scope_ranges_.rbegin()->first < r.id
                          ? m.scope_ranges_.emplace_hint(m.scope_ranges_.end(), r.id, std::vector<std::pair<Address, Address>>{})
                          : std::prev(m.scope_ranges_.end());
      at->second.emplace_back(r.first, r.last);
    }
  });
  for (const Function& f : m.functions_) {
    if (f.external) continue;
    for (const auto& [first, last] : f.body) put(m.bodies_, first, Body{first, last, &f});
  }
  auto conventions = CallingConventions::load(program, types);
  ids.get();
  entries.get();
  scopes.get();
  by_id = {};
  ranges = {};
  if (!conventions) return std::unexpected(conventions.error());
  m.conventions_ = std::make_unique<CallingConventions>(std::move(*conventions));

  // The variables, in parts: taking them writes only the function. Those whose convention has an
  // auto `this` are taken here after, in order (they look for their class's structure through
  // caches the types make on first use).
  std::vector<Function*> all;
  all.reserve(m.functions_.size());
  for (Function& f : m.functions_) all.push_back(&f);
  std::vector<char> here(all.size());
  in_parts(all.size(), [&](std::size_t from, std::size_t to) {
    for (std::size_t i = from; i < to; ++i) {
      const PrototypeModel* model = m.convention(*all[i]);
      if (model != nullptr && model->has_this()) {
        here[i] = 1;
      } else {
        m.take_variables(*all[i]);
      }
    }
  });
  for (std::size_t i = 0; i < all.size(); ++i) {
    if (here[i] != 0) m.take_variables(*all[i]);
  }
  // Their types indexed, as index_types does one: what each uses worked out in parts, then filed,
  // the two ways on threads of their own.
  std::vector<TypeUses> uses(all.size());
  in_parts(all.size(), [&](std::size_t from, std::size_t to) {
    for (std::size_t i = from; i < to; ++i) uses[i] = type_uses(*all[i], symbols, types);
  });
  auto users = task([&] {
    for (std::size_t i = 0; i < all.size(); ++i) {
      for (const std::int64_t type : uses[i].types) m.type_users_[type].insert(all[i]->id);
    }
  });
  auto used = task([&] {
    for (std::size_t i = 0; i < all.size(); ++i) {
      if (!uses[i].types.empty()) m.types_used_.emplace(all[i]->id, uses[i].types);
    }
  });
  for (std::size_t i = 0; i < all.size(); ++i) {
    if (all[i]->thunked) m.thunks_.insert(all[i]->id);
    if (uses[i].this_class) {
      m.this_by_class_[*uses[i].this_class].insert(all[i]->id);
      m.class_of_this_[all[i]->id] = std::move(*uses[i].this_class);
    }
  }
  users.get();
  used.get();
  return m;
}

Function FunctionManager::make_function(const db::Record& rec, const Symbol& s) const {
  Function f;
  f.id = rec.key.integer;
  f.return_type = rec.values.at(0).integer;
  f.purge = static_cast<int>(rec.values.at(1).integer);
  f.return_offset = static_cast<int>(rec.values.at(2).integer);
  f.local_size = static_cast<int>(rec.values.at(3).integer);
  f.flags = static_cast<int>(rec.values.at(4).integer) & 0xff;
  f.convention = static_cast<int>(rec.values.at(5).integer) & 0xff;
  if (!rec.values.at(6).null) f.return_storage = rec.values[6].bytes;
  f.symbol = &s;
  f.entry = s.address;
  f.external = symbols_->external(s);
  f.thunked = symbols_->thunked(s.id);
  return f;
}

void FunctionManager::read_variables(Function& f) {
  take_variables(f);
  index_types(f);
}

void FunctionManager::take_variables(Function& f) const {
  const SymbolTable& symbols = *symbols_;
  const AddressFactory& factory = program_->addresses();
  const DataTypeManager& types = *types_;
  f.params.clear();
  f.locals.clear();
  f.auto_params.clear();
  if (auto list = variables_.find(f.id); list != variables_.end()) {
    for (const std::int64_t id : list->second) {
      const Symbol* v = symbols.find(id);
      if (v == nullptr) continue;
      Variable var;
      var.symbol = v->id;
      var.source = v->source;
      const bool param = v->type == symbols.parameter_type;
      // VariableSymbolDB.getVariableStorage: a VARIABLE address names a storage record.
      if (v->address.valid() && v->address.space == factory.variable_space()) {
        auto st = storages_.find(static_cast<std::int64_t>(v->address.offset));
        if (st != storages_.end()) {
          var.storage = parse_storage(st->second, factory);
        } else {
          var.storage.kind = param ? VariableStorage::Kind::Unassigned : VariableStorage::Kind::Bad;
        }
      } else {
        var.storage.kind = VariableStorage::Kind::Bad;
      }
      if (var.storage.kind == VariableStorage::Kind::Bad) continue;  // FunctionVariables drops bad variables
      // getDataType: the stored type, else one made up from the storage.
      if (v->data_type && (*v->data_type == 0 || types.find(*v->data_type) != nullptr)) {
        var.type = VarType::stored(*v->data_type);
      } else if (var.storage.kind == VariableStorage::Kind::Void) {
        var.type = VarType::void_type();
      } else if (var.storage.kind == VariableStorage::Kind::Varnodes) {
        var.type = VarType::undefined(var.storage.size());
      }
      const int offset = v->variable_offset.value_or(0);
      if (param) {
        var.ordinal = offset;
        f.params.push_back(std::move(var));
      } else {
        var.first_use = offset;
        f.locals.push_back(std::move(var));
      }
    }
  }
  std::ranges::stable_sort(f.params, {}, &Variable::ordinal);
  // Names, which depend on storage and ordinals (VariableSymbolDB.doGetName).
  for (std::size_t i = 0; i < f.params.size(); ++i) {
    Variable& p = f.params[i];
    p.ordinal = static_cast<int>(i);  // FunctionVariables.renumberParameterOrdinals
    const Symbol* sym = symbols.find(p.symbol);
    p.name = p.source == symbols.default_source || is_default_parameter_name(sym->stored_name)
                 ? "param_" + std::to_string(p.ordinal + 1)
                 : sym->stored_name;
  }
  for (Variable& l : f.locals) {
    const Symbol* sym = symbols.find(l.symbol);
    l.name = l.source != symbols.default_source ? sym->stored_name : default_local_name(*program_, l.storage, l.first_use);
  }
  f.dynamic_return.reset();
  if (!f.thunked && !f.custom_storage()) assign_dynamic_storage(f);
}

void FunctionManager::index(const Function& f) {
  (f.external ? external_entries_ : entries_).insert_or_assign(f.entry, &f);
  index_body(f);
}

void FunctionManager::unindex(const Function& f) {
  auto& entries = f.external ? external_entries_ : entries_;
  if (const auto it = entries.find(f.entry); it != entries.end() && it->second == &f) entries.erase(it);
  unindex_body(f);
}

void FunctionManager::index_body(const Function& f) {
  if (f.external) return;
  for (const auto& [first, last] : f.body) bodies_.insert_or_assign(first, Body{first, last, &f});
}

void FunctionManager::unindex_body(const Function& f) {
  if (f.external) return;
  for (const auto& [first, last] : f.body) {
    if (const auto it = bodies_.find(first); it != bodies_.end() && it->second.function == &f) bodies_.erase(it);
  }
}

const Function* FunctionManager::containing(Address a) const {
  auto it = bodies_.upper_bound(a);
  if (it == bodies_.begin()) return nullptr;
  const Body& body = std::prev(it)->second;
  return body.first.space == a.space && a.offset <= body.last.offset ? body.function : nullptr;
}

Result<void> FunctionManager::apply(const db::Changes& changes) {
  const SymbolTable& symbols = *symbols_;
  std::set<std::int64_t> touched, bodies, tagged, came_or_went, named;
  bool retag_all = false;
  const auto drop = [&](std::map<std::int64_t, std::list<Function>::iterator>::iterator found) {
    unindex(*found->second);
    unindex_types(found->first);
    came_or_went.insert(found->first);
    functions_.erase(found->second);
    by_id_.erase(found);
  };
  // A function as its record has it, with the symbol it has now: one that's there stays where it is.
  const auto take = [&](const db::Record& record, const Symbol& symbol) {
    const std::int64_t id = record.key.integer;
    Function fresh = make_function(record, symbol);
    touched.insert(id);
    if (const auto found = by_id_.find(id); found != by_id_.end()) {
      Function& f = *found->second;
      fresh.body = std::move(f.body);
      fresh.tags = std::move(f.tags);
      fresh.call_fixup = std::move(f.call_fixup);
      f = std::move(fresh);
      return;
    }
    if (const auto fixup = fixups_.find(fresh.entry); fixup != fixups_.end()) fresh.call_fixup = fixup->second;
    // Memory functions by entry, then external ones.
    const auto& list = fresh.external ? external_entries_ : entries_;
    auto next = list.upper_bound(fresh.entry);
    auto place = functions_.end();
    if (next != list.end()) {
      place = by_id_.at(next->second->id);
    } else if (!fresh.external && !external_entries_.empty()) {
      place = by_id_.at(external_entries_.begin()->second->id);
    }
    const auto added = functions_.insert(place, std::move(fresh));
    by_id_[id] = added;
    index(*added);
    came_or_went.insert(id);
    bodies.insert(id);
  };
  const auto is_variable = [&](const db::Record& r) {
    const int type = static_cast<int>(r.values.at(3).integer);
    return type == symbols.parameter_type || type == symbols.local_type;
  };
  for (const db::RecordChange& change : changes.records) {
    if (change.table == "Variable Storage") {
      if (change.after) {
        storages_[change.key.integer] = change.after->values.at(1).bytes;
      } else {
        storages_.erase(change.key.integer);
      }
    } else if (change.table == "Symbols") {
      const std::int64_t id = change.key.integer;
      if (change.before && is_variable(*change.before)) {
        const std::int64_t parent = change.before->values.at(2).integer;
        std::erase(variables_[parent], id);
        touched.insert(parent);
      }
      if (change.after && is_variable(*change.after)) {
        const std::int64_t parent = change.after->values.at(2).integer;
        std::vector<std::int64_t>& list = variables_[parent];
        list.insert(std::ranges::lower_bound(list, id), id);
        touched.insert(parent);
      }
      for (const auto* record : {&change.before, &change.after}) {
        if (*record && (**record).values.at(3).integer == symbols.function_type) named.insert(id);
      }
      // A function moved to another namespace: its auto `this` is typed for the class it's in now
      // (FunctionDB's parameters are worked out again).
      if (change.before && change.after && by_id_.contains(id) && change.before->values.at(2).integer != change.after->values.at(2).integer) {
        touched.insert(id);
      }
    } else if (change.table == "Function Data") {
      const auto found = by_id_.find(change.key.integer);
      if (const Symbol* symbol = symbols.find(change.key.integer); change.after && symbol != nullptr) {
        take(*change.after, *symbol);
      } else if (!change.after && found != by_id_.end()) {
        drop(found);
      }
    } else if (change.table == "Thunk Functions") {
      if (const auto found = by_id_.find(change.key.integer); found != by_id_.end()) {
        found->second->thunked = symbols.thunked(change.key.integer);
        touched.insert(change.key.integer);
      }
    } else if (change.table == "Range Map - SCOPE ADDRESSES") {
      if (change.before) {
        const std::int64_t id = change.before->values.at(1).integer;
        const Address first = program_->decode(change.before->key.integer);
        auto ranges = scope_ranges_.find(id);
        if (ranges != scope_ranges_.end()) {
          std::erase_if(ranges->second, [&](const auto& range) { return range.first == first; });
          if (ranges->second.empty()) scope_ranges_.erase(ranges);
        }
        bodies.insert(id);
      }
      if (change.after) {
        const std::int64_t id = change.after->values.at(1).integer;
        const Address a = program_->decode(change.after->key.integer), b = program_->decode(change.after->values.at(0).integer);
        if (a.valid() && b.valid()) scope_ranges_[id].emplace_back(a, b);
        bodies.insert(id);
      }
    } else if (change.table == "Function Tag Map") {
      for (const auto* record : {&change.before, &change.after}) {
        if (*record) tagged.insert((**record).values.at(0).integer);
      }
    } else if (change.table == "Function Tags") {
      retag_all = true;  // a tag renamed: every function that has it
    } else if (change.table == "Property Map - CallFixup") {
      const Address a = program_->decode(change.key.integer);
      std::optional<std::string> text;
      if (change.after) {
        text = change.after->values.at(0).bytes;
        fixups_[a] = *text;
      } else {
        fixups_.erase(a);
      }
      // An external function's too: Call-Fixup Installer puts them on those it names.
      const auto& list = a.space != nullptr && a.space->type == SpaceType::External ? external_entries_ : entries_;
      if (const auto at = list.find(a); at != list.end()) by_id_.at(at->second->id)->call_fixup = std::move(text);
    } else if (change.table == "Calling Conventions" || (change.table == "Property Table" && is_prototype_extension(change.key.bytes))) {
      auto conventions = CallingConventions::load(*program_, *types_);
      if (!conventions) return std::unexpected(conventions.error());
      *conventions_ = std::move(*conventions);
    }
  }
  // A function is one by its symbol, as a load finds them: gone without it, and back with it. The
  // symbol may be another object by now.
  for (const std::int64_t id : named) {
    const Symbol* symbol = symbols.find(id);
    const bool function = symbol != nullptr && symbol->type == symbols.function_type;
    const auto found = by_id_.find(id);
    if (found != by_id_.end()) {
      if (function) {
        found->second->symbol = symbol;
      } else {
        drop(found);
      }
    } else if (const db::TableInfo* table = function ? program_->db().find_table("Function Data") : nullptr) {
      db::Value key;
      key.kind = db::FieldKind::Long;
      key.integer = id;
      auto record = program_->db().get(*table, key);
      if (!record) return std::unexpected(record.error());
      if (*record) take(**record, *symbol);
    }
  }
  // What a function comes or goes can change which of the others are thunks.
  for (const std::int64_t id : came_or_went) {
    const std::vector<std::int64_t>* thunks = symbols.thunks_to(id);
    if (thunks == nullptr) continue;
    for (const std::int64_t thunk : *thunks) {
      const auto found = by_id_.find(thunk);
      if (found == by_id_.end()) continue;
      found->second->thunked = symbols.thunked(thunk);
      touched.insert(thunk);
    }
  }
  const db::Database& d = program_->db();
  for (const std::int64_t id : bodies) {
    const auto found = by_id_.find(id);
    if (found == by_id_.end()) continue;
    Function& f = *found->second;
    unindex_body(f);
    const auto ranges = scope_ranges_.find(id);
    f.body = ranges != scope_ranges_.end() ? merged_body(ranges->second) : std::vector<std::pair<Address, Address>>{};
    index_body(f);
  }
  if (retag_all) {
    if (auto r = scan(program_->db(), "Function Tag Map", [&](const db::Record& rec) { tagged.insert(rec.values.at(0).integer); }); !r) return std::unexpected(r.error());
  }
  if (!tagged.empty()) {
    auto all = program_->function_tags();
    if (!all) return std::unexpected(all.error());
    std::map<std::int64_t, std::string> names;
    for (const auto& t : *all) names[t.id] = t.name;
    std::map<std::int64_t, std::vector<std::string>> tags;
    auto r = scan(d, "Function Tag Map", [&](const db::Record& rec) {
      if (auto it = names.find(rec.values.at(1).integer); it != names.end()) tags[rec.values.at(0).integer].push_back(it->second);
    });
    if (!r) return std::unexpected(r.error());
    for (const std::int64_t id : tagged) {
      if (const auto found = by_id_.find(id); found != by_id_.end()) {
        found->second->tags = tags[id];
        std::ranges::sort(found->second->tags);
      }
    }
  }
  for (const std::int64_t id : touched) {
    if (const auto found = by_id_.find(id); found != by_id_.end()) read_variables(*found->second);
  }
  return {};
}

void FunctionManager::types_changed(const std::set<std::int64_t>* affected, const std::set<std::string>* composites_named) {
  if (affected == nullptr) {
    for (Function& f : functions_) read_variables(f);
    return;
  }
  // The functions whose variables or return are of a type it reaches (index_types), and those of
  // a class whose structure was made, gone, renamed or moved: a class's `this` is found by name
  // (getAutoDataType's findOrCreateClassStruct, worked out each time in Java).
  std::set<std::int64_t> todo;
  for (const std::int64_t type : *affected) {
    if (const auto it = type_users_.find(type); it != type_users_.end()) todo.insert(it->second.begin(), it->second.end());
  }
  if (composites_named != nullptr) {
    for (const std::string& name : *composites_named) {
      if (const auto it = this_by_class_.find(name); it != this_by_class_.end()) todo.insert(it->second.begin(), it->second.end());
    }
  }
  // A thunk's return is its thunked function's, as it is now: one of the types some function uses
  // (a function's return is indexed), so none can be affected when no function uses any of them.
  const bool any_used = std::ranges::any_of(*affected, [&](std::int64_t type) { return type_users_.contains(type); });
  for (const std::int64_t id : thunks_) {
    if (!any_used) break;
    const auto it = by_id_.find(id);
    if (it == by_id_.end()) continue;
    const VarType ret = return_value(*it->second).type;
    if (ret.kind == VarType::Kind::Stored && affected->contains(ret.id)) todo.insert(id);
  }
  for (const std::int64_t id : todo) {
    if (const auto it = by_id_.find(id); it != by_id_.end()) read_variables(*it->second);
  }
}

void FunctionManager::index_types(const Function& f) {
  unindex_types(f.id);
  TypeUses uses = type_uses(f, *symbols_, *types_);
  for (const std::int64_t type : uses.types) type_users_[type].insert(f.id);
  if (!uses.types.empty()) types_used_[f.id] = std::move(uses.types);
  if (f.thunked) thunks_.insert(f.id);
  if (uses.this_class) {
    this_by_class_[*uses.this_class].insert(f.id);
    class_of_this_[f.id] = std::move(*uses.this_class);
  }
}

void FunctionManager::unindex_types(std::int64_t id) {
  if (const auto it = types_used_.find(id); it != types_used_.end()) {
    for (const std::int64_t type : it->second) {
      const auto users = type_users_.find(type);
      if (users == type_users_.end()) continue;
      users->second.erase(id);
      if (users->second.empty()) type_users_.erase(users);
    }
    types_used_.erase(it);
  }
  if (const auto it = class_of_this_.find(id); it != class_of_this_.end()) {
    if (const auto users = this_by_class_.find(it->second); users != this_by_class_.end()) {
      users->second.erase(id);
      if (users->second.empty()) this_by_class_.erase(users);
    }
    class_of_this_.erase(it);
  }
  thunks_.erase(id);
}

void FunctionManager::class_root_changed() {
  // The Preferred Root Namespace Category changed: every class's `this` is looked for again.
  for (Function& f : functions_) {
    if (std::ranges::any_of(f.auto_params, [](const Variable& v) { return v.storage.auto_param == VariableStorage::Auto::This; })) read_variables(f);
  }
}

FunctionManager::FunctionManager() = default;
FunctionManager::~FunctionManager() = default;
FunctionManager::FunctionManager(FunctionManager&&) noexcept = default;
FunctionManager& FunctionManager::operator=(FunctionManager&&) noexcept = default;

const PrototypeModel* FunctionManager::known_convention(const Function& f) const {
  const std::string name = convention_name(f);
  if (name == "unknown") return nullptr;
  if (name == "default") return default_convention();
  return conventions_->find(name);
}

const PrototypeModel* FunctionManager::default_convention() const { return conventions_->default_model(); }

int FunctionManager::default_extrapop() const { return conventions_->default_model()->extrapop(); }

const PrototypeModel* FunctionManager::match_convention(const std::string& name) const {
  const PrototypeModel* m = conventions_->find(name);
  return m != nullptr ? m : conventions_->default_model();
}

const PrototypeModel* FunctionManager::convention(const Function& f) const {
  // FunctionDB.getCallingConvention, falling back to the default model as the variable and
  // frame code do.
  return match_convention(convention_name(f));
}

void FunctionManager::assign_dynamic_storage(Function& f) const {
  const PrototypeModel* model = convention(f);
  const Variable ret = return_value(f);
  f.dynamic_return = VariableStorage{};
  if (ret.type.is_void() || (ret.type.kind == VarType::Kind::Stored && is_void_type(*types_, ret.type.id))) {
    f.dynamic_return->kind = VariableStorage::Kind::Void;
  }
  for (Variable& p : f.params) p.storage = VariableStorage{};
  if (model == nullptr) return;
  std::vector<VarType> types{ret.type};
  for (const Variable& p : f.params) types.push_back(p.type);
  const std::vector<VariableStorage> storage = model->storage_locations(types, f.varargs());
  if (storage.empty()) return;
  f.dynamic_return = storage.front();
  std::size_t param = 0;
  for (std::size_t i = 1; i < storage.size(); ++i) {
    if (storage[i].auto_param != VariableStorage::Auto::None) {
      Variable a;
      a.name = storage[i].auto_param == VariableStorage::Auto::This ? "this" : "__return_storage_ptr__";
      a.type = auto_type(f, ret.type, storage[i]);
      a.storage = storage[i];
      a.ordinal = static_cast<int>(f.auto_params.size());
      a.source = symbols_->analysis_source;
      f.auto_params.push_back(std::move(a));
    } else if (param < f.params.size()) {
      f.params[param++].storage = storage[i];
    }
  }
  // renumberParameterOrdinals: parameters come after the auto-parameters (their default
  // names keep counting from param_1).
  for (std::size_t i = 0; i < f.params.size(); ++i) f.params[i].ordinal = static_cast<int>(f.auto_params.size() + i);
}

namespace {

/// VariableUtilities.getPointer: a default-size pointer unless the storage says otherwise.
VarType pointer_for(const DataTypeManager& types, VarType target, int size) {
  return VarType::pointer(std::move(target), size == types.organization().pointer_size ? 0 : size);
}

/// CategoryPath.escapeString.
std::string escape_category(std::string_view name) {
  std::string out;
  for (char c : name) {
    if (c == '/') out += '\\';
    out += c;
  }
  return out;
}

}  // namespace

bool is_void_type(const DataTypeManager& types, std::int64_t id) {
  const DataTypeRecord* r = types.find(types.typedef_base(id));
  return r != nullptr && r->kind == TypeKind::Builtin && r->builtin != nullptr &&
         r->builtin->class_name == "ghidra.program.model.data.VoidDataType";
}

std::optional<std::string> preferred_root_category(const Program& program) {
  return preferred_root_category_of(program.option("Program Information", "Preferred Root Namespace Category").value_or(""));
}

std::optional<std::string> preferred_root_category_of(std::string r) {
  const auto space = [](char c) { return static_cast<unsigned char>(c) <= ' '; };  // String.trim
  while (!r.empty() && space(r.front())) r.erase(r.begin());
  while (!r.empty() && space(r.back())) r.pop_back();
  // new CategoryPath(path): from the root, not ending in an unescaped delimiter; "/" is the root.
  if (r.empty() || r.front() != '/') return std::nullopt;
  if (r == "/") return std::string();
  if (r.ends_with('/') && !r.ends_with("\\/")) return std::nullopt;
  return r;
}

std::optional<VarType> FunctionManager::class_struct(const Function& f) const {
  const Symbol* cls = symbols_->find(symbols_->parent_namespace(*f.symbol));
  if (cls == nullptr || cls->type != symbols_->class_type) return std::nullopt;
  const std::string name = symbols_->name(*cls);
  // The namespaces above the class, outermost first; library names are left out of paths,
  // and a library ends the category (DataTypeUtilities.getDataTypeCategoryPath).
  std::vector<const Symbol*> chain;
  for (const Symbol* ns = symbols_->find(cls->parent); ns != nullptr && chain.size() < 64; ns = symbols_->find(ns->parent)) {
    chain.push_back(ns);
  }
  std::ranges::reverse(chain);
  std::string parent_path;  // getRelativeCategoryPaths
  for (const Symbol* ns : chain) {
    if (ns->type != symbols_->library_type) parent_path += "/" + escape_category(symbols_->name(*ns));
  }
  const std::string class_path = parent_path + "/" + escape_category(name);

  // findPreferredDataType: below the program's Preferred Root Namespace Category first, the
  // parent's path then the class's; a placeholder goes below it too.
  const std::optional<std::string> root = program_ != nullptr ? preferred_root_category(*program_) : std::nullopt;
  if (root) {
    // getPathList(true): the namespaces below the innermost library.
    std::string below;
    for (const Symbol* ns : chain) below = ns->type == symbols_->library_type ? std::string() : below + "/" + escape_category(symbols_->name(*ns));
    const std::string own = below + "/" + escape_category(name);
    for (const std::string& path : {*root + below + "/" + escape_category(name), *root + own + "/" + escape_category(name)}) {
      const DataTypeRecord* t = types_->listed_named(path);
      if (t != nullptr && t->kind == TypeKind::Composite && !t->is_union) return VarType::stored(t->id);
    }
  }

  // DataTypeUtilities.findExistingClassStruct: structures of that name (conflicts too),
  // shortest category first, preferring one in the parent's category, then the class's.
  std::vector<std::pair<std::string, const DataTypeRecord*>> found;
  for (const DataTypeRecord* t : types_->structures_named(name)) found.emplace_back(types_->category_path(t->category), t);
  std::ranges::stable_sort(found, [](const auto& a, const auto& b) {
    if (a.first.size() != b.first.size()) return a.first.size() < b.first.size();
    return a.first < b.first;
  });
  const DataTypeRecord* secondary = nullptr;
  for (const auto& [cat, t] : found) {
    if (cat.ends_with(parent_path)) return VarType::stored(t->id);
    if (secondary == nullptr && cat.ends_with(class_path)) secondary = t;
  }
  if (secondary != nullptr) return VarType::stored(secondary->id);

  // createPlaceholderClassStruct: an empty structure in the parent's category, or the
  // class's when that name is taken there; none when both are.
  const auto category = [&](bool with_class) {
    std::string c = root.value_or("");
    for (const Symbol* ns : chain) {
      if (ns->type == symbols_->library_type) break;
      c += "/" + escape_category(symbols_->name(*ns));
    }
    if (with_class && !std::ranges::any_of(chain, [&](const Symbol* ns) { return ns->type == symbols_->library_type; })) {
      c += "/" + escape_category(name);
    }
    return c.empty() ? std::string("/") : c;
  };
  const auto taken = [&](const std::string& cat) {
    return std::ranges::any_of(types_->listed(), [&](const DataTypeRecord* t) {
      return t->name == name && types_->category_path(t->category) == cat;
    });
  };
  std::string cat = category(false);
  if (taken(cat)) {
    cat = category(true);
    if (taken(cat)) return std::nullopt;
  }
  return VarType::placeholder(cat, name);
}

VarType FunctionManager::auto_type(const Function& f, const VarType& return_formal, const VariableStorage& s) const {
  if (s.auto_param == VariableStorage::Auto::This) {
    return pointer_for(*types_, class_struct(f).value_or(VarType::void_type()), s.size());
  }
  if (s.auto_param == VariableStorage::Auto::ReturnStoragePtr) return pointer_for(*types_, return_formal, s.size());
  return VarType::undefined(s.size());
}

std::vector<Variable> FunctionManager::parameters(const Function& f) const {
  const Function& g = resolved(f);
  std::vector<Variable> out = g.auto_params;
  // FunctionDB.adjustThunkThisParameter: a thunk outside the global namespace types `this`
  // for its own class.
  if (&g != &f && symbols_->parent_namespace(*f.symbol) != 0) {
    for (Variable& a : out) {
      if (a.storage.auto_param == VariableStorage::Auto::This) a.type = auto_type(f, VarType{}, a.storage);
    }
  }
  out.insert(out.end(), g.params.begin(), g.params.end());
  return out;
}

VarType FunctionManager::data_type(const Variable& v, bool is_return) const {
  if (is_return && v.storage.kind == VariableStorage::Kind::Void && v.storage.forced_indirect) return VarType::void_type();
  if (!v.storage.forced_indirect) return v.type;
  return pointer_for(*types_, v.type, v.storage.size());
}

FunctionManager::Frame FunctionManager::frame(const Function& f) const {
  // FunctionStackFrame: the thunked function's frame, over the variables with stack
  // storage, ordered by their last varnode's offset.
  const Function& g = resolved(f);
  Frame fr;
  fr.return_offset = g.return_offset;
  const PrototypeModel* model = convention(g);
  std::optional<int> base;
  if (model != nullptr) {
    const auto off = model->stack_parameter_offset();
    base = off ? static_cast<int>(*off) : model->stackshift();
  }
  fr.param_offset = base.value_or(128 * 1024);  // StackFrame.UNKNOWN_PARAM_OFFSET
  const int base_offset = base.value_or(0);
  struct Entry {
    int offset, size;
    bool param;
  };
  std::vector<Entry> vars;
  const auto add = [&](const Variable& v, bool param) {
    const VariableStorage& s = v.storage;
    if (s.kind != VariableStorage::Kind::Varnodes || s.varnodes.empty()) return;
    const bool stack = s.varnodes.front().address.space->is_stack() || (s.varnodes.size() > 1 && s.varnodes.back().address.space->is_stack());
    if (!stack) return;
    const Varnode& last = s.varnodes.back();
    vars.push_back({static_cast<int>(static_cast<std::int64_t>(last.address.offset)), last.size, param});
  };
  for (const Variable& v : g.auto_params) add(v, true);
  for (const Variable& v : g.params) add(v, true);
  for (const Variable& v : g.locals) add(v, false);
  std::ranges::stable_sort(vars, {}, &Entry::offset);
  if (program_->stack_grows_negative()) {
    fr.local_size = base_offset;
    if (!vars.empty() && !vars.front().param) fr.local_size = base_offset - std::min(vars.front().offset, 0);
    if (!vars.empty() && vars.back().param) fr.size = vars.back().offset - base_offset + vars.back().size;
  } else {
    fr.local_size = -base_offset;
    if (!vars.empty() && !vars.back().param) fr.local_size = std::max(vars.back().offset, 0) - base_offset + vars.back().size;
    if (!vars.empty() && vars.front().param) fr.size = base_offset - vars.front().offset;
  }
  fr.size += fr.local_size;  // getFrameSize: parameter size plus local size
  return fr;
}

std::pair<const Function*, const Function*> FunctionManager::neighbors(const Function& function) const {
  const auto it = by_id_.find(function.symbol->id);
  if (it == by_id_.end()) return {};
  const auto after = std::next(it->second);
  return {it->second == functions_.begin() ? nullptr : &*std::prev(it->second), after == functions_.end() ? nullptr : &*after};
}

const Function* FunctionManager::find(std::int64_t id) const {
  auto it = by_id_.find(id);
  return it == by_id_.end() ? nullptr : &*it->second;
}

const Function& FunctionManager::resolved(const Function& f) const {
  const Function* cur = &f;
  for (int depth = 0; cur->thunked && depth < 64; ++depth) {
    const Function* next = find(*cur->thunked);
    if (next == nullptr) break;
    cur = next;
  }
  return *cur;
}

std::string FunctionManager::convention_name(const Function& f) const {
  return types_->calling_convention_name(resolved(f).convention);
}

std::string FunctionManager::default_convention_name() const {
  const PrototypeModel* m = conventions_ ? conventions_->find("default") : nullptr;
  return m != nullptr ? m->name() : std::string("unknown");
}

Variable FunctionManager::return_value(const Function& f) const {
  const Function& g = resolved(f);
  Variable v;
  v.ordinal = -1;
  if (g.custom_storage()) {
    v.storage = g.return_storage ? parse_storage(*g.return_storage, program_->addresses()) : VariableStorage{};
  } else if (g.dynamic_return) {
    v.storage = *g.dynamic_return;
  }
  // FunctionDB.getReturnDataType: the stored type, else undefined (or, with custom storage,
  // one made up from the return storage).
  if (g.return_type == 0 || types_->find(g.return_type) != nullptr) {
    v.type = VarType::stored(g.return_type);
  } else if (g.custom_storage() && v.storage.kind == VariableStorage::Kind::Void) {
    v.type = VarType::void_type();
  } else if (g.custom_storage() && v.storage.kind == VariableStorage::Kind::Varnodes) {
    v.type = VarType::undefined(v.storage.size());
  }
  return v;
}

}  // namespace geryon::program
