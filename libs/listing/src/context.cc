#include "context.hh"

#include <algorithm>
#include <cstring>

#include "geryon/program/provenance_records.hh"

namespace geryon::listing {

using program::Address;

std::vector<std::string> split_lines(const std::string& s) {
  std::vector<std::string> out;
  if (s.empty()) return out;
  std::size_t start = 0;
  for (std::size_t i = 0; i <= s.size(); ++i) {
    if (i == s.size() || s[i] == '\n') {
      out.push_back(s.substr(start, i - start));
      start = i + 1;
    }
  }
  return out;
}

const program::MemoryBlock* Context::block_at(Address a) const {
  auto it = std::ranges::upper_bound(blocks, a, {}, [](const program::MemoryBlock* b) { return b->start; });
  if (it == blocks.begin()) return nullptr;
  const program::MemoryBlock* b = *std::prev(it);
  if (b->start.space != a.space || a.offset - b->start.offset >= b->length) return nullptr;
  return b;
}

const program::MemoryBlock* Context::block_after(Address a) const {
  auto it = std::ranges::upper_bound(blocks, a, {}, [](const program::MemoryBlock* b) { return b->start; });
  return it == blocks.end() ? nullptr : *it;
}

const CodeUnit* Context::defined_containing(Address a) const { return code->containing(a); }

const std::map<Address, std::vector<XRef>>& Context::refs_to() const {
  // What lists a popular address is read when it's wanted, not with every reference added to it.
  // That can be from each of the decompiler's threads, which are held here until it's done.
  if (!refs_to_dirty.load(std::memory_order_acquire)) return refs_to_;
  const std::scoped_lock lock(refs_to_mutex);
  for (const Address& to : refs_to_stale) index_references_to(to);
  refs_to_stale.clear();
  refs_to_dirty.store(false, std::memory_order_release);
  return refs_to_;
}

std::optional<CodeUnit> Context::unit_at(Address a) const {
  if (const CodeUnit* u = defined_containing(a)) {
    if (u->address == a) return *u;
    return std::nullopt;
  }
  if (block_at(a) == nullptr) return std::nullopt;
  CodeUnit u;
  u.address = a;
  return u;
}

std::optional<CodeUnit> Context::unit_containing(Address a) const {
  if (const CodeUnit* u = defined_containing(a)) return *u;
  if (block_at(a) == nullptr) return std::nullopt;
  CodeUnit u;
  u.address = a;
  return u;
}

std::optional<CodeUnit> Context::unit_before(Address a) const {
  const program::MemoryBlock* b = block_at(a);
  if (b != nullptr && a.offset > b->start.offset) return unit_containing(Address{a.space, a.offset - 1});
  // The last code unit of the block before.
  auto it = std::ranges::lower_bound(blocks, b != nullptr ? b->start : a, {}, [](const program::MemoryBlock* x) { return x->start; });
  if (it == blocks.begin()) return std::nullopt;
  --it;
  return unit_containing((*it)->end());
}

std::vector<std::uint8_t> Context::bytes(Address a, int n) const {
  // As Memory reads: through contiguous blocks, stopping at uninitialized memory or a gap.
  std::vector<std::uint8_t> out;
  while (n > 0) {
    const program::MemoryBlock* b = block_at(a);
    if (b == nullptr || (!b->initialized() && !b->mapped())) break;
    const std::uint64_t off = a.offset - b->start.offset;
    const auto len = static_cast<std::size_t>(std::min<std::uint64_t>(static_cast<std::uint64_t>(n), b->length - off));
    std::vector<std::byte> buf(len);
    if (!program->read_block(*b, off, buf)) break;
    for (std::byte x : buf) out.push_back(static_cast<std::uint8_t>(x));
    n -= static_cast<int>(len);
    if (b->end().offset == a.space->max_offset()) break;
    a = Address{a.space, b->end().offset + 1};
  }
  return out;
}

const program::Function* Context::function_at_address(Address a) const {
  const auto& entries = functions->entries();
  auto it = entries.find(a);
  return it == entries.end() ? nullptr : it->second;
}

const program::Function* Context::function_containing(Address a) const { return functions->containing(a); }

std::vector<DataComponent> Context::components(Address a, std::int64_t type, int length, const std::vector<int>& path) const {
  DataComponent parent;
  parent.address = a;
  parent.type = type;
  parent.length = length;
  parent.path = path;
  parent.settings_address = a;
  return components(parent);
}

bool Context::short_of_type(const DataComponent& parent) const {
  const program::DataTypeRecord* t = types->find(types->typedef_base(parent.type));
  if (t == nullptr || (t->kind != program::TypeKind::Array && t->kind != program::TypeKind::Composite)) return false;
  const int full = types->length(parent.type);
  return full > 0 && parent.length < full;
}

std::vector<DataComponent> Context::components(const DataComponent& parent) const {
  if (short_of_type(parent)) return {};
  const Address a = parent.address;
  const std::int64_t type = parent.type;
  const int length = parent.length;
  const std::vector<int>& path = parent.path;
  std::vector<DataComponent> out;
  const auto child = [&](int index, std::uint64_t offset, std::int64_t t, int len, std::string name) {
    DataComponent d;
    d.address = Address{a.space, a.offset + offset};
    d.type = t;
    d.length = len;
    d.path = path;
    d.path.push_back(index);
    d.field_name = std::move(name);
    d.parent_address = a;
    d.parent_length = length;
    d.parent_type = type;
    d.settings_address = d.address;
    out.push_back(std::move(d));
    return &out.back();
  };
  const program::DataTypeRecord* t = types->find(types->typedef_base(type));
  if (t == nullptr) return out;
  const auto hex = [](int v) {
    char b[16];
    std::snprintf(b, sizeof b, "%x", v);
    return std::string(b);
  };
  if (t->kind == program::TypeKind::Array) {
    if (t->count <= 0) return out;
    const int el = std::max(1, length / t->count);
    for (int i = 0; i < t->count; ++i) {
      // An element's settings are the array's: its address (getDataSettingsAddress) and defaults.
      DataComponent* e = child(i, static_cast<std::uint64_t>(i) * static_cast<std::uint64_t>(el), t->target, el, "[" + std::to_string(i) + "]");
      e->settings_address = parent.settings_address.valid() ? parent.settings_address : a;
      e->component_key = parent.component_key;
    }
    return out;
  }
  if (t->kind == program::TypeKind::Composite) {
    const auto name_of = [&](const program::TypeComponent& c) {
      return c.name && !c.name->empty() ? *c.name : "field" + std::to_string(c.ordinal) + "_0x" + hex(c.offset);
    };
    if (t->is_union) {
      for (std::size_t i = 0; i < t->components.size(); ++i) {
        const program::TypeComponent& c = t->components[i];
        DataComponent* m = child(static_cast<int>(i), 0, c.type, c.length, name_of(c));
        m->comment = c.comment;
        m->component_key = c.key;
      }
      return out;
    }
    const int total = types->length(t->id);
    if (t->packing >= 0) {
      for (std::size_t i = 0; i < t->components.size(); ++i) {
        const program::TypeComponent& c = t->components[i];
        DataComponent* m = child(static_cast<int>(i), static_cast<std::uint64_t>(c.offset), c.type, c.length, name_of(c));
        m->comment = c.comment;
        m->component_key = c.key;
      }
      return out;
    }
    // An unpacked structure: its defined components, and an undefined byte for each gap.
    std::vector<const program::TypeComponent*> defined;
    for (const program::TypeComponent& c : t->components) defined.push_back(&c);
    std::ranges::stable_sort(defined, {}, &program::TypeComponent::offset);
    int offset = 0, index = 0;
    std::size_t next = 0;
    while (offset < total || next < defined.size()) {
      if (next < defined.size() && defined[next]->offset <= offset) {
        const program::TypeComponent& c = *defined[next++];
        DataComponent* m = child(index++, static_cast<std::uint64_t>(c.offset), c.type, c.length, name_of(c));
        m->comment = c.comment;
        m->component_key = c.key;
        offset = std::max(offset, c.offset + c.length);
        continue;
      }
      if (offset >= total) break;
      child(index, static_cast<std::uint64_t>(offset), 0, 1, "field" + std::to_string(index) + "_0x" + hex(offset));
      ++index;
      ++offset;
    }
    return out;
  }
  if (t->kind == program::TypeKind::Builtin) {
    const program::DefinedData d{a, type, length};
    if (auto dyn = program::dynamic_components(*program, *types, d)) {
      for (const program::DynamicComponent& dc : *dyn) {
        DataComponent* c = child(dc.ordinal, static_cast<std::uint64_t>(dc.offset), 0, dc.length, dc.name);
        c->dynamic = true;
        c->type_name = dc.type_name;
      }
    }
  }
  return out;
}

std::optional<DataComponent> Context::component(const DataComponent& parent, int index) const {
  if (short_of_type(parent)) return std::nullopt;
  const program::DataTypeRecord* t = types->find(types->typedef_base(parent.type));
  if (t != nullptr && t->kind == program::TypeKind::Array) {
    if (index < 0 || index >= t->count) return std::nullopt;
    DataComponent d;
    const int el = std::max(1, parent.length / t->count);
    d.address = Address{parent.address.space, parent.address.offset + static_cast<std::uint64_t>(index) * static_cast<std::uint64_t>(el)};
    d.type = t->target;
    d.length = el;
    d.path = parent.path;
    d.path.push_back(index);
    d.field_name = "[" + std::to_string(index) + "]";
    d.parent_address = parent.address;
    d.parent_length = parent.length;
    d.parent_type = parent.type;
    return d;
  }
  std::vector<DataComponent> all = components(parent);
  if (index < 0 || static_cast<std::size_t>(index) >= all.size()) return std::nullopt;
  return std::move(all[static_cast<std::size_t>(index)]);
}

int Context::component_count(const DataComponent& parent) const {
  if (short_of_type(parent)) return 0;
  const program::DataTypeRecord* t = types->find(types->typedef_base(parent.type));
  if (t != nullptr && t->kind == program::TypeKind::Array) return std::max(0, t->count);
  return static_cast<int>(components(parent).size());
}

std::vector<DataComponent> Context::components_containing(const DataComponent& parent, std::uint64_t offset) const {
  const program::DataTypeRecord* t = types->find(types->typedef_base(parent.type));
  std::vector<DataComponent> out;
  if (t != nullptr && t->kind == program::TypeKind::Array) {
    if (t->count <= 0) return out;
    const int el = std::max(1, parent.length / t->count);
    if (auto d = component(parent, static_cast<int>(offset / static_cast<std::uint64_t>(el)))) out.push_back(std::move(*d));
    return out;
  }
  const Address a{parent.address.space, parent.address.offset + offset};
  for (DataComponent& d : components(parent)) {
    if (a >= d.address && a <= d.last()) out.push_back(std::move(d));
  }
  return out;
}

DataComponent Context::parent_of(const DataComponent& d) const {
  DataComponent out;
  out.address = d.parent_address;
  out.length = d.parent_length;
  out.type = d.parent_type;
  out.path.assign(d.path.begin(), d.path.end() - 1);
  return out;
}

DataComponent Context::item(const program::DefinedData& d) const {
  DataComponent out;
  out.address = d.address;
  out.type = d.type;
  out.length = d.length;
  out.settings_address = d.address;
  return out;
}

bool Context::is_union(std::int64_t type) const {
  const program::DataTypeRecord* t = types->find(types->typedef_base(type));
  return t != nullptr && t->kind == program::TypeKind::Composite && t->is_union;
}

bool Context::is_structure(std::int64_t type) const {
  const program::DataTypeRecord* t = types->find(types->typedef_base(type));
  return t != nullptr && t->kind == program::TypeKind::Composite && !t->is_union;
}

bool ViewState::data_open(Address a, const std::vector<int>& path) const {
  auto it = open_levels.find(a);
  if (it == open_levels.end()) return false;
  const std::vector<int>& levels = it->second;
  if (path.empty()) return !levels.empty() && levels[0] != -1;
  if (path.size() >= levels.size()) return false;
  for (std::size_t i = 0; i < path.size(); ++i) {
    if (levels[i + 1] == -1 || levels[i + 1] != path[i]) return false;
  }
  return true;
}

int ViewState::open_index(Address a, const std::vector<int>& path) const {
  auto it = open_levels.find(a);
  if (it == open_levels.end() || it->second.empty()) return -1;
  return path.size() + 2 <= it->second.size() ? it->second[path.size() + 1] : -1;
}

void ViewState::open_data(Address a, const std::vector<int>& path) {
  const auto exact = [&] {
    std::vector<int> levels = {0};
    levels.insert(levels.end(), path.begin(), path.end());
    open_levels.insert_or_assign(a, std::move(levels));
  };
  auto it = open_levels.find(a);
  if (it == open_levels.end() || path.size() >= it->second.size()) {
    exact();
    return;
  }
  std::vector<int>& levels = it->second;
  levels[0] = 0;
  for (std::size_t i = 0; i < path.size(); ++i) {
    if (levels[i + 1] == path[i]) continue;
    if (levels[i + 1] != -1) {
      exact();
      return;
    }
    levels[i + 1] = path[i];
  }
}

void ViewState::close_data(Address a, const std::vector<int>& path) {
  auto it = open_levels.find(a);
  if (it == open_levels.end()) return;
  std::vector<int>& levels = it->second;
  if (levels.size() < path.size() + 1) return;
  for (std::size_t i = 0; i < path.size(); ++i) {
    if (levels[i + 1] != -1 && levels[i + 1] != path[i]) return;
  }
  levels[path.size()] = -1;
  while (!levels.empty() && levels.back() == -1) levels.pop_back();
  if (levels.empty()) open_levels.erase(it);
}

bool Context::group_arrays() const {
  const auto v = config.options.state("Array Options.Array Display Options", "showMultiArrayElementsPerLine");
  return !v || *v == "true";
}

int Context::array_values_per_line() const {
  const auto v = config.options.state("Array Options.Array Display Options", "elementsPerLine");
  return v ? std::max(1, std::atoi(v->c_str())) : 4;
}

bool Context::scalar_value(std::int64_t type) const {
  const std::int64_t base = types->typedef_base(type);
  const program::DataTypeRecord* t = types->find(base);
  if (t == nullptr) return false;
  const int length = types->length(base);
  if (length <= 0) return false;
  if (t->kind == program::TypeKind::Enum) return true;
  if (t->builtin == nullptr) return false;
  std::string_view name = t->builtin->class_name;
  name.remove_prefix(name.rfind('.') + 1);  // the Java class's simple name
  const std::string_view repr = t->builtin->repr;
  if (name == "CharDataType" || name == "SignedCharDataType" || name == "UnsignedCharDataType") return false;
  if (name == "WideCharDataType") return length == 4;
  if (name == "WideChar32DataType" || name == "DefaultDataType") return true;
  return repr == "AbstractIntegerDataType" && length <= 8;
}

std::optional<Formats::Model> Context::data_format(const DataComponent& d) const {
  // isPrimitiveArrayElement: the parent's own type (not through typedefs) is an array, and
  // the element's value is a Scalar.
  const program::DataTypeRecord* parent = types->find(d.parent_type);
  if (group_arrays() && parent != nullptr && parent->kind == program::TypeKind::Array && d.type != 0 && scalar_value(d.type)) {
    if (d.path.back() % array_values_per_line() == 0) return Formats::Array;
    return std::nullopt;
  }
  return Formats::OpenData;
}

namespace {

/// addOpenData.
void add_open_data(const Context& c, const ViewState& view, const DataComponent& item, Address a, std::vector<DataComponent>& list) {
  if (!view.data_open(item.address, item.path)) return;
  if (c.is_union(item.type)) {
    const std::vector<DataComponent> comps = c.components(item);
    int open = view.open_index(item.address, item.path);
    if (open < 0) open = static_cast<int>(comps.size());
    for (int i = 0; i <= open && static_cast<std::size_t>(i) < comps.size(); ++i) {
      const DataComponent& d = comps[static_cast<std::size_t>(i)];
      if (d.address == a) list.push_back(d);
      add_open_data(c, view, d, a, list);
    }
    return;
  }
  for (const DataComponent& d : c.components_containing(item, a.offset - item.address.offset)) {
    if (d.address == a) list.push_back(d);
    add_open_data(c, view, d, a, list);
  }
}

/// addUnionPostOpenData: past the open component, the others show at the union's last byte.
void add_union_post(const Context& c, const ViewState& view, const DataComponent& item, Address a, std::vector<DataComponent>& list) {
  if (!c.is_union(item.type) || !view.data_open(item.address, item.path)) return;
  const std::vector<DataComponent> comps = c.components(item);
  const int open = view.open_index(item.address, item.path);
  for (int i = open < 0 ? static_cast<int>(comps.size()) : open; static_cast<std::size_t>(i) < comps.size(); ++i) {
    const DataComponent& d = comps[static_cast<std::size_t>(i)];
    add_union_post(c, view, d, a, list);
    if (i > open && item.last() == a) list.push_back(d);
  }
}

}  // namespace

std::vector<DataComponent> Context::open_data_at(const ViewState& view, const CodeUnit& top, Address a) const {
  std::vector<DataComponent> list;
  const DataComponent whole = item(*top.data);
  add_open_data(*this, view, whole, a, list);
  add_union_post(*this, view, whole, a, list);
  return list;
}

bool Context::hidden(const ViewState& view, Address a) const {
  const program::Function* f = function_containing(a);
  if (f == nullptr || view.function_open(f->entry) || a == f->entry) return false;
  for (const auto& [first, last] : f->body) {
    if (first.space == a.space && a >= first && a <= last) return a != first;
  }
  return false;
}

std::optional<Address> Context::body_range_end(Address a) const {
  const program::Function* f = function_containing(a);
  if (f == nullptr) return std::nullopt;
  for (const auto& [first, last] : f->body) {
    if (first.space == a.space && a >= first && a <= last) return last;
  }
  return std::nullopt;
}

std::int64_t Context::namespace_at(Address a) const {
  const program::Function* f = function_containing(a);
  return f != nullptr && f->symbol != nullptr ? f->symbol->id : 0;
}

RefKind Context::kind(int ref_type) const {
  auto it = ref_kinds.find(ref_type);
  return it == ref_kinds.end() ? RefKind{} : it->second;
}

std::optional<std::string_view> CommentSlots::operator[](std::size_t type) const {
  for (std::size_t at = 0; at + 5 <= packed_.size();) {
    std::uint32_t length = 0;
    std::memcpy(&length, packed_.data() + at + 1, 4);
    if (static_cast<std::size_t>(static_cast<unsigned char>(packed_[at])) == type) return std::string_view(packed_).substr(at + 5, length);
    at += 5 + length;
  }
  return std::nullopt;
}

void CommentSlots::set(std::size_t type, std::optional<std::string_view> text) {
  // The others as they are, in type order; this one in its place, or gone.
  std::string out;
  for (std::size_t t = 0; t < size(); ++t) {
    const std::optional<std::string_view> was = t == type ? text : (*this)[t];
    if (!was) continue;
    const auto length = static_cast<std::uint32_t>(was->size());
    out += static_cast<char>(t);
    out.append(reinterpret_cast<const char*>(&length), 4);
    out += *was;
  }
  out.shrink_to_fit();
  packed_ = std::move(out);
}

program::Provenance Context::comment_provenance(Address a, CommentType type) const {
  static constexpr const char* kKinds[] = {"eol", "pre", "post", "plate", "repeatable"};
  const program::ProvenanceRecord* r = records != nullptr ? records->find(a, program::about_comment(kKinds[type])) : nullptr;
  if (r == nullptr || !r->ai) return program::Provenance::Default;
  const auto it = comments.find(a);
  const std::optional<std::string_view> text = it != comments.end() ? it->second[static_cast<std::size_t>(type)] : std::nullopt;
  if (!text) return program::Provenance::Default;
  // Edited since (here or in Ghidra): it's whoever edited it's, no longer the AI's.
  if (program::content_hash(*text) != r->hash) return program::Provenance::Default;
  return r->reviewed ? program::Provenance::AiReviewed : program::Provenance::AiUnreviewed;
}

program::Provenance Context::translation_provenance(Address a) const {
  const program::ProvenanceRecord* r = records != nullptr ? records->find(a, program::kAboutTranslation) : nullptr;
  if (r == nullptr || !r->ai) return program::Provenance::Default;
  const std::string* now = settings ? settings->translation(a) : nullptr;
  if (now == nullptr || program::content_hash(*now) != r->hash) return program::Provenance::Default;
  return r->reviewed ? program::Provenance::AiReviewed : program::Provenance::AiUnreviewed;
}

std::vector<std::string> Context::comment_lines(Address a, CommentType type) const {
  auto it = comments.find(a);
  if (it == comments.end()) return {};
  const std::optional<std::string_view> text = it->second[type];
  return text ? split_lines(std::string(*text)) : std::vector<std::string>{};
}

std::vector<std::string> Context::offcut_comments(const CodeUnit& cu, CommentType type) const {
  std::vector<std::string> out;
  if (cu.length <= 1) return out;
  if (type == Eol && cu.data != nullptr) {
    // Composites show their components' EOL comments themselves.
    const program::DataTypeRecord* t = types->find(types->typedef_base(cu.data->type));
    if (t != nullptr && ((t->kind == program::TypeKind::Array && t->count > 0) ||
                         (t->kind == program::TypeKind::Composite && t->num_components > 0))) {
      return out;
    }
  }
  const Address end = cu.end();
  for (auto it = comments.upper_bound(cu.address); it != comments.end() && it->first <= end; ++it) {
    if (it->first.space != cu.address.space) break;
    const std::optional<std::string_view> text = it->second[type];
    if (!text) continue;
    for (std::string& line : split_lines(std::string(*text))) out.push_back(std::move(line));
  }
  return out;
}

const program::Symbol* Context::primary_symbol(Address a) const {
  auto it = symbols_at.find(a);
  if (it == symbols_at.end()) return nullptr;
  for (const program::Symbol* s : it->second) {
    if (symbols->primary(*s)) return s;
  }
  return it->second.front();
}

bool Context::has_dynamic_symbol(Address a) const { return !symbols_at.contains(a) && refs->levels().contains(a); }

std::vector<XRef> Context::xrefs_to(Address a, bool thunks) const {
  std::vector<XRef> out;
  if (auto it = refs_to().find(a); it != refs_to().end()) out = it->second;
  if (thunks) {
    if (const program::Function* f = function_at_address(a)) {
      for (Address t : thunks_of(*f)) out.push_back({nullptr, t, false, true});
    }
  }
  return out;
}

int Context::xref_count(Address a) const {
  auto it = refs_to().find(a);
  return it == refs_to().end() ? 0 : static_cast<int>(it->second.size());
}

std::vector<Address> Context::thunks_of(const program::Function& f) const {
  std::vector<Address> out;
  if (f.symbol == nullptr) return out;
  // The symbol table's thunks of the function, in the order of functions->all(): memory
  // functions by entry, then external ones.
  const std::vector<std::int64_t>* ids = symbols->thunks_to(f.symbol->id);
  if (ids == nullptr) return out;
  std::vector<const program::Function*> thunks;
  for (const std::int64_t id : *ids) {
    const program::Function* g = functions->find(id);
    if (g != nullptr && g->thunked && *g->thunked == f.symbol->id) thunks.push_back(g);
  }
  std::ranges::sort(thunks, [](const program::Function* a, const program::Function* b) {
    return a->external != b->external ? !a->external : a->entry < b->entry;
  });
  for (const program::Function* g : thunks) out.push_back(g->entry);
  return out;
}

std::string Context::prototype_string(const program::Function& f, bool with_convention) const {
  // FunctionDB.getPrototypeString(false, includeCallingConvention).
  const program::Function& g = functions->resolved(f);
  const program::Variable ret = functions->return_value(f);
  const std::vector<program::Variable> params = functions->parameters(f);
  std::string sig = program::var_type_display(*types, functions->data_type(ret, true)) + " ";
  if (with_convention) {
    const std::string cc = functions->convention_name(f);
    if (cc != "unknown" && cc != "default") sig += cc + " ";
  }
  sig += symbols->shown_name(*f.symbol) + "(";
  for (std::size_t i = 0; i < params.size(); ++i) {
    sig += program::var_type_display(*types, functions->data_type(params[i])) + " " + params[i].name;
    if (i + 1 < params.size() || g.varargs()) sig += ", ";
  }
  if (g.varargs()) {
    sig += "...";
  } else if (params.empty() && g.signature_source() != symbols->default_source) {
    sig += "void";
  }
  return sig + ")";
}

}  // namespace geryon::listing
