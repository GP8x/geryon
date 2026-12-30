// Export C Header: Ghidra 12.2's DataTypeWriter, as ExportToHeaderAction
// runs it (C comments, the default annotation handler).

#include "geryon/edit/c_header.hh"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <ctime>

#include <nlohmann/json.hpp>

#include "geryon/base/java_char.hh"
#include "geryon/compat/compat.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "type_util.hh"

namespace geryon::edit {

namespace {

using Kind = DataType::Kind;
using detail::java_name;
using detail::path_of;

std::string_view simple_class(const compat::BuiltinType& b) {
  const std::size_t at = b.class_name.rfind('.');
  return at == std::string_view::npos ? b.class_name : b.class_name.substr(at + 1);
}

/// Dynamic and FactoryDataType built-ins: whether canSpecifyLength, and getReplacementBaseType's
/// name (empty for none).
struct Special {
  bool dynamic = false, factory = false, can_specify_length = false;
  std::string_view replacement;
};

Special special_of(const compat::BuiltinType& b) {
  const std::string_view c = simple_class(b);
  if (c == "PeDataType" || c == "ElfDataType") return {false, true, false, {}};  // FactoryStructureDataType
  struct Row {
    std::string_view cls;
    bool can_specify_length;
    std::string_view replacement;
  };
  static constexpr Row kDynamic[] = {
      // AbstractStringDataType: its replacement data type.
      {"StringDataType", true, "char"}, {"StringUTF8DataType", true, "char"}, {"TerminatedStringDataType", true, "char"},
      {"UnicodeDataType", true, "wchar16"}, {"TerminatedUnicodeDataType", true, "wchar16"}, {"Unicode32DataType", true, "wchar32"},
      {"TerminatedUnicode32DataType", true, "wchar32"}, {"PascalStringDataType", true, "byte"}, {"PascalString255DataType", true, "byte"},
      {"PascalUnicodeDataType", true, "byte"},
      // AbstractLeb128DataType, AlignmentDataType, HTMLResourceDataType: bytes; BadDataType and
      // MissingBuiltInDataType: none.
      {"SignedLeb128DataType", true, "byte"}, {"UnsignedLeb128DataType", true, "byte"}, {"AlignmentDataType", true, "byte"},
      {"HTMLResourceDataType", true, "byte"}, {"BadDataType", true, ""}, {"MissingBuiltInDataType", true, ""},
      // Media: no length of their own to give.
      {"AIFFDataType", false, "byte"}, {"AUDataType", false, "byte"}, {"GifDataType", false, "byte"}, {"JPEGDataType", false, "byte"},
      {"MIDIDataType", false, "byte"}, {"PngDataType", false, "byte"}, {"WAVEDataType", false, "byte"},
      // DynamicDataType's.
      {"AndroidElfRelocationTableDataType", false, "byte"}, {"PEx64UnwindInfoDataType", false, "byte"}, {"PERichTableDataType", false, "byte"},
      {"GroupIconResourceDataType", false, "byte"}, {"MUIResourceDataType", false, "byte"}, {"RTTI0DataType", false, "byte"},
      {"RTTI1DataType", false, "byte"}, {"RTTI2DataType", false, "byte"}, {"RTTI3DataType", false, "byte"}, {"RTTI4DataType", false, "byte"},
      {"WEVTResourceDataType", false, "byte"}, {"BitmapResourceDataType", false, "byte"}, {"IconResourceDataType", false, "byte"},
      {"IconMaskResourceDataType", false, "byte"}, {"DialogResourceDataType", false, "byte"}, {"MenuResourceDataType", false, "byte"},
      {"RepeatedStringDataType", false, "byte"},
  };
  for (const Row& r : kDynamic) {
    if (r.cls == c) return {true, false, r.can_specify_length, r.replacement};
  }
  return {};
}

/// DataOrganizationImpl.getIntegerCTypeApproximation.
std::string approximation(int size, bool is_signed, const compat::DataOrganization& org) {
  std::string ctype = "long long";
  if (size <= 1) {
    ctype = "char";
  } else if (size <= org.short_size && org.short_size != org.int_size) {
    ctype = "short";
  } else if (size <= org.int_size) {
    ctype = "int";
  } else if (size <= org.long_size) {
    ctype = "long";
  }
  return is_signed ? ctype : "unsigned " + ctype;
}

}  // namespace

std::optional<std::string> builtin_c_declaration(const compat::BuiltinType& type, int length, const compat::DataOrganization& org) {
  // BuiltIn.getCTypeDeclaration and its overrides.
  const Special s = special_of(type);
  if (s.dynamic || s.factory) return std::nullopt;
  const std::string_view c = simple_class(type);
  const std::string name(type.name);
  const auto typedef_of = [&](const std::string& ctype) { return "typedef " + ctype + "    " + name + ";"; };
  // Standard C primitives, and a pointer.
  static constexpr std::string_view kNone[] = {"CharDataType", "IntegerDataType", "LongDataType", "ShortDataType", "VoidDataType", "FloatDataType",
                                               "DoubleDataType", "PointerDataType"};
  if (std::ranges::find(kNone, c) != std::end(kNone) || type.kind == "pointer") return std::nullopt;
  // AbstractFloatDataType of a fixed length: just its name.
  static constexpr std::string_view kSizedFloats[] = {"Float2DataType", "Float4DataType", "Float8DataType", "Float10DataType", "Float16DataType"};
  if (std::ranges::find(kSizedFloats, c) != std::end(kSizedFloats)) return name;
  // A C type of their own, with their own name.
  static const std::map<std::string_view, std::string_view> kFixed = {
      {"LongDoubleDataType", "long double"},        {"LongLongDataType", "long long"},         {"SignedCharDataType", "signed char"},
      {"UnsignedCharDataType", "unsigned char"},    {"UnsignedIntegerDataType", "unsigned int"}, {"UnsignedLongDataType", "unsigned long"},
      {"UnsignedLongLongDataType", "unsigned long long"}, {"UnsignedShortDataType", "unsigned short"},
  };
  if (const auto it = kFixed.find(c); it != kFixed.end()) return typedef_of(std::string(it->second));
  if (c == "WideCharDataType") return typedef_of(approximation(org.wchar_size, true, org));
  // The integer approximation of their length, signed or not.
  static constexpr std::string_view kSigned[] = {"Int8TDataType",     "Int16TDataType",     "Int32TDataType",     "Int64TDataType",
                                                 "Integer3DataType",  "Integer5DataType",   "Integer6DataType",   "Integer7DataType",
                                                 "Integer16DataType", "PointerSizedIntegerDataType", "SignedByteDataType", "SignedDWordDataType",
                                                 "SignedQWordDataType", "SignedWordDataType"};
  const bool is_signed = std::ranges::find(kSigned, c) != std::end(kSigned);
  return typedef_of(approximation(length, is_signed, org));
}

namespace {

/// DataTypeWriter, writing to a string.
class Writer {
 public:
  Writer(Editor& program, const CHeaderOptions& options)
      : e_(program), org_(program.types().organization()), org_index_(program.types().organization_index()), eol_(options.eol),
        clone_(options.other_manager) {}
  Writer(const Writer&) = delete;
  Writer& operator=(const Writer&) = delete;
  ~Writer() { release_archive_types(made_); }

  Result<void> preamble();
  Result<void> top_level(const DataTypePtr& dt) { return do_write(dt, false); }
  std::string take() { return std::move(out_); }
  /// getTypeDeclaration of a variable, what it refers to not written.
  Result<std::string> declare(std::string name, DataTypePtr dt, int length) { return declaration(std::move(name), std::move(dt), length, false); }

 protected:
  Result<void> write(const DataTypePtr& dt) { return do_write(dt, true); }
  Result<void> do_write(DataTypePtr dt, bool throw_on_invalid);
  Result<void> write_deferred();
  Result<void> write_pre_declaration(const DataTypePtr& composite);
  void add_to_graph(const DataTypePtr& composite);
  Result<void> write_body(const DataTypePtr& composite);
  Result<std::string> declaration(std::string name, DataTypePtr dt, int instance_length, bool write_enabled);
  Result<std::string> function_pointer(const DataTypePtr& fd, const std::string& name, DataTypePtr outer, bool write_enabled);
  Result<std::string> parameters(const DataTypePtr& fd, bool write_enabled);
  void write_enum(const DataType& e);
  Result<void> write_typedef(const DataTypePtr& td);
  std::optional<std::string> dynamic_component(const DataType& dt, const std::string& name, int length);

  // What a type is, as DataTypeWriter asks it.
  [[nodiscard]] bool is_pointer(const DataType* t) const { return t != nullptr && (t->kind == Kind::Pointer || builtin_kind(t) == "pointer"); }
  [[nodiscard]] bool is_typedef(const DataType* t) const { return t != nullptr && (t->kind == Kind::Typedef || builtin_kind(t) == "typedef"); }
  [[nodiscard]] static std::string_view builtin_kind(const DataType* t) {
    return t != nullptr && t->kind == Kind::BuiltIn && t->builtin != nullptr ? t->builtin->kind : std::string_view();
  }
  /// BadDataType.dataType: a member whose type was deleted (a default type of the id -2).
  [[nodiscard]] static bool is_bad(const DataType* t) { return t != nullptr && t->kind == Kind::Default && t->program_id == std::optional<std::int64_t>(-2); }
  [[nodiscard]] Special special(const DataType* t) const {
    if (is_bad(t)) return {true, false, true, {}};  // Dynamic, canSpecifyLength, no replacement
    return t != nullptr && t->kind == Kind::BuiltIn && t->builtin != nullptr ? special_of(*t->builtin) : Special{};
  }
  /// getName and getPathName, BadDataType's "-BAD-" among them.
  [[nodiscard]] static std::string name_of(const DataType* t) { return is_bad(t) ? std::string("-BAD-") : java_name(t); }
  [[nodiscard]] static std::string path(const DataType& t) { return is_bad(&t) ? std::string("/-BAD-") : path_of(t); }
  [[nodiscard]] DataTypePtr pointee(const DataTypePtr& t);
  [[nodiscard]] DataTypePtr typedef_target(const DataTypePtr& t);
  [[nodiscard]] DataTypePtr typedef_base(const DataTypePtr& t);
  [[nodiscard]] DataTypePtr base_of(DataTypePtr t);
  [[nodiscard]] DataTypePtr builtin_named(std::string_view name);
  /// A bit-field's base, IntegerDataType where it has none (getBitFieldDataType's fallback).
  [[nodiscard]] DataTypePtr bitfield_base(const DataType& b) { return b.target != nullptr ? b.target : builtin_named("int"); }
  [[nodiscard]] std::string display(const DataType* t);
  [[nodiscard]] std::string comment(const std::string& text) const { return "/* " + text + " */"; }
  [[nodiscard]] int builtin_length(const DataType& t) const;
  [[nodiscard]] bool same(const DataTypePtr& a, const DataTypePtr& b);
  [[nodiscard]] bool equivalent(const DataTypePtr& a, const DataTypePtr& b);
  [[nodiscard]] bool resolved(const DataTypePtr& t);
  /// getComponents: a structure that isn't packed has an undefined component at each byte none
  /// of its own covers.
  [[nodiscard]] std::vector<DataType::Component> all_components(const DataType& c);

  // The dependency graph of the composites' bodies (DeterministicDependencyGraph of CompositeNodes,
  // keyed by path).
  struct Node {
    DataTypePtr composite;
    int count = 0;
    std::vector<int> dependents;
  };
  int node_of(const DataTypePtr& composite);
  void add_dependency(const DataTypePtr& parent, const DataTypePtr& child);
  Result<DataTypePtr> pop();

  Editor& e_;
  const compat::DataOrganization& org_;
  int org_index_;
  std::string eol_;
  std::string out_;
  std::map<std::string, std::vector<DataTypePtr>> resolved_;  ///< by path
  std::map<std::string, DataTypePtr> by_name_;                ///< resolvedTypeMap
  std::deque<DataTypePtr> deferred_;
  int depth_ = 0;
  std::vector<Node> nodes_;
  std::map<std::string, int> graph_;  ///< by path, the nodes there now
  std::vector<int> queue_;            ///< unvisitedIndependentSet, in order
  std::map<std::string, DataTypePtr> builtins_;
  std::map<std::int64_t, DataTypePtr> made_;  ///< the target's types read for the preamble, kept as written
  bool clone_ = false;
  std::unique_ptr<TypeMaker> maker_;
  std::map<const DataType*, DataTypePtr> clones_;  ///< DataType.clone(dtm) of each, once
  DataTypePtr clone(const DataTypePtr& t);
};

int Writer::builtin_length(const DataType& t) const {
  if (t.builtin == nullptr) return t.length;
  const auto& lengths = t.builtin->length;
  return org_index_ >= 0 && static_cast<std::size_t>(org_index_) < lengths.size() ? lengths[static_cast<std::size_t>(org_index_)] : t.length;
}

DataTypePtr Writer::builtin_named(std::string_view name) {
  // A built-in by name, as the replacement types are (ByteDataType.dataType and the rest).
  if (auto it = builtins_.find(std::string(name)); it != builtins_.end()) return it->second;
  DataTypePtr out;
  for (const compat::BuiltinType& b : e_.profile().builtins) {
    if (b.name != name) continue;
    out = std::make_shared<DataType>();
    out->kind = Kind::BuiltIn;
    out->builtin = &b;
    out->name = std::string(b.name);
    break;
  }
  builtins_[std::string(name)] = out;
  return out;
}

DataTypePtr Writer::pointee(const DataTypePtr& t) { return t != nullptr && t->kind == Kind::Pointer ? t->target : nullptr; }

DataTypePtr Writer::typedef_target(const DataTypePtr& t) {
  if (t == nullptr) return nullptr;
  if (t->kind == Kind::Typedef) return t->target;
  // A pointer typedef built-in (IBO32DataType): its pointer, with nothing to point to.
  if (builtin_kind(t.get()) == "typedef" && t->builtin != nullptr) {
    std::string_view base = t->builtin->base;
    if (base.starts_with("/")) base.remove_prefix(1);
    return builtin_named(base);
  }
  return nullptr;
}

DataTypePtr Writer::typedef_base(const DataTypePtr& t) {
  // TypeDef.getBaseDataType: every typedef level taken off.
  DataTypePtr at = t;
  for (int i = 0; i < 64 && is_typedef(at.get()); ++i) at = typedef_target(at);
  return at;
}

DataTypePtr Writer::base_of(DataTypePtr t) {
  // DataTypeWriter.getBaseDataType: arrays, pointers and bit-fields taken off, not typedefs.
  for (int i = 0; t != nullptr && i < 256; ++i) {
    if (t->kind == Kind::BitField) {
      t = bitfield_base(*t);
    } else if (t->kind == Kind::Array) {
      t = t->target;
    } else if (is_pointer(t.get())) {
      t = pointee(t);
    } else {
      break;
    }
  }
  return t;
}

std::string Writer::display(const DataType* t) {
  // getDisplayName.
  if (t == nullptr) return "undefined";
  if (is_bad(t)) return "-BAD-";
  switch (t->kind) {
    case Kind::Default: return "undefined";
    case Kind::Pointer:
      if (t->target != nullptr) return display(t->target.get()) + " *";
      return t->length < 0 ? std::string("pointer") : "pointer" + std::to_string(8 * t->length);
    case Kind::Array: {
      std::string dims;
      const DataType* a = t;
      for (int i = 0; a != nullptr && a->kind == Kind::Array && i < 64; ++i) {
        dims += "[" + std::to_string(a->count) + "]";
        a = a->target.get();
      }
      return display(a) + dims;
    }
    case Kind::BitField: return display(bitfield_base(*t).get()) + ":" + std::to_string(t->bit_size);
    default: return t->name;
  }
}

bool Writer::equivalent(const DataTypePtr& a, const DataTypePtr& b) {
  if (a == b) return true;
  if (a == nullptr || b == nullptr) return false;
  if (a->kind == Kind::Default || b->kind == Kind::Default) return a->kind == b->kind && is_bad(a.get()) == is_bad(b.get());
  auto same = e_.equivalent(a, b);
  return same && *same;
}

bool Writer::same(const DataTypePtr& a, const DataTypePtr& b) {
  // DataTypeDB.equals: the same manager, path and name, and isEquivalent.
  if (a == b) return true;
  if (a == nullptr || b == nullptr || path(*a) != path(*b)) return false;
  return equivalent(a, b);
}

bool Writer::resolved(const DataTypePtr& t) {
  const auto it = resolved_.find(path(*t));
  if (it == resolved_.end()) return false;
  return std::ranges::any_of(it->second, [&](const DataTypePtr& r) { return same(r, t); });
}

std::vector<DataType::Component> Writer::all_components(const DataType& c) {
  std::vector<DataType::Component> parts = c.components;
  std::ranges::stable_sort(parts, {}, &DataType::Component::ordinal);
  if (c.kind != Kind::Structure || c.packing >= 0) return parts;
  // StructureDB.getComponent of each ordinal up to getNumComponents: a defined one, else an
  // undefined byte after the defined one before it.
  const int count = std::max<int>(c.num_components, static_cast<int>(parts.size()));
  std::vector<DataType::Component> out;
  std::size_t next = 0;
  for (int ordinal = 0; ordinal < count; ++ordinal) {
    if (next < parts.size() && parts[next].ordinal == ordinal) {
      out.push_back(parts[next++]);
      continue;
    }
    DataType::Component u;  // DataType.DEFAULT
    u.ordinal = ordinal;
    u.length = 1;
    if (next == 0) {
      u.offset = ordinal;
    } else {
      const DataType::Component& p = parts[next - 1];
      u.offset = detail::end_offset(p) + ordinal - p.ordinal;
      if (p.length == 0) --u.offset;
    }
    out.push_back(u);
  }
  return out;
}

int Writer::node_of(const DataTypePtr& composite) {
  const std::string at = path(*composite);
  if (const auto it = graph_.find(at); it != graph_.end()) return it->second;
  nodes_.push_back({composite, 0, {}});
  const int id = static_cast<int>(nodes_.size()) - 1;
  graph_[at] = id;
  queue_.push_back(id);
  return id;
}

void Writer::add_dependency(const DataTypePtr& parent, const DataTypePtr& child) {
  // addDependency(parent, child): the parent waits for the child.
  const int p = node_of(parent);
  const int c = node_of(child);
  auto& dependents = nodes_[static_cast<std::size_t>(c)].dependents;
  if (std::ranges::find(dependents, p) != dependents.end()) return;
  dependents.push_back(p);
  ++nodes_[static_cast<std::size_t>(p)].count;
  std::erase(queue_, p);
}

Result<DataTypePtr> Writer::pop() {
  if (!graph_.empty() && queue_.empty()) return fail(Errc::InvalidArgument, "Cycle detected!");
  if (queue_.empty()) return DataTypePtr{};
  const int id = queue_.front();
  queue_.erase(queue_.begin());
  Node& node = nodes_[static_cast<std::size_t>(id)];
  graph_.erase(path(*node.composite));
  for (const int d : node.dependents) {
    if (--nodes_[static_cast<std::size_t>(d)].count == 0) queue_.push_back(d);
  }
  return node.composite;
}

DataTypePtr Writer::clone(const DataTypePtr& t) {
  // DataType.clone(dtm) for another manager: a composite as StructureDataType's and
  // UnionDataType's replaceWith lay it out here (what it holds cloned first), a typedef, an array,
  // a bit-field and a function definition with what they hold cloned, a pointer to what it points
  // to as it is (PointerDataType.clone), the rest themselves, each measured here.
  if (t == nullptr || t->kind == Kind::Default) return t;
  if (const auto it = clones_.find(t.get()); it != clones_.end()) return it->second;
  if (maker_ == nullptr) maker_ = std::make_unique<TypeMaker>(e_);
  auto out = std::make_shared<DataType>(*t);
  out->measured.reset();
  out->program_id.reset();
  clones_[t.get()] = out;
  switch (t->kind) {
    case Kind::Structure:
    case Kind::Union: {
      // A member whose type was deleted is Dynamic, its length its own: a dynamic built-in stands
      // in for it while the copy lays the rest out, then it's put back.
      std::vector<std::size_t> bad;
      const DataTypePtr stand_in = builtin_named("string");
      for (std::size_t i = 0; i < out->components.size(); ++i) {
        DataType::Component& c = out->components[i];
        if (is_bad(c.type.get()) && stand_in != nullptr) {
          bad.push_back(i);
          c.type = stand_in;
        } else {
          c.type = clone(c.type);
        }
      }
      auto laid = maker_->copy(*out);
      if (!laid) {
        for (const std::size_t i : bad) out->components[i].type = t->components[i].type;
        return out;  // as it was, where it can't be laid out again
      }
      DataTypePtr made = *laid;
      if (made->components.size() == out->components.size()) {
        for (const std::size_t i : bad) made->components[i].type = t->components[i].type;
      }
      made->universal_id = t->universal_id;
      made->source = t->source;
      made->measured.reset();
      clones_[t.get()] = made;
      return made;
    }
    case Kind::Typedef:
    case Kind::Array: out->target = clone(t->target); return out;
    case Kind::BitField: {
      // new BitFieldDataType(base, bitSize, bitOffset): its storage as the base measures here.
      out->target = clone(bitfield_base(*t));
      const int base_bits = out->target != nullptr ? 8 * std::max(0, maker_->length(*out->target)) : 32;
      const int effective = std::min(out->bit_size, base_bits);
      out->storage_size = effective == 0 ? 1 : (effective + out->bit_offset % 8 + 7) / 8;
      return out;
    }
    case Kind::Function:
      out->target = clone(t->target);
      for (DataType::Parameter& p : out->parameters) p.type = clone(p.type);
      return out;
    default: return out;
  }
}

Result<void> Writer::preamble() {
  // writeBuiltInDeclarations: the default type, then the built-ins the target holds, by
  // getAllDataTypes' order, but pointers, factory types and dynamic ones.
  auto def = std::make_shared<DataType>();
  def->kind = Kind::Default;
  def->name = "undefined";
  if (auto r = write(def); !r) return r;
  const program::DataTypeManager& types = e_.types();
  std::vector<const program::DataTypeRecord*> builtins;
  for (const program::DataTypeRecord& r : types.all()) {
    if (r.kind == program::TypeKind::Builtin) builtins.push_back(&r);
  }
  std::ranges::stable_sort(builtins, [](const program::DataTypeRecord* a, const program::DataTypeRecord* b) { return compare_type_names(a->name, b->name) < 0; });
  Result<void> done;
  for (const program::DataTypeRecord* r : builtins) {
    auto t = archive_type(types, r->id, made_);
    if (!t) {
      done = std::unexpected(t.error());
      break;
    }
    const DataTypePtr dt = *t;
    if (is_pointer(dt.get())) continue;
    const Special s = special(dt.get());
    if (s.factory || s.dynamic) continue;
    if (done = write(dt); !done) break;
  }
  return done;
}

Result<void> Writer::do_write(DataTypePtr dt, bool throw_on_invalid) {
  if (dt == nullptr) return {};
  if (dt->kind == Kind::Function) return {};
  const Special s = special(dt.get());
  if (s.factory && throw_on_invalid) return fail(Errc::InvalidArgument, "Factory data types may not be written");
  if (is_pointer(dt.get()) || dt->kind == Kind::Array || dt->kind == Kind::BitField) return write(base_of(dt));
  // dt.clone(dtm): another manager's laid out under the program's data organization.
  if (clone_) dt = clone(dt);
  if (resolved(dt)) return {};
  resolved_[path(*dt)].push_back(dt);
  const std::string name = name_of(dt.get());
  if (const auto it = by_name_.find(name); it != by_name_.end()) {
    const DataTypePtr& earlier = it->second;
    if (equivalent(earlier, dt)) return {};  // the same type under the same name
    if (is_typedef(dt.get()) && earlier != nullptr && (earlier->is_composite() || earlier->kind == Kind::Enum) && equivalent(typedef_base(dt), earlier)) {
      return {};
    }
    out_ += eol_ + comment("WARNING! conflicting data type names: " + path(*dt) + " - " + path(*earlier)) + eol_ + eol_;
    return {};
  }
  by_name_[name] = dt;
  ++depth_;
  Result<void> done;
  if (dt->kind == Kind::Default && !is_bad(dt.get())) {
    out_ += "typedef unsigned char   undefined;" + eol_ + eol_;
  } else if (s.dynamic) {
    // writeDynamicBuiltIn: its replacement base type.
    if (!s.replacement.empty()) done = write(builtin_named(s.replacement));
  } else if (dt->is_composite()) {
    done = write_pre_declaration(dt);
    if (done) add_to_graph(dt);
  } else if (dt->kind == Kind::Enum) {
    write_enum(*dt);
  } else if (is_typedef(dt.get())) {
    done = write_typedef(dt);
  } else if (dt->kind == Kind::BuiltIn && dt->builtin != nullptr) {
    if (const auto d = builtin_c_declaration(*dt->builtin, builtin_length(*dt), org_)) out_ += *d + eol_;
  } else {
    out_ += eol_ + eol_ + comment("Unable to write datatype. Type unrecognized: class " + name) + eol_ + eol_;
  }
  if (done && depth_ == 1) done = write_deferred();
  --depth_;
  return done;
}

Result<void> Writer::write_deferred() {
  // writeDeferredDeclarations: what composites hold, first in first out, then their bodies.
  while (!deferred_.empty()) {
    const DataTypePtr dt = deferred_.front();
    deferred_.pop_front();
    if (auto r = write(dt); !r) return r;
  }
  for (;;) {
    auto next = pop();
    if (!next) return std::unexpected(next.error());
    if (*next == nullptr) return {};
    if (auto r = write_body(*next); !r) return r;
  }
}

Result<void> Writer::write_pre_declaration(const DataTypePtr& composite) {
  const std::string kind = composite->kind == Kind::Structure ? "struct" : "union";
  const std::string n = display(composite.get());
  out_ += "typedef " + kind + " " + n + " " + n + ", *P" + n + ";" + eol_ + eol_;
  std::vector<DataType::Component> parts = composite->components;
  std::ranges::stable_sort(parts, {}, &DataType::Component::ordinal);
  for (const DataType::Component& c : parts) {
    // deferWrite: unless it's written already, once (a LinkedHashSet).
    const DataTypePtr& t = c.type;
    if (t == nullptr) continue;
    const bool derived = is_pointer(t.get()) || t->kind == Kind::Array || t->kind == Kind::BitField;
    if (!derived && resolved(t)) continue;
    if (std::ranges::any_of(deferred_, [&](const DataTypePtr& d) { return same(d, t); })) continue;
    deferred_.push_back(t);
  }
  return {};
}

void Writer::add_to_graph(const DataTypePtr& composite) {
  node_of(composite);
  std::vector<DataType::Component> parts = composite->components;
  std::ranges::stable_sort(parts, {}, &DataType::Component::ordinal);
  for (const DataType::Component& c : parts) {
    if (c.type != nullptr && c.type->is_composite()) add_dependency(composite, c.type);
  }
}

Result<void> Writer::write_body(const DataTypePtr& composite) {
  const bool structure = composite->kind == Kind::Structure;
  std::string sb = std::string(structure ? "struct" : "union") + " " + display(composite.get()) + " {";
  if (composite->description && !composite->description->empty()) sb += " " + comment(*composite->description);
  sb += eol_;
  for (const DataType::Component& c : all_components(*composite)) {
    sb += "    ";
    // A bit-field of no bits has no name, its own or a default one (getFieldName, getDefaultFieldName).
    const bool zero_bits = c.type != nullptr && c.type->kind == Kind::BitField && c.type->bit_size == 0;
    std::string field = zero_bits ? std::string() : c.name.value_or("");
    if (field.empty()) {
      if (!zero_bits) {
        field = "field" + std::to_string(c.ordinal);
        if (structure) {
          char hex[32];
          std::snprintf(hex, sizeof hex, "_0x%x", static_cast<unsigned>(c.offset));
          field += hex;
        }
      }
    }
    auto decl = declaration(field, c.type, c.length, false);
    if (!decl) return std::unexpected(decl.error());
    sb += *decl + ";";
    if (c.comment && !c.comment->empty()) sb += " " + comment(*c.comment);
    sb += eol_;
  }
  sb += "};";
  out_ += sb + eol_ + eol_;
  return {};
}

std::optional<std::string> Writer::dynamic_component(const DataType& dt, const std::string& name, int length) {
  // getDynamicComponentString.
  const Special s = special(&dt);
  if (!s.can_specify_length || s.replacement.empty()) return std::nullopt;
  const DataTypePtr replacement = builtin_named(s.replacement);
  if (replacement == nullptr) return std::nullopt;
  const int element = builtin_length(*replacement);
  if (element <= 0) return std::nullopt;
  const int count = (length + element - 1) / element;
  return display(replacement.get()) + " " + name + "[" + std::to_string(count) + "]";
}

Result<std::string> Writer::declaration(std::string name, DataTypePtr dt, int instance_length, bool write_enabled) {
  // getTypeDeclaration. A component of no type is the default one.
  std::string sb;
  if (dt != nullptr && special(dt.get()).dynamic) {
    if (auto s = dynamic_component(*dt, name, instance_length)) return *s;
    sb += comment("ignoring dynamic datatype inside composite: " + display(dt.get())) + eol_;
  }
  if (dt != nullptr && dt->kind == Kind::BitField) {
    name += ":" + std::to_string(dt->bit_size);
    dt = bitfield_base(*dt);
  }
  for (int i = 0; dt != nullptr && i < 256; ++i) {
    if (dt->kind == Kind::Array) {
      name += "[" + std::to_string(dt->count) + "]";
      dt = dt->target;
    } else if (is_pointer(dt.get())) {
      DataTypePtr element = pointee(dt);
      if (element == nullptr) break;
      name = "*" + name;
      dt = element;
      if (dt->kind == Kind::Array) name = "(" + name + ")";
    } else {
      break;
    }
  }
  const DataTypePtr base = base_of(dt);
  if (base != nullptr && base->kind == Kind::Function) {
    auto f = function_pointer(base, name, dt, write_enabled);
    if (!f) return f;
    return sb + *f;
  }
  // getDataTypePrefix.
  std::string prefix;
  if (base != nullptr) {
    if (base->kind == Kind::Structure) prefix = "struct ";
    if (base->kind == Kind::Union) prefix = "union ";
    if (base->kind == Kind::Enum) prefix = "enum ";
  }
  std::string s = prefix + display(dt.get());
  if (!name.empty()) s += " " + name;
  return sb + s;
}

Result<std::string> Writer::function_pointer(const DataTypePtr& fd, const std::string& name, DataTypePtr outer, bool write_enabled) {
  // getFunctionPointerString.
  const DataTypePtr original = outer;
  const DataTypePtr ret = fd->target;  // none: undefined
  if (write_enabled) {
    if (auto r = write(ret); !r) return std::unexpected(r.error());
  }
  std::string sb = "(";
  std::string dims;
  if (outer != nullptr && outer->kind == Kind::Array) {
    for (int i = 0; outer != nullptr && outer->kind == Kind::Array && i < 64; ++i) {
      dims += "[" + std::to_string(outer->count) + "]";
      outer = outer->target;
    }
  }
  if (is_pointer(outer.get())) {
    for (int i = 0; is_pointer(outer.get()) && i < 256; ++i) {
      sb += '*';
      outer = pointee(outer);
    }
    sb += ' ';
  }
  if (outer == nullptr || outer->kind != Kind::Function) {
    out_ += comment("Attempting output of invalid function pointer type declaration: " + display(original.get()));
  }
  sb += name + dims + ")";
  auto params = parameters(fd, write_enabled);
  if (!params) return params;
  sb += *params;
  const DataTypePtr ret_base = base_of(ret);
  if (ret_base != nullptr && ret_base->kind == Kind::Function) return function_pointer(ret_base, sb, ret, write_enabled);
  return display(ret.get()) + " " + sb;
}

Result<std::string> Writer::parameters(const DataTypePtr& fd, bool write_enabled) {
  // getParameterListString, without names.
  std::string buf = "(";
  const std::size_t n = fd->parameters.size();
  for (std::size_t i = 0; i < n; ++i) {
    const DataType::Parameter& p = fd->parameters[i];
    if (write_enabled) {
      if (auto r = write(p.type); !r) return std::unexpected(r.error());
    }
    const int length = p.length >= 0 ? p.length : (p.type != nullptr && p.type->kind == Kind::BuiltIn ? builtin_length(*p.type) : -1);
    auto arg = declaration("", p.type, length, write_enabled);
    if (!arg) return arg;
    buf += *arg;
    if (i + 1 < n || fd->varargs) buf += ", ";
  }
  if (fd->varargs) buf += "...";
  if (n == 0 && !fd->varargs) buf += "void";
  return buf + ")";
}

void Writer::write_enum(const DataType& e) {
  const std::string n = display(&e);
  if (n.starts_with("define_") && n.size() > 7 && e.values.size() == 1) {
    out_ += "#define " + n.substr(7) + " " + std::to_string(e.values.front().value) + eol_ + eol_;
    return;
  }
  out_ += "typedef enum " + n + " {";
  if (e.description && !e.description->empty()) out_ += " " + comment(*e.description);
  out_ += eol_;
  for (std::size_t j = 0; j < e.values.size(); ++j) {
    const DataType::EnumValue& v = e.values[j];
    out_ += "    " + v.name + "=" + std::to_string(v.value);
    // StringUtils.isBlank: none, empty or whitespace only.
    if (v.comment && v.comment->find_first_not_of(" \t\r\n\f\v") != std::string::npos) out_ += " " + comment(*v.comment);
    if (j + 1 < e.values.size()) out_ += ",";
    out_ += eol_;
  }
  out_ += "} " + n + ";" + eol_ + eol_;
}

Result<void> Writer::write_typedef(const DataTypePtr& td) {
  const std::string name = display(td.get());
  const DataTypePtr target = typedef_target(td);
  // isIntegral, as it works: one of C's names, or a modifier word beside a space.
  static constexpr std::string_view kIntegral[] = {"char", "short", "int", "long", "long long", "__int64", "float", "double", "long double", "void"};
  static constexpr std::string_view kModifiers[] = {"signed", "unsigned", "const", "static", "volatile", "mutable"};
  if (std::ranges::find(kIntegral, name) != std::end(kIntegral)) return {};
  for (const std::string_view m : kModifiers) {
    if (name.find(std::string(m) + " ") != std::string::npos || name.find(" " + std::string(m)) != std::string::npos) return {};
  }
  const DataTypePtr base = typedef_base(td);
  bool skip = false;
  if (base != nullptr && (base->is_composite() || base->kind == Kind::Enum)) {
    // "typedef struct X X" is written with X.
    if (name == java_name(base.get())) skip = true;
  } else if (is_pointer(base.get()) && name.starts_with("P")) {
    DataTypePtr p = pointee(base);
    if (is_typedef(p.get())) p = typedef_base(p);
    if (p != nullptr && p->is_composite() && java_name(p.get()) == name.substr(1)) skip = true;
  }
  if (skip) by_name_.erase(name);
  // finally: its target written, whichever.
  if (auto r = write(target); !r) return r;
  if (skip) return {};
  if (base != nullptr && base->kind == Kind::Array) {
    DataTypePtr element = base;
    for (int i = 0; element != nullptr && i < 256 && (element->kind == Kind::Array || is_typedef(element.get())); ++i) {
      element = element->kind == Kind::Array ? element->target : typedef_base(element);
    }
    if (element != nullptr && element->is_composite()) {
      if (auto r = write_deferred(); !r) return r;
    }
  }
  auto decl = declaration(name, target, -1, true);
  if (!decl) return std::unexpected(decl.error());
  out_ += "typedef " + *decl + ";" + eol_ + eol_;
  return {};
}


// --- a header a compiler takes ----------------------------------------------------

constexpr std::string_view kKeywords[] = {
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum", "extern", "float", "for", "goto", "if",
    "inline", "int", "long", "register", "restrict", "return", "short", "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
    "unsigned", "void", "volatile", "while", "_Alignas", "_Alignof", "_Atomic", "_Bool", "_Complex", "_Generic", "_Imaginary", "_Noreturn",
    "_Static_assert", "_Thread_local", "alignas", "alignof", "bool", "constexpr", "false", "nullptr", "static_assert", "thread_local", "true",
    "typeof", "typeof_unqual", "_BitInt", "_Decimal32", "_Decimal64", "_Decimal128", "asm", "offsetof", "NULL"};

/// What <stdint.h> and <stddef.h> define, with their size under the program's data organization
/// (0: not an integer of a size to match) and sign.
struct Standard {
  std::string_view name;
  int size;
  bool is_signed;
};

/// The macro a function of any arguments (Ghidra's varargs, no parameters) is written with.
constexpr const char* kAnyArguments = "GERYON_ANY_ARGUMENTS";

/// What C++ keeps for itself besides C's (CHeaderOptions::cpp): its keywords, the alternative
/// tokens and the identifiers with a special meaning.
constexpr std::string_view kCppKeywords[] = {
    "and", "and_eq", "bitand", "bitor", "catch", "char8_t", "char16_t", "char32_t", "class", "compl", "concept", "consteval", "constinit",
    "const_cast", "co_await", "co_return", "co_yield", "decltype", "delete", "dynamic_cast", "explicit", "export", "final", "friend", "import",
    "module", "mutable", "namespace", "new", "noexcept", "not", "not_eq", "operator", "or", "or_eq", "override", "private", "protected", "public",
    "reinterpret_cast", "requires", "static_cast", "template", "this", "throw", "try", "typeid", "typename", "using", "virtual", "wchar_t", "xor",
    "xor_eq"};

class Compilable : public Writer {
 public:
  Compilable(Editor& program, const CHeaderOptions& options) : Writer(program, options), options_(options) {
    guard_ = options_.guard.empty() ? std::string("GERYON_TYPES_H") : options_.guard;
    for (char& ch : guard_) ch = std::isalnum(static_cast<unsigned char>(ch)) != 0 ? static_cast<char>(std::toupper(static_cast<unsigned char>(ch))) : '_';
    if (std::isdigit(static_cast<unsigned char>(guard_.front())) != 0 || guard_.front() == '_') guard_ = "H_" + guard_;
    // The header's own macros: no type takes their names.
    ordinary_.insert(guard_);
    ordinary_.insert(kAnyArguments);
    tags_.insert(guard_);
    tags_.insert(kAnyArguments);
    const auto& o = org_;
    standard_ = {{"int8_t", 1, true},    {"int16_t", 2, true},   {"int32_t", 4, true},          {"int64_t", 8, true},           {"uint8_t", 1, false},
                 {"uint16_t", 2, false}, {"uint32_t", 4, false}, {"uint64_t", 8, false},         {"intptr_t", o.pointer_size, true},
                 {"uintptr_t", o.pointer_size, false}, {"intmax_t", 8, true}, {"uintmax_t", 8, false}, {"size_t", o.pointer_size, false},
                 {"ptrdiff_t", o.pointer_size, true}, {"wchar_t", o.wchar_size, o.wchar_size > 2}, {"max_align_t", 0, false},
                 {"int_least8_t", 0, true}, {"int_least16_t", 0, true}, {"int_least32_t", 0, true}, {"int_least64_t", 0, true},
                 {"uint_least8_t", 0, false}, {"uint_least16_t", 0, false}, {"uint_least32_t", 0, false}, {"uint_least64_t", 0, false},
                 {"int_fast8_t", 0, true}, {"int_fast16_t", 0, true}, {"int_fast32_t", 0, true}, {"int_fast64_t", 0, true},
                 {"uint_fast8_t", 0, false}, {"uint_fast16_t", 0, false}, {"uint_fast32_t", 0, false}, {"uint_fast64_t", 0, false}};
  }

  Result<std::string> write(const std::vector<DataTypePtr>& listed) {
    for (const DataTypePtr& raw : listed) {
      DataTypePtr t = clone_ ? clone(raw) : raw;
      if (t == nullptr) continue;
      if (is_pointer(t.get()) || t->kind == Kind::Array || t->kind == Kind::BitField) {
        need_value(t);
        continue;
      }
      complete(t);
    }
    const std::string& guard = guard_;
    const std::string& n = eol_;
    std::string out = "/* Data types as C, written by Geryon's Export C Header as a header a compiler takes. Each type's" + n +
                      "   size and each member's offset are asserted as the program's data organization lays them out:" + n +
                      "   compile it for that architecture. */" + n + n;
    out += "#ifndef " + guard + n + "#define " + guard + n + n + "#include <stddef.h>" + n + "#include <stdint.h>" + n + n;
    if (any_arguments_) {
      out += "/* A function of any arguments: C23's (...), which C before it says with (). */" + n + "#if defined(__STDC_VERSION__) && __STDC_VERSION__ > 201710L" +
             n + "#define " + kAnyArguments + " ..." + n + "#else" + n + "#define " + kAnyArguments + n + "#endif" + n + n;
    }
    out += body_;
    if (!asserts_.empty()) {
      out += n + "/* The layout the program's data organization gives them. */" + n;
      for (const std::string& a : asserts_) out += a + n;
    }
    out += n + "#endif /* " + guard + " */" + n;
    return out;
  }
  /// After write(): `name` declared as being of `t`, as the header names it.
  std::string declaration(const DataTypePtr& t, const std::string& name) { return decl(t, name); }

 private:
  TypeMaker& maker() {
    if (maker_ == nullptr) maker_ = std::make_unique<TypeMaker>(e_);
    return *maker_;
  }
  int size_of(const DataType& t) { return is_bad(&t) ? 0 : maker().length(t); }

  /// An identifier C takes: other characters made underscores, a keyword or a standard name with
  /// an underscore after it, one the implementation has with the prefix before it, unique
  /// in its space.
  std::string identifier(std::string_view raw, std::set<std::string>& space, const std::set<std::string>* also = nullptr) {
    std::string base;
    for (const char ch : raw) base += std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_' ? ch : '_';
    if (base.empty()) base = "_";
    if (std::isdigit(static_cast<unsigned char>(base.front())) != 0) base = "_" + base;
    // C11 7.1.3: __x and _X anywhere, and _x at file scope (a tag, a type, an enumerator), are the
    // implementation's, which its headers define (glibc's __fsid_t, __WORDSIZE, _FEATURES_H; a
    // compiler's __x86_64__).
    const bool file_scope = &space == &tags_ || &space == &ordinary_;
    const bool reserved = base.size() > 1 && base[0] == '_' &&
                          (base[1] == '_' || std::isupper(static_cast<unsigned char>(base[1])) != 0 || file_scope);
    if (reserved && !options_.reserved_prefix.empty()) {
      base = options_.reserved_prefix + base;
    } else if (std::ranges::find(kKeywords, base) != std::end(kKeywords) || standard(base) != nullptr || standard_macro(base) ||
               (options_.cpp && std::ranges::find(kCppKeywords, base) != std::end(kCppKeywords))) {
      base += "_";
    }
    std::string name = base;
    for (int k = 2; space.contains(name) || (also != nullptr && also->contains(name)); ++k) name = base + "_" + std::to_string(k);
    space.insert(name);
    return name;
  }
  /// A macro <stdint.h> or <stddef.h> defines (INT16_MAX, UINT64_C, SIZE_MAX and the rest).
  static bool standard_macro(std::string_view name) {
    static constexpr std::string_view kWhole[] = {"SIZE_MAX", "PTRDIFF_MIN", "PTRDIFF_MAX", "WCHAR_MIN", "WCHAR_MAX", "WINT_MIN", "WINT_MAX",
                                                  "SIG_ATOMIC_MIN", "SIG_ATOMIC_MAX", "INTPTR_MIN", "INTPTR_MAX", "UINTPTR_MAX", "INTMAX_MIN",
                                                  "INTMAX_MAX", "UINTMAX_MAX", "INTMAX_C", "UINTMAX_C"};
    if (std::ranges::find(kWhole, name) != std::end(kWhole)) return true;
    // INTn_MIN, INTn_MAX, UINTn_MAX, INTn_C, UINTn_C, INT_LEASTn_..., INT_FASTn_... and their U forms.
    std::string_view rest = name;
    if (rest.starts_with("U")) rest.remove_prefix(1);
    if (!rest.starts_with("INT")) return false;
    rest.remove_prefix(3);
    if (rest.starts_with("_LEAST")) rest.remove_prefix(6);
    else if (rest.starts_with("_FAST")) rest.remove_prefix(5);
    for (const std::string_view width : {"8", "16", "32", "64"}) {
      if (!rest.starts_with(width)) continue;
      const std::string_view tail = rest.substr(width.size());
      return tail == "_MIN" || tail == "_MAX" || tail == "_C";
    }
    return false;
  }
  const Standard* standard(std::string_view name) const {
    for (const Standard& s : standard_) {
      if (s.name == name) return &s;
    }
    return nullptr;
  }
  /// An integer's size and sign through typedefs: none for another kind.
  std::optional<std::pair<int, bool>> integer_of(const DataTypePtr& t) {
    const DataTypePtr base = typedef_base(t);
    if (base == nullptr || base->kind != Kind::BuiltIn || base->builtin == nullptr || builtin_kind(base.get()) != "builtin") return std::nullopt;
    const std::string_view cls = simple_class(*base->builtin);
    // WideCharDataType is the C type of its size, signed (getCTypeDeclaration); the fixed ones aren't.
    if (cls == "WideCharDataType") return std::pair{size_of(*base), true};
    if (cls == "WideChar16DataType" || cls == "WideChar32DataType") return std::pair{size_of(*base), false};
    if (base->builtin->is_signed < 0) return std::nullopt;
    return std::pair{size_of(*base), base->builtin->is_signed == 1};
  }

  /// The C name of a named type, the standard one where it's the same integer, by size and sign.
  std::string name_of_type(const DataTypePtr& t) {
    const std::string key = path(*t);
    if (const auto it = names_.find(key); it != names_.end()) return it->second;
    const std::string raw = t->kind == Kind::BuiltIn && t->builtin != nullptr ? std::string(t->builtin->name) : t->name;
    std::string name;
    if (const Standard* s = standard(raw); s != nullptr && s->size > 0) {
      if (const auto i = integer_of(t); i && i->first == s->size && (i->second == s->is_signed || raw == "wchar_t")) name = raw;
    }
    // A structure's or union's tag is a typedef's name too (typedef struct X X), so free in both.
    if (name.empty()) name = t->is_composite() ? identifier(raw, tags_, &ordinary_) : identifier(raw, ordinary_);
    if (t->is_composite()) ordinary_.insert(name);  // its typedef of the same name
    names_[key] = name;
    return name;
  }
  bool standard_here(const DataTypePtr& t) {
    const std::string raw = t->kind == Kind::BuiltIn && t->builtin != nullptr ? std::string(t->builtin->name) : t->name;
    return standard(raw) != nullptr && name_of_type(t) == raw;
  }

  static std::string fixed(int size, bool is_signed) { return std::string(is_signed ? "int" : "uint") + std::to_string(8 * size) + "_t"; }

  /// A built-in's C spelling: C's own for its own names, else a typedef of the fixed-width (or
  /// floating) type of its size, made when first used.
  std::string builtin_spelling(const DataTypePtr& t) {
    const compat::BuiltinType& b = *t->builtin;
    const std::string_view cls = simple_class(b);
    static constexpr std::string_view kOwn[] = {"char", "short", "int", "long", "void", "float", "double"};
    const std::string name(b.name);
    if (std::ranges::find(kOwn, b.name) != std::end(kOwn)) return name;
    if (builtin_kind(t.get()) == "pointer") {
      const int size = size_of(*t);
      return size == org_.pointer_size ? std::string("void *") : fixed(size, false);
    }
    if (standard(name) != nullptr && standard_here(t)) return name;
    const std::string key = path(*t);
    if (const auto it = aliases_.find(key); it != aliases_.end()) return it->second;
    const Special sp = special(t.get());
    const int size = sp.dynamic ? 1 : size_of(*t);
    std::string target;
    if (cls == "Float2DataType") {
      target = "uint16_t";
    } else if (cls.starts_with("Float") || cls == "LongDoubleDataType") {
      target = size == 4 ? "float" : size == 8 ? "double" : "long double";
    } else if ((size == 1 || size == 2 || size == 4 || size == 8) && (b.is_signed >= 0 || cls.starts_with("Undefined") || cls == "BooleanDataType" ||
                                                                     cls.starts_with("WideChar") || cls == "ByteDataType" || cls == "WordDataType" ||
                                                                     cls == "DWordDataType" || cls == "QWordDataType")) {
      target = fixed(size, b.is_signed == 1);
    } else if (sp.dynamic && !sp.replacement.empty()) {
      target = "uint8_t";
    } else {
      target = "struct { uint8_t bytes[" + std::to_string(std::max(size, 1)) + "]; }";
      byte_aliases_.insert(key);
    }
    const std::string alias = name_of_type(t);
    aliases_[key] = alias;
    body_ += "typedef " + target + " " + alias + ";" + eol_;
    if (size > 0 && !sp.dynamic) assert_size(alias, size);
    return alias;
  }

  void assert_size(const std::string& c_type, int size) {
    asserts_.push_back(std::string(options_.cpp ? "static_assert" : "_Static_assert") + "(sizeof(" + c_type + ") == " + std::to_string(size) + ", \"" + c_type + " is " + std::to_string(size) + " bytes\");");
  }
  /// A comment's text with what would end it broken up.
  static std::string commented(std::string text) {
    for (std::size_t at = text.find("*/"); at != std::string::npos; at = text.find("*/", at + 2)) text.replace(at, 2, "* /");
    return text;
  }

  // --- what each type needs before it --------------------------------------------------------

  /// Used by value: complete, through arrays (a pointer's target need only be declared).
  /// The type as the program lays it out (DataType.clone(dtm), wherever it's met).
  DataTypePtr here(const DataTypePtr& t) { return clone_ && t != nullptr ? clone(t) : t; }

  void need_value(DataTypePtr t) {
    t = here(t);
    for (int i = 0; t != nullptr && t->kind == Kind::Array && i < 64; ++i) t = here(t->target);
    if (t == nullptr || t->kind == Kind::Default || is_bad(t.get())) return;
    if (t->kind == Kind::BitField) return need_value(bitfield_base(*t));
    if (is_pointer(t.get())) return need_pointer(pointee(t));
    complete(t);
    // A typedef used by value: what it names complete too.
    if (is_typedef(t.get())) need_value(typedef_target(t));
  }
  /// A pointer's target: declared, or complete where it's an array (of complete elements).
  void need_pointer(DataTypePtr t) {
    t = here(t);
    if (t == nullptr) return;
    if (t->kind == Kind::Array) return need_value(t);
    declare(t);
  }
  void declare(DataTypePtr t) {
    t = here(t);
    if (t == nullptr || t->kind == Kind::Default || is_bad(t.get())) return;
    if (is_pointer(t.get())) return need_pointer(pointee(t));
    if (t->kind == Kind::Array) return need_value(t);
    if (!t->is_composite()) return complete(t);
    const std::string key = path(*t);
    if (declared_.contains(key)) return;
    declared_.insert(key);
    const std::string kind = t->kind == Kind::Structure ? "struct" : "union";
    const std::string tag = name_of_type(t);
    body_ += "typedef " + kind + " " + tag + " " + tag + ";" + eol_;
  }
  void complete(DataTypePtr t) {
    t = here(t);
    if (t == nullptr || t->kind == Kind::Default || is_bad(t.get())) return;
    const std::string key = path(*t);
    if (completed_.contains(key) || started_.contains(key)) return;
    started_.insert(key);
    if (t->is_composite()) {
      declare(t);
      for (const DataType::Component& c : t->components) {
        if (c.type == nullptr || is_bad(c.type.get())) continue;
        const Special sp = special(c.type.get());
        if (sp.dynamic) {
          if (!sp.replacement.empty()) (void)builtin_spelling(builtin_named(sp.replacement));
          continue;
        }
        need_value(c.type);
      }
      emit_composite(t);
    } else if (t->kind == Kind::Enum) {
      emit_enum(t);
    } else if (is_typedef(t.get())) {
      // A typedef needs what it names declared (a structure's may still be incomplete); an array
      // of something, that complete.
      const DataTypePtr target = typedef_target(t);
      if (is_pointer(target.get())) {
        need_pointer(pointee(target));
      } else if (target != nullptr && target->kind == Kind::Array) {
        need_value(target);
      } else {
        declare(target);
      }
      emit_typedef(t, target);
    } else if (t->kind == Kind::Function) {
      const auto need = [&](const DataTypePtr& p) {
        if (p == nullptr) return;
        if (is_pointer(p.get())) return need_pointer(pointee(p));
        declare(p);
      };
      need(t->target);
      for (const DataType::Parameter& p : t->parameters) need(p.type);
      emit_function(t);
    } else if (t->kind == Kind::BuiltIn && t->builtin != nullptr) {
      (void)builtin_spelling(t);
    }
    completed_.insert(key);
  }

  // --- declarations ---------------------------------------------------------------------------

  /// `name` declared as being of `t`.
  std::string decl(DataTypePtr t, const std::string& name) {
    t = here(t);
    const auto with = [&](const std::string& type) { return name.empty() ? type : type.ends_with("*") ? type + name : type + " " + name; };
    if (t == nullptr || t->kind == Kind::Default || is_bad(t.get())) return with("uint8_t");
    if (is_pointer(t.get())) {
      const int size = size_of(*t);
      const DataTypePtr to = pointee(t);
      if (size != org_.pointer_size) return with(fixed(size, false)) + " /* a pointer of " + std::to_string(size) + " bytes */";
      if (to == nullptr) return with("void *");
      const std::string inner = to->kind == Kind::Array ? "(*" + name + ")" : "*" + name;
      return decl(to, inner);
    }
    switch (t->kind) {
      case Kind::Array:
        // An outermost array of no elements is C's incomplete one (ISO C has no [0]): a typedef of
        // it and a pointer to it are C.
        if (t->count == 0 && !name.ends_with("]")) return decl(t->target, name + "[]");
        return decl(t->target, name + "[" + std::to_string(t->count) + "]");
      case Kind::BuiltIn: return with(builtin_spelling(t));
      case Kind::Structure: return with("struct " + name_of_type(t));
      case Kind::Union: return with("union " + name_of_type(t));
      case Kind::BitField: return decl(bitfield_base(*t), name);
      default: return with(name_of_type(t));  // a typedef, an enum or a function definition
    }
  }

  /// The alignment C gives `t` as this header writes it, which in a packed composite
  /// must be the program's for C's layout to be its.
  int c_alignment(DataTypePtr t) {
    t = here(t);
    for (int i = 0; t != nullptr && i < 64 && (t->kind == Kind::Array || is_typedef(t.get())); ++i) {
      t = here(t->kind == Kind::Array ? t->target : typedef_target(t));
    }
    if (t == nullptr || t->kind == Kind::Default || is_bad(t.get())) return 1;
    if (t->kind == Kind::BitField) return c_alignment(bitfield_base(*t));
    if (t->is_composite()) {
      const auto it = c_align_.find(path(*t));
      return it != c_align_.end() ? it->second : std::max(1, maker().alignment(*t));
    }
    if (t->kind == Kind::BuiltIn && byte_aliases_.contains(path(*t))) return 1;
    return std::max(1, maker().alignment(*t));
  }

  /// A composite's body as C. Packed, it's C's own layout under #pragma pack, which is false
  /// where it isn't the program's: a member C aligns less than the program does, or a minimum
  /// alignment more than its members give. _Alignas can't say it: #pragma pack caps it in GCC and
  /// Clang but not in MSVC, so a type it aligns is laid out differently in packed composites. Not
  /// packed (`explicit_layout`), it's laid out by its offsets, packing 1, bit-fields as the bytes
  /// they use, which every compiler lays out alike.
  struct Laid {
    std::string text;
    std::vector<std::string> asserts;
    int alignment = 1;  ///< what C gives it
  };
  bool lay_out(const DataTypePtr& c, bool explicit_layout, Laid& out) {
    const bool structure = c->kind == Kind::Structure;
    const std::string type = std::string(structure ? "struct " : "union ") + name_of_type(c);
    const int k = c->packing;  // -1 not packed, 0 the compiler's, else #pragma pack's
    const int min_n = c->min_alignment == 0 ? 0 : c->min_alignment > 0 ? c->min_alignment : org_.machine_alignment;
    const std::string& n = eol_;
    std::set<std::string> fields;
    std::string text;
    if (c->description && !c->description->empty()) text += "/* " + commented(*c->description) + " */" + n;
    if (explicit_layout) {
      text += "#pragma pack(push, 1)" + n;
    } else if (k > 0) {
      text += "#pragma pack(push, " + std::to_string(k) + ")" + n;
    }
    text += type + " {" + n;
    const auto cap = [&](int a) { return k > 0 ? std::min(a, k) : a; };
    int members = 0;
    int pending = 0;  // a zero-length member's alignment, which the next one starts at (packed)
    bool ok = true;
    int c_max = 1;  // the alignment C gives it (packed)
    // A member: packed, laid out as `type` (none: bytes), C's alignment of it the program's.
    struct As {
      DataTypePtr type;
      bool bits = false;  ///< a bit-field of `type`, which C aligns as the program does
      bool plain = false;
    };
    const auto add = [&](const std::string& line, const As& as = {}) {
      if (!explicit_layout && !as.plain) {
        int want = pending > 1 ? cap(pending) : 1;
        int have = 1;
        if (as.type != nullptr) {
          have = cap(c_alignment(as.type));
          if (!as.bits) want = std::max(want, cap(std::max(1, maker().alignment(*as.type))));
        }
        if (want > have) ok = false;
        c_max = std::max(c_max, have);
      }
      pending = 0;
      text += "    " + line + n;
      ++members;
    };
    const auto note = [&](const std::string& line) { text += "    /* " + commented(line) + " */" + n; };
    const auto assert_at = [&](const std::string& member, int offset) {
      out.asserts.push_back(std::string(options_.cpp ? "static_assert" : "_Static_assert") + "(offsetof(" + type + ", " + member + ") == " + std::to_string(offset) + ", \"" + type + "." + member +
                            " is at " + std::to_string(offset) + "\");");
    };
    const auto field_name = [&](const DataType::Component& m) {
      std::string raw = m.name.value_or("");
      if (raw.empty()) {
        raw = "field" + std::to_string(m.ordinal);
        if (structure) {
          char hex[32];
          std::snprintf(hex, sizeof hex, "_0x%x", static_cast<unsigned>(m.offset));
          raw += hex;
        }
      }
      return identifier(raw, fields);
    };
    const auto pad = [&](int from, int to) {
      if (to <= from) return;
      char hex[32];
      std::snprintf(hex, sizeof hex, "_pad_0x%x", static_cast<unsigned>(from));
      add("uint8_t " + identifier(hex, fields) + "[" + std::to_string(to - from) + "];");
    };
    // A member's comment, as Ghidra's output has it after the member.
    const auto has_comment = [](const DataType::Component& m) { return m.comment && m.comment->find_first_not_of(" \t\r\n") != std::string::npos; };
    const auto commented_after = [&](const DataType::Component& m) { return has_comment(m) ? " /* " + commented(*m.comment) + " */" : std::string(); };
    const auto bits_comment = [&](const DataType::Component& m) {
      const DataTypePtr base = bitfield_base(*m.type);
      return (m.name.value_or("").empty() ? std::string("(no name)") : *m.name) + ": " + display(base.get()) + ":" + std::to_string(m.type->bit_size) +
             " at bit " + std::to_string(m.type->bit_offset) + " of byte " + std::to_string(m.offset) + (has_comment(m) ? "; " + *m.comment : std::string());
    };
    std::vector<DataType::Component> parts = c->components;
    std::ranges::stable_sort(parts, {}, &DataType::Component::ordinal);
    const int length = c->zero_length() ? 0 : c->length;
    if (explicit_layout) {
      // Laid out by its offsets, bit-fields as the bytes they use.
      int at = 0;
      int widest = 0;  // a union's
      for (const DataType::Component& m : parts) {
        const bool bits = m.type != nullptr && m.type->kind == Kind::BitField;
        const int end = m.offset + m.length;
        if (bits) {
          if (m.length == 0) {
            note(bits_comment(m) + ", of no length");  // a packed composite's zero-width one
            continue;
          }
          if (!structure) {
            add("uint8_t " + field_name(m) + "_bits[" + std::to_string(std::max(m.length, 1)) + "]; /* " + commented(bits_comment(m)) + " */");
            widest = std::max(widest, std::max(m.length, 1));
            continue;
          }
          if (m.offset >= at) {
            pad(at, m.offset);
            char hex[32];
            std::snprintf(hex, sizeof hex, "_bits_0x%x", static_cast<unsigned>(m.offset));
            add("uint8_t " + identifier(hex, fields) + "[" + std::to_string(std::max(m.length, 1)) + "]; /* " + commented(bits_comment(m)) + " */");
            at = m.offset + std::max(m.length, 1);
          } else if (end > at) {
            char hex[32];
            std::snprintf(hex, sizeof hex, "_bits_0x%x", static_cast<unsigned>(at));
            add("uint8_t " + identifier(hex, fields) + "[" + std::to_string(end - at) + "]; /* " + commented(bits_comment(m)) + " */");
            at = end;
          } else {
            note(bits_comment(m) + ", in the bytes before");
          }
          continue;
        }
        const std::string name = field_name(m);
        if (m.length == 0) {
          note(decl(m.type, name) + "; of no length" + (has_comment(m) ? "; " + *m.comment : std::string()));
          continue;
        }
        if (structure && m.offset < at) {
          note(decl(m.type, name) + "; over the bytes before");
          continue;
        }
        if (structure) pad(at, m.offset);
        const Special sp = special(m.type.get());
        if (is_bad(m.type.get()) || sp.dynamic || m.type == nullptr || m.type->kind == Kind::Default || size_of(*m.type) != m.length) {
          std::string why = m.type == nullptr || m.type->kind == Kind::Default ? std::string() : " /* " + commented(display(m.type.get())) + " */";
          add("uint8_t " + name + "[" + std::to_string(m.length) + "];" + why + commented_after(m));
        } else {
          add(decl(m.type, name) + ";" + commented_after(m));
        }
        if (structure) assert_at(name, m.offset);
        if (structure) at = std::max(at, end);
        widest = std::max(widest, m.length);
      }
      if (structure) {
        pad(at, length);
      } else if (members > 0 && length > widest) {
        // A packed union laid out so: its length the program's alignment rounds it to.
        add("uint8_t " + identifier("_pad", fields) + "[" + std::to_string(length) + "];");
      }
    } else {
      for (const DataType::Component& m : parts) {
        const bool bits = m.type != nullptr && m.type->kind == Kind::BitField;
        if (bits) {
          const DataTypePtr base_type = bitfield_base(*m.type);
          const std::string base = decl(base_type, "");
          if (m.type->bit_size == 0) {
            add(base + " : 0;" + commented_after(m), {base_type, true});
          } else {
            add(base + " " + field_name(m) + " : " + std::to_string(std::min(m.type->bit_size, 8 * std::max(1, size_of(*base_type)))) + ";" + commented_after(m),
                {base_type, true});
          }
          continue;
        }
        const std::string name = field_name(m);
        if (m.length == 0) {
          // Of no length, but aligned as its type is (what follows starts there).
          note(decl(m.type, name) + "; of no length" + (has_comment(m) ? "; " + *m.comment : std::string()));
          if (m.type != nullptr) pending = std::max(pending, maker().alignment(*m.type));
          continue;
        }
        const Special sp = special(m.type.get());
        if (is_bad(m.type.get()) || sp.dynamic) {
          add("uint8_t " + name + "[" + std::to_string(m.length) + "]; /* " + commented(display(m.type.get())) + " */" + commented_after(m));
        } else {
          add(decl(m.type, name) + ";" + commented_after(m), {m.type});
        }
        if (structure) assert_at(name, m.offset);
      }
    }
    if (members == 0) {
      // A placeholder for C, which takes no empty structure: of Ghidra's length 1, so not aligned.
      pending = 0;
      add("uint8_t _empty;", {nullptr, false, true});
      out.alignment = 1;
      // Of Ghidra's length 1, aligned as the program aligns it: C's 1 is that only so.
      if (!explicit_layout && std::max(1, maker().alignment(*c)) != 1) ok = false;
    } else if (explicit_layout) {
      out.alignment = 1;
    } else {
      // A minimum alignment more than its members give, or C's alignment not the program's.
      if (min_n > c_max || std::max(1, maker().alignment(*c)) != c_max || pending > 1) ok = false;
      out.alignment = c_max;
    }
    text += "};" + n;
    if (explicit_layout || k > 0) text += "#pragma pack(pop)" + n;
    out.text = std::move(text);
    return ok;
  }

  void emit_composite(const DataTypePtr& c) {
    // Packed, C's own layout; else, or where that isn't the program's, laid out by its offsets.
    Laid laid;
    if (c->packing < 0 || !lay_out(c, false, laid)) {
      laid = {};
      (void)lay_out(c, true, laid);
    }
    body_ += eol_ + laid.text;
    for (std::string& a : laid.asserts) asserts_.push_back(std::move(a));
    assert_size(std::string(c->kind == Kind::Structure ? "struct " : "union ") + name_of_type(c), size_of(*c));
    c_align_[path(*c)] = laid.alignment;
  }

  void emit_enum(const DataTypePtr& e) {
    const std::string name = name_of_type(e);
    const bool negative = std::ranges::any_of(e->values, [](const DataType::EnumValue& v) { return v.value < 0; });
    const int size = e->length == 1 || e->length == 2 || e->length == 4 || e->length == 8 ? e->length : 8;
    const std::string& n = eol_;
    std::string text = n;
    if (e->description && !e->description->empty()) text += "/* " + commented(*e->description) + " */" + n;
    text += "typedef " + fixed(size, negative) + " " + name + ";" + n;
    const bool fit = std::ranges::all_of(e->values, [](const DataType::EnumValue& v) { return v.value >= INT32_MIN && v.value <= INT32_MAX; });
    if (!e->values.empty()) {
      if (fit) {
        text += "enum {" + n;
        for (std::size_t i = 0; i < e->values.size(); ++i) {
          const DataType::EnumValue& v = e->values[i];
          text += "    " + identifier(v.name, ordinary_) + " = " + std::to_string(v.value) + (i + 1 < e->values.size() ? "," : "");
          if (v.comment && v.comment->find_first_not_of(" \t\r\n") != std::string::npos) text += " /* " + commented(*v.comment) + " */";
          text += n;
        }
        text += "};" + n;
      } else {
        for (const DataType::EnumValue& v : e->values) {
          const std::string value = v.value == INT64_MIN ? std::string("(-9223372036854775807LL - 1)") : std::to_string(v.value) + "LL";
          text += "#define " + identifier(v.name, ordinary_) + " ((" + name + ")" + value + ")" + n;
        }
      }
    }
    body_ += text;
    assert_size(name, size);
  }

  void emit_typedef(const DataTypePtr& td, const DataTypePtr& target) {
    if (standard_here(td)) return;  // the standard one
    const std::string name = name_of_type(td);
    body_ += "typedef " + decl(target, name) + ";" + eol_;
    const DataTypePtr base = typedef_base(td);
    if (base != nullptr && base->kind != Kind::Function && !base->zero_length() && !special(base.get()).dynamic && !is_bad(base.get())) {
      const int size = size_of(*td);
      if (size > 0) assert_size(name, size);
    }
  }

  void emit_function(const DataTypePtr& f) {
    const std::string name = name_of_type(f);
    std::string params;
    std::set<std::string> names;
    for (const DataType::Parameter& p : f->parameters) {
      if (!params.empty()) params += ", ";
      params += decl(p.type, p.name ? identifier(*p.name, names) : std::string());
    }
    if (f->varargs && params.empty()) {
      // Any arguments: C23's (...), which C before it says with ().
      params = kAnyArguments;
      any_arguments_ = true;
    } else if (f->varargs) {
      params += ", ...";
    }
    if (params.empty()) params = "void";
    const DataTypePtr ret = f->target;
    const std::string returned = ret == nullptr || ret->kind == Kind::Default || ret->kind == Kind::Array || ret->kind == Kind::Function
                                     ? "void " + name + "(" + params + ")"
                                     : decl(ret, name + "(" + params + ")");
    body_ += "typedef " + returned + ";" + eol_;
  }

  const CHeaderOptions& options_;
  std::vector<Standard> standard_;
  std::string body_;
  std::vector<std::string> asserts_;
  std::map<std::string, std::string> names_;    ///< by path
  std::map<std::string, std::string> aliases_;  ///< built-ins' typedefs made, by path
  std::set<std::string> byte_aliases_;            ///< built-ins made a structure of bytes, by path
  std::map<std::string, int> c_align_;          ///< composites' alignment in C, by path
  std::set<std::string> ordinary_, tags_;
  std::set<std::string> declared_, started_, completed_;  ///< by path
  std::string guard_;
  bool any_arguments_ = false;  ///< kAnyArguments used
};

// --- ISF --------------------------------------------------------------------------

/// IsfDataTypeWriter (Ghidra's Export Data Types (ISF)): the types as Volatility's Intermediate
/// Symbol Format, under the program's data organization, with the program's metadata and symbols.
/// What Gson leaves out is left out: the fields marked @Exclude (every object's name, location and
/// settings) and nulls.
class IsfWriter : public Writer {
 public:
  using json = nlohmann::ordered_json;
  IsfWriter(Editor& program, const IsfOptions& options) : Writer(program, CHeaderOptions{}), options_(options) {
    if (maker_ == nullptr) maker_ = std::make_unique<TypeMaker>(e_);
  }

  Result<std::string> write(std::vector<DataTypePtr> listed) {
    json root;
    // genMetadata, genTypes, genSymbols; then the root's sections in that order.
    json metadata = json::object();
    gen_metadata(metadata);
    if (listed.empty()) {
      // getAllDataTypes, and the two singletons: "pointer" and "undefined", each a default pointer.
      auto all = all_types();
      if (!all) return std::unexpected(all.error());
      listed = std::move(*all);
      base_types_["pointer"] = typedef_pointer(nullptr);
      base_types_["undefined"] = typedef_pointer(nullptr);
    }
    // By path name, sorted (a later type of one path replaces an earlier, as the HashMap does).
    std::map<std::string, DataTypePtr> by_path;
    for (const DataTypePtr& t : listed) {
      if (t != nullptr) by_path[path(*t)] = t;
    }
    std::vector<std::string> keys;
    for (const auto& [k, t] : by_path) keys.push_back(k);
    std::ranges::sort(keys, [](const std::string& a, const std::string& b) { return java_char::utf16(a) < java_char::utf16(b); });
    process(by_path, keys);
    if (!deferred_keys_.empty()) process(by_path, std::vector<std::string>(deferred_keys_));
    if (options_.symbols) {
      if (auto r = gen_symbols(); !r) return std::unexpected(r.error());
    }
    root["metadata"] = std::move(metadata);
    root["base_types"] = std::move(base_types_);
    root["user_types"] = std::move(user_types_);
    root["enums"] = std::move(enums_);
    root["symbols"] = std::move(symbols_);
    return root.dump(2) + "\n";
  }

 private:
  Result<std::vector<DataTypePtr>> all_types() {
    std::vector<DataTypePtr> out;
    const program::DataTypeManager& types = e_.types();
    for (const program::DataTypeRecord* r : types.listed()) {
      auto t = archive_type(types, r->id, made_);
      if (!t) return std::unexpected(t.error());
      out.push_back(*t);
    }
    return out;
  }

  // What IsfUtilities says of a type.
  [[nodiscard]] static bool is_integer(const DataType* t) { return t != nullptr && t->kind == Kind::BuiltIn && t->builtin != nullptr && compat::is_integer(*t->builtin); }
  [[nodiscard]] static std::string_view repr(const DataType* t) { return t != nullptr && t->kind == Kind::BuiltIn && t->builtin != nullptr ? t->builtin->repr : std::string_view(); }
  [[nodiscard]] static std::string_view cls(const DataType* t) {
    return t != nullptr && t->kind == Kind::BuiltIn && t->builtin != nullptr ? simple_class(*t->builtin) : std::string_view();
  }
  [[nodiscard]] static bool is_undefined(const DataType* t) {
    const std::string_view c = cls(t);
    return c.starts_with("Undefined") && c.ends_with("DataType");
  }
  [[nodiscard]] bool is_base(const DataType* t) const {
    // isBaseDataType.
    if (t == nullptr) return false;
    if (is_integer(t) || repr(t) == "AbstractFloatDataType" || repr(t) == "AbstractComplexDataType" || repr(t) == "AbstractStringDataType") return true;
    return is_pointer(t) || cls(t) == "VoidDataType" || is_undefined(t);
  }
  [[nodiscard]] std::string builtin_kind_of(const DataType* t) const {
    // getBuiltInKind.
    if (is_integer(t)) return t->name;
    if (repr(t) == "AbstractFloatDataType") return "float";
    if (repr(t) == "AbstractComplexDataType") return "complex";
    if (repr(t) == "AbstractStringDataType") return "char";
    if (t != nullptr && t->kind == Kind::BuiltIn && is_pointer(t)) return "pointer";  // PointerDataType and its sized kin
    if (cls(t) == "VoidDataType" || is_undefined(t)) return "void";
    return "char";
  }
  [[nodiscard]] std::string kind_of(const DataType* t) const {
    // getKind.
    if (t == nullptr) return "UNKNOWN";
    switch (t->kind) {
      case Kind::Array: return "array";
      case Kind::Structure: return "struct";
      case Kind::Union: return "union";
      case Kind::BuiltIn: return "base";
      case Kind::Pointer: return "pointer";
      case Kind::Enum: return "enum";
      case Kind::Typedef: return "typedef";
      case Kind::Function: return "function";
      case Kind::BitField: return "bitfield";
      case Kind::Default: return "base";
    }
    return "UNKNOWN";
  }
  [[nodiscard]] int length_of(const DataType& t) {
    if (t.kind == Kind::BuiltIn) return builtin_length(t);
    return maker_->length(t);
  }
  [[nodiscard]] static bool language_length(const DataType* t) {
    // hasLanguageDependantLength: a pointer of the default size.
    if (t == nullptr) return false;
    if (t->kind == Kind::Pointer) return t->length < 0;
    return cls(t) == "PointerDataType";
  }
  [[nodiscard]] std::string endian() const { return org_.big_endian ? "big" : "little"; }
  [[nodiscard]] static bool is_conflict(const DataType& t) { return t.name.find(".conflict") != std::string::npos; }

  /// IsfUtilities.getBaseDataType: arrays, pointers and bit-fields taken off; a pointer to
  /// nothing gives none.
  [[nodiscard]] DataTypePtr isf_base(DataTypePtr t) { return base_of(std::move(t)); }

  /// IsfTypedefPointer: a typedef of a pointer, or (with none) PointerDataType's default.
  json typedef_pointer(const DataType* td) {
    const DataType* ptr = td != nullptr ? typedef_base(std::const_pointer_cast<DataType>(td->target)).get() : nullptr;
    json out = json::object();
    const int size = ptr == nullptr || language_length(ptr) ? -1 : length_of(*ptr);
    out["size"] = size;
    out["kind"] = "typedef";
    out["endian"] = endian();
    json type = json::object();
    type["size"] = size;
    type["kind"] = "pointer";
    type["endian"] = endian();
    out["type"] = std::move(type);
    return out;
  }

  /// getObjectDataType: how a type referred to is shown.
  json reference(const DataTypePtr& t, int component_offset) {
    if (t == nullptr) return json{{"kind", "base"}, {"name", "void"}};
    const DataTypePtr base = isf_base(t);
    if (base != t) {
      if (t->kind == Kind::Array) {
        json out = json::object();
        out["kind"] = "array";
        out["count"] = t->count;
        out["subtype"] = reference(t->target, -1);
        return out;
      }
      if (t->kind == Kind::BitField) {
        json out = json::object();
        out["kind"] = "bitfield";
        out["bit_length"] = t->bit_size;
        out["bit_position"] = component_offset % 4 * 8 + t->bit_offset;
        out["type"] = reference(bitfield_base(*t), -1);
        return out;
      }
      json out = json::object();
      out["kind"] = kind_of(t.get());
      out["subtype"] = reference(base, -1);
      return out;
    }
    if (is_conflict(*t)) {
      const std::string p = path(*t);
      if (std::ranges::find(deferred_keys_, p) == deferred_keys_.end()) deferred_keys_.push_back(p);
    }
    json out = json::object();
    out["kind"] = kind_of(t.get());
    out["size"] = t->kind == Kind::Default ? 1 : length_of(*t);
    return out;
  }

  /// getObjectTypeDeclaration: a component's type.
  std::optional<json> declaration_of(const DataType::Component& c) {
    const DataTypePtr& t = c.type;
    const Special s = special(t.get());
    if (s.dynamic) {
      if (s.can_specify_length && !s.replacement.empty()) {
        if (const DataTypePtr rep = builtin_named(s.replacement)) {
          const int element = length_of(*rep);
          if (element > 0) {
            json out = json::object();
            out["kind"] = "array";
            out["count"] = (c.length + element - 1) / element;
            out["subtype"] = reference(rep, -1);
            return out;
          }
        }
      }
      return std::nullopt;
    }
    const DataTypePtr base = isf_base(t);
    if (base != nullptr && base->kind == Kind::Function) {
      json out = json::object();
      out["kind"] = "pointer";
      out["subtype"] = json{{"kind", "function"}};
      return out;
    }
    return reference(t, c.offset);
  }

  /// getIsfObject: a type as a top-level entry; none where Ghidra writes none.
  std::optional<json> object_of(DataTypePtr t) {
    if (t == nullptr) return std::nullopt;
    if (t->kind == Kind::Pointer || t->kind == Kind::Array || (t->kind == Kind::BuiltIn && is_pointer(t.get()))) {
      // IsfTypedObject.
      json out = json::object();
      out["kind"] = kind_of(t.get());
      out["size"] = language_length(t.get()) ? -1 : length_of(*t);
      out["type"] = reference(isf_base(t), -1);
      return out;
    }
    if (options_.other_manager) t = clone(t);
    // resolve: a path met before is the object made for it.
    const std::string p = path(*t);
    if (const auto it = objects_.find(p); it != objects_.end()) return it->second;
    const Special s = special(t.get());
    if (s.dynamic) {
      if (s.replacement.empty()) return std::nullopt;
      return object_of(builtin_named(s.replacement));
    }
    std::optional<json> made;
    // A built-in typedef (ImageBaseOffset32) is a TypeDef first, as instanceof asks.
    if (t->kind == Kind::BuiltIn && is_typedef(t.get())) {
      made = typedef_object(t);
      if (made) objects_[p] = *made;
      return made;
    }
    switch (t->kind) {
      case Kind::Typedef: made = typedef_object(t); break;
      case Kind::Structure:
      case Kind::Union: {
        // IsfComposite.
        json out = json::object();
        out["kind"] = t->kind == Kind::Structure ? "struct" : "union";
        out["size"] = t->zero_length() ? 0 : length_of(*t);
        json fields = json::object();
        std::vector<DataType::Component> parts = t->components;
        std::ranges::stable_sort(parts, {}, &DataType::Component::ordinal);
        for (const DataType::Component& c : parts) {
          json component = json::object();
          component["offset"] = c.offset;
          if (auto type = declaration_of(c)) component["type"] = std::move(*type);
          std::string key = c.name.value_or("");
          if (!c.name) {
            key = "field" + std::to_string(c.ordinal);
            if (t->kind == Kind::Structure) {
              char hex[24];
              std::snprintf(hex, sizeof hex, "_0x%x", static_cast<unsigned>(c.offset));
              key += hex;
            }
          }
          fields[key] = std::move(component);
        }
        out["fields"] = std::move(fields);
        made = std::move(out);
        break;
      }
      case Kind::Enum: {
        json out = json::object();
        out["size"] = length_of(*t);
        out["base"] = "int";
        json constants = json::object();
        for (const DataType::EnumValue& v : t->values) constants[v.name] = v.value;
        out["constants"] = std::move(constants);
        made = std::move(out);
        break;
      }
      case Kind::BuiltIn: {
        json out = json::object();
        out["size"] = length_of(*t);
        out["kind"] = builtin_kind_of(t.get());
        out["endian"] = endian();
        made = std::move(out);
        break;
      }
      default: break;
    }
    if (made) objects_[p] = *made;
    return made;
  }

  /// getObjectTypeDef.
  std::optional<json> typedef_object(const DataTypePtr& td) {
    const DataTypePtr target = typedef_target(td);
    if (target != nullptr && target->kind == Kind::BuiltIn) {
      // IsfTypedefBase: its base must be a built-in (else Java's ClassCastException, and none).
      const DataTypePtr base = typedef_base(td);
      if (base == nullptr || base->kind != Kind::BuiltIn) return std::nullopt;
      json out = json::object();
      out["size"] = length_of(*td);
      out["kind"] = builtin_kind_of(base.get());
      out["endian"] = endian();
      return out;
    }
    if (target != nullptr && target->kind == Kind::Pointer) return typedef_pointer(td.get());
    // newTypedefUser: what its target is as a top-level object.
    return object_of(target);
  }

  /// processMap: each type's object in its section.
  void process(const std::map<std::string, DataTypePtr>& by_path, const std::vector<std::string>& keys) {
    for (const std::string& key : keys) {
      const auto it = by_path.find(key);
      if (it == by_path.end()) continue;
      const DataTypePtr& t = it->second;
      if (is_conflict(*t)) continue;
      auto obj = object_of(t);
      if (!obj) continue;
      const std::string p = path(*t);
      if (t->kind == Kind::Function) continue;  // the functions section isn't written
      if (is_base(t.get())) {
        base_types_[p] = std::move(*obj);
      } else if (is_typedef(t.get())) {
        const DataTypePtr base = typedef_base(t);
        if (is_base(base.get())) {
          base_types_[p] = std::move(*obj);
        } else if (base != nullptr && base->kind == Kind::Enum) {
          enums_[p] = std::move(*obj);
        } else {
          user_types_[p] = std::move(*obj);
        }
      } else if (t->kind == Kind::Enum) {
        enums_[p] = std::move(*obj);
      } else if (t->is_composite()) {
        user_types_[p] = std::move(*obj);
      }
    }
  }

  /// genMetadata: the format, the producer, and the program's OS (its compiler's id as the key).
  void gen_metadata(json& metadata) {
    std::map<std::string, std::string> meta;
    for (const auto& [k, v] : e_.metadata()) meta[k] = v.value_or("");
    metadata["format"] = "6.2.0";
    json producer = json::object();
    producer["datetime"] = options_.datetime;
    producer["name"] = "Ghidra";
    if (const auto it = meta.find("Created With Ghidra Version"); it != meta.end()) producer["version"] = it->second;
    metadata["producer"] = std::move(producer);
    std::string os_key = meta.contains("Compiler ID") ? meta["Compiler ID"] : std::string("null");
    json os = json::object();
    if (meta.contains("PDB Loaded")) {
      // IsfWinOS: the PE's product version as four numbers, and the PDB's identity. Java throws
      // (and writes nothing) where the version isn't four numbers or the age isn't a number;
      // here what doesn't parse is left out.
      const auto number = [](const std::string& text) -> std::optional<int> {
        if (text.empty()) return std::nullopt;
        char* end = nullptr;
        const long v = std::strtol(text.c_str(), &end, 10);
        if (end == nullptr || *end != '\0') return std::nullopt;
        return static_cast<int>(v);
      };
      json pe = json::object();
      if (const auto it = meta.find("PE Property[ProductVersion]"); it != meta.end()) {
        std::vector<std::string> quad;
        std::size_t at = 0;
        while (at <= it->second.size()) {
          const std::size_t dot = std::min(it->second.find('.', at), it->second.size());
          quad.push_back(it->second.substr(at, dot - at));
          at = dot + 1;
        }
        if (quad.size() >= 4) {
          for (const auto& [key, index] : {std::pair{"build", 3}, std::pair{"major", 0}, std::pair{"minor", 1}, std::pair{"revision", 2}}) {
            if (const auto v = number(quad[static_cast<std::size_t>(index)])) pe[key] = *v;
          }
        }
      }
      json pdb = json::object();
      if (meta.contains("PDB GUID")) pdb["GUID"] = meta["PDB GUID"];
      if (const auto age = number(meta.contains("PDB Age") ? meta["PDB Age"] : std::string())) pdb["age"] = *age;
      if (meta.contains("PDB File")) pdb["database"] = meta["PDB File"];
      pdb["machine_type"] = 0;
      os["pe"] = std::move(pe);
      os["pdb"] = std::move(pdb);
    } else if (meta.contains("Executable Format") && meta["Executable Format"].find("ELF") != std::string::npos) {
      os_key = "linux";
      json program = json::object();
      program["kind"] = "dwarf";
      if (meta.contains("Program Name")) program["name"] = meta["Program Name"];
      program["hash_type"] = "sha256";
      if (meta.contains("Executable SHA256")) program["hash_value"] = meta["Executable SHA256"];
      os["symbols"] = json::array({program});
      os["types"] = json::array({program});
    }
    metadata[os_key] = std::move(os);
  }

  Result<void> gen_symbols();

  IsfOptions options_;
  json base_types_ = json::object(), user_types_ = json::object(), enums_ = json::object(), symbols_ = json::object();
  std::map<std::string, json> objects_;  ///< resolve's: the object made for a path
  std::vector<std::string> deferred_keys_;
};

Result<void> IsfWriter::gen_symbols() {
  // genSymbols: every symbol by name, its address from the image base (an external one's its
  // own, or its linkage's), those named with a '_' first again without it.
  const program::Program* p = e_.program();
  if (p == nullptr) return {};
  auto symbols = program::SymbolTable::load(*p);
  if (!symbols) return std::unexpected(symbols.error());
  auto references = program::ReferenceTable::load(*p);
  if (!references) return std::unexpected(references.error());
  const program::Address image_base = p->image_base();
  std::map<program::Address, std::vector<const program::Symbol*>> at;
  for (const program::Symbol& s : symbols->all()) {
    if (s.address.valid()) at[s.address].push_back(&s);
  }
  const auto primary_at = [&](program::Address a) -> const program::Symbol* {
    const auto it = at.find(a);
    if (it == at.end()) return nullptr;
    if (a.space != nullptr && a.space->type == program::SpaceType::External) return it->second.front();
    for (const program::Symbol* s : it->second) {
      if (symbols->primary(*s)) return s;
    }
    return nullptr;
  };
  // getPrimarySymbol's name and address: a stored symbol's, else a dynamic one's.
  struct Named {
    std::string name;
    program::Address address;
  };
  const auto primary_named = [&](program::Address a) -> std::optional<Named> {
    if (const program::Symbol* s = primary_at(a)) return Named{symbols->name(*s), s->address};
    if (options_.dynamic_name && a.space != nullptr && a.space->is_memory()) {
      if (auto name = options_.dynamic_name(a)) return Named{*name, a};
    }
    return std::nullopt;
  };
  std::map<std::string, Named> linkages;
  for (const auto& [from, refs] : references->from()) {
    for (const program::Reference& r : refs) {
      if (r.to.space == nullptr || r.to.space->type != program::SpaceType::External) continue;
      const auto from_symbol = primary_named(from);
      const program::Symbol* to_symbol = primary_at(r.to);
      if (from_symbol && to_symbol != nullptr) linkages[symbols->name(*to_symbol)] = *from_symbol;
    }
  }
  // In the symbols' address order (the symbol table's address index), each name's object updated
  // by every symbol of that name.
  std::vector<const program::Symbol*> ordered;
  for (const auto& [a, list] : at) {
    std::vector<const program::Symbol*> by_id = list;
    std::ranges::sort(by_id, {}, &program::Symbol::id);
    ordered.insert(ordered.end(), by_id.begin(), by_id.end());
  }
  // Java's map holds JsonObjects by reference: a non-primary symbol's object put under its primary
  // symbol's name is the same object, so what a later symbol of either name writes shows in both.
  std::map<std::string, std::shared_ptr<json>> map;
  std::vector<std::string> order;
  for (const program::Symbol* s : ordered) {
    if (s->address.space == nullptr || !(s->address.space->is_memory() || s->address.space->type == program::SpaceType::External)) continue;
    const std::string name = symbols->name(*s);
    auto [it, added] = map.try_emplace(name, nullptr);
    if (added) {
      it->second = std::make_shared<json>(json::object());
      order.push_back(name);
    }
    const std::shared_ptr<json> sym = it->second;
    if (s->address.space->type == program::SpaceType::External) {
      (*sym)["address"] = s->address.offset;
      if (const auto l = linkages.find(name); l != linkages.end()) {
        (*sym)["linkage_name"] = l->second.name;
        (*sym)["address"] = l->second.address.offset;
      }
    } else if (image_base.valid() && s->address.space == image_base.space) {
      (*sym)["address"] = static_cast<std::int64_t>(s->address.offset - image_base.offset);
    } else {
      (*sym)["address"] = s->address.offset;
    }
    if (!symbols->primary(*s)) {
      if (const auto primary = primary_named(s->address)) {
        const std::string& primary_name = primary->name;
        if (name.find(primary_name) != std::string::npos) {
          (*sym)["linkage_name"] = name;
          auto [pit, padded] = map.try_emplace(primary_name, sym);
          if (!padded) pit->second = sym;
          if (padded) order.push_back(primary_name);
        }
      }
    }
  }
  for (const std::string& name : order) symbols_[name] = *map[name];
  for (const std::string& name : order) {
    if (name.starts_with("_")) symbols_[name.substr(1)] = *map[name];
  }
  return {};
}

}  // namespace

std::vector<std::int64_t> tree_order(const program::DataTypeManager& types, const std::string& category) {
  std::map<std::string, std::vector<std::string>> children;  // category path -> sub-category paths
  std::map<std::string, std::vector<const program::DataTypeRecord*>> members;
  for (const std::string& path : types.category_paths()) {
    if (path == "/") continue;
    const std::size_t slash = path.rfind('/');
    children[slash == 0 ? std::string("/") : path.substr(0, slash)].push_back(path);
  }
  for (const program::DataTypeRecord& r : types.all()) {
    if (r.kind == program::TypeKind::Pointer || r.kind == program::TypeKind::Array) continue;
    members[types.category_path(r.category)].push_back(&r);
  }
  // GTreeNode.compareTo: String.compareToIgnoreCase.
  const auto lower = [](std::string s) {
    for (char& ch : s) ch = static_cast<char>(ch >= 'A' && ch <= 'Z' ? ch - 'A' + 'a' : ch);
    return s;
  };
  std::vector<std::int64_t> out;
  std::function<void(const std::string&)> walk = [&](const std::string& at) {
    std::vector<std::string> subs = children[at];
    std::ranges::stable_sort(subs, [&](const std::string& a, const std::string& b) { return lower(a.substr(a.rfind('/') + 1)) < lower(b.substr(b.rfind('/') + 1)); });
    for (const std::string& sub : subs) walk(sub);
    std::vector<const program::DataTypeRecord*> here = members[at];
    std::ranges::stable_sort(here, [](const program::DataTypeRecord* a, const program::DataTypeRecord* b) { return compare_type_names(a->name, b->name) < 0; });
    for (const program::DataTypeRecord* r : here) out.push_back(r->id);
  };
  walk(category.empty() ? std::string("/") : category);
  return out;
}

Result<std::vector<std::string>> c_declarations(Editor& program, const std::vector<CVariable>& variables) {
  Writer w(program, {});
  std::vector<std::string> out;
  for (const CVariable& v : variables) {
    auto d = w.declare(v.name, v.type, v.length);
    if (!d) return std::unexpected(d.error());
    out.push_back(std::move(*d));
  }
  return out;
}

struct CompilableTypes::Impl {
  CHeaderOptions options;  // the writer keeps a reference to them
  std::unique_ptr<Compilable> writer;
};

CompilableTypes::CompilableTypes(std::unique_ptr<Impl> impl, std::string text) : impl_(std::move(impl)), text_(std::move(text)) {}
CompilableTypes::CompilableTypes(CompilableTypes&&) noexcept = default;
CompilableTypes& CompilableTypes::operator=(CompilableTypes&&) noexcept = default;
CompilableTypes::~CompilableTypes() = default;

Result<CompilableTypes> CompilableTypes::write(Editor& program, const std::vector<DataTypePtr>& listed, const CHeaderOptions& options) {
  auto impl = std::make_unique<Impl>();
  impl->options = options;
  impl->options.compilable = true;
  impl->writer = std::make_unique<Compilable>(program, impl->options);
  auto text = impl->writer->write(listed);
  if (!text) return std::unexpected(text.error());
  return CompilableTypes(std::move(impl), std::move(*text));
}

std::string CompilableTypes::declare(const DataTypePtr& type, const std::string& name) { return impl_->writer->declaration(type, name); }

Result<std::string> write_c_header(Editor& program, const std::function<Result<std::vector<DataTypePtr>>()>& types_listed,
                                   const CHeaderOptions& options) {
  if (options.compilable) {
    // The prefix for reserved names makes a name the implementation's one of the program's own:
    // so a letter first.
    const std::string& p = options.reserved_prefix;
    if (!p.empty() && (std::isalpha(static_cast<unsigned char>(p.front())) == 0 ||
                       !std::ranges::all_of(p, [](char ch) { return std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_'; }))) {
      return std::unexpected(Error{Errc::InvalidArgument, "The prefix for the implementation's names (\"" + p +
                                                              "\") must be letters, digits and underscores, a letter first"});
    }
    Compilable w(program, options);
    auto listed = types_listed();
    if (!listed) return std::unexpected(listed.error());
    return w.write(*listed);
  }
  Writer w(program, options);
  if (auto r = w.preamble(); !r) return std::unexpected(r.error());
  auto listed = types_listed();
  if (!listed) return std::unexpected(listed.error());
  for (const DataTypePtr& t : *listed) {
    if (auto r = w.top_level(t); !r) return std::unexpected(r.error());
  }
  return w.take();
}

Result<std::string> write_isf(Editor& program, const std::function<Result<std::vector<DataTypePtr>>()>& types_listed, const IsfOptions& options) {
  IsfOptions o = options;
  if (o.datetime.empty() && program.program() != nullptr) {
    // Program.getCreationDate as SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSSSSS") writes it: the
    // milliseconds padded to six digits, in local time.
    const std::string stored = program.program()->option("Program Information", "Date Created").value_or("0");
    const std::int64_t ms = std::strtoll(stored.c_str(), nullptr, 10);
    const std::time_t seconds = static_cast<std::time_t>(ms / 1000);
    std::tm local{};
    localtime_r(&seconds, &local);
    char buf[64];
    const std::size_t n = std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S", &local);
    char frac[16];
    std::snprintf(frac, sizeof frac, ".%06d", static_cast<int>(ms % 1000));
    o.datetime = std::string(buf, n) + frac;
  }
  IsfWriter w(program, o);
  auto listed = types_listed ? types_listed() : Result<std::vector<DataTypePtr>>(std::vector<DataTypePtr>{});
  if (!listed) return std::unexpected(listed.error());
  return w.write(std::move(*listed));
}

}  // namespace geryon::edit
