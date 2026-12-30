// C++ Class Recovery's header export: the recovered classes as a C++ header that compiles.

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "classes/var_types.hh"
#include "geryon/analysis/classes.hh"
#include "geryon/edit/c_header.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using edit::DataType;
using edit::DataTypePtr;
using K = DataType::Kind;

/// C++'s keywords and the names with a special meaning: a name taking one gets an underscore.
bool cpp_keyword(std::string_view s) {
  static constexpr std::string_view kWords[] = {
      "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand", "bitor", "bool", "break", "case", "catch", "char", "char8_t", "char16_t",
      "char32_t", "class", "compl", "concept", "const", "consteval", "constexpr", "constinit", "const_cast", "continue", "co_await", "co_return",
      "co_yield", "decltype", "default", "delete", "do", "double", "dynamic_cast", "else", "enum", "explicit", "export", "extern", "false", "final",
      "float", "for", "friend", "goto", "if", "import", "inline", "int", "long", "module", "mutable", "namespace", "new", "noexcept", "not", "not_eq",
      "nullptr", "operator", "or", "or_eq", "override", "private", "protected", "public", "register", "reinterpret_cast", "requires", "return",
      "short", "signed", "sizeof", "static", "static_assert", "static_cast", "struct", "switch", "template", "this", "thread_local", "throw", "true",
      "try", "typedef", "typeid", "typename", "union", "unsigned", "using", "virtual", "void", "volatile", "wchar_t", "while", "xor", "xor_eq"};
  return std::ranges::find(kWords, s) != std::end(kWords);
}

/// An identifier C++ takes: other characters made underscores, never the implementation's
/// (__x, _X), a keyword with an underscore after it, unique among `used`.
std::string identifier(std::string_view raw, std::set<std::string>& used) {
  std::string base;
  for (const char ch : raw) base += std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_' ? ch : '_';
  while (base.size() > 1 && base.ends_with("__")) base.pop_back();
  if (base.empty()) base = "_unnamed";
  if (std::isdigit(static_cast<unsigned char>(base.front())) != 0) base = "_" + base;
  if (base.size() > 1 && base[0] == '_' && (base[1] == '_' || std::isupper(static_cast<unsigned char>(base[1])) != 0)) base = "g" + base;
  if (base.find("__") != std::string::npos) {
    std::string squeezed;
    for (const char ch : base) {
      if (ch == '_' && squeezed.ends_with('_')) continue;
      squeezed += ch;
    }
    base = squeezed;
  }
  if (cpp_keyword(base)) base += "_";
  std::string name = base;
  for (int k = 2; used.contains(name); ++k) name = base + "_" + std::to_string(k);
  used.insert(name);
  return name;
}

std::string hex(std::uint64_t v) {
  char buf[32];
  std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// The path of a namespace, as its parts.
std::vector<std::string> split_path(const std::string& path) {
  std::vector<std::string> out;
  std::size_t at = 0;
  while (true) {
    const std::size_t next = path.find("::", at);
    out.push_back(path.substr(at, next == std::string::npos ? std::string::npos : next - at));
    if (next == std::string::npos) break;
    at = next + 2;
  }
  return out;
}

struct Method {
  std::string text;     ///< its declaration, without the address comment
  std::string comment;  ///< what it is and where
  std::string key;      ///< its name and parameters, to leave out a second of the same
};

struct ClassOut {
  const ClassInfo* info = nullptr;
  std::vector<std::string> spaces;  ///< its namespaces, as C++ names
  std::string name;                 ///< its own C++ name
  std::vector<std::pair<std::int64_t, bool>> bases;
  struct Member {
    DataTypePtr type;
    std::string name;
    int offset = 0;
  };
  std::vector<Member> members;
  struct Slot {
    DataTypePtr function;  ///< the slot's definition, if it has one
    std::string name;
    int index = 0;
    std::optional<program::Address> at;
    std::vector<std::string> also;  ///< the other vftables' slots it fills ("for Winged 2 (thunk)")
  };
  std::vector<Slot> slots;
  struct Special {
    std::vector<DataTypePtr> params;
    std::vector<std::string> param_names;
    program::Address at;
    bool destructor = false;
    std::string role;
  };
  std::vector<Special> specials;
};

/// Where a thunk goes: a function whose only way out is one jump, or one call that ends it, to
/// another function's entry (MSVC's adjustor thunks, the Itanium ABI's this-adjusting ones).
std::optional<program::Address> thunk_target(const listing::ListingModel& model, program::Address entry) {
  const program::Function* f = model.function_at(entry);
  if (f == nullptr) return std::nullopt;
  if (f->thunked) {
    if (const program::Function* t = model.functions().find(*f->thunked)) return t->entry;
  }
  std::optional<program::Address> out;
  const auto& from = model.references().from();
  for (const auto& [first, last] : f->body) {
    for (auto it = from.lower_bound(first); it != from.end() && it->first <= last; ++it) {
      // The instruction's own flow, its override taken in (a JMP made CALL_RETURN is a call that
      // ends the function, though its reference is a call's).
      const std::optional<std::string> instruction_flow = model.flow_type_at(it->first);
      for (const program::Reference& ref : it->second) {
        if (!program::flow_type_info(model.ref_type_name(ref.type)).call && !program::flow_type_info(model.ref_type_name(ref.type)).jump) continue;
        const program::FlowTypeInfo flow = program::flow_type_info(instruction_flow.value_or(model.ref_type_name(ref.type)));
        if (!flow.jump && !(flow.call && flow.terminal)) {
          if (flow.call) return std::nullopt;  // it calls something and comes back
          continue;
        }
        const program::Function* to = model.function_at(ref.to);
        if (to == nullptr || to == f || to->entry != ref.to) continue;  // a jump within itself
        if (out && *out != ref.to) return std::nullopt;
        out = ref.to;
      }
    }
  }
  return out;
}

}  // namespace

Result<std::string> class_header(edit::Editor& editor, const listing::ListingModel& model, const std::vector<std::int64_t>& wanted,
                                 const ClassHeaderOptions& options) {
  const program::SymbolTable& symbols = model.symbols();
  const program::DataTypeManager& types = model.types();
  const program::FunctionManager& functions = model.functions();
  const std::vector<ClassInfo> all = stored_classes(model);
  std::map<std::int64_t, const ClassInfo*> by_ns;
  for (const ClassInfo& c : all) by_ns[c.ns] = &c;

  // The classes asked for and their ancestors, parents before children.
  std::set<std::int64_t> chosen;
  const std::function<void(std::int64_t)> take = [&](std::int64_t ns) {
    const auto it = by_ns.find(ns);
    if (it == by_ns.end() || !chosen.insert(ns).second) return;
    for (const std::int64_t p : it->second->parents) take(p);
  };
  if (wanted.empty()) {
    for (const ClassInfo& c : all) take(c.ns);
  } else {
    for (const std::int64_t ns : wanted) {
      if (!by_ns.contains(ns)) return fail(Errc::NotFound, "no recovered class has the namespace " + std::to_string(ns));
      take(ns);
    }
  }
  if (chosen.empty()) return fail(Errc::NotFound, "no class is recovered: Recover Classes first");
  std::vector<const ClassInfo*> order;
  std::set<std::int64_t> placed;
  const std::function<void(std::int64_t)> place = [&](std::int64_t ns) {
    if (!chosen.contains(ns) || placed.contains(ns)) return;
    placed.insert(ns);
    for (const std::int64_t p : by_ns.at(ns)->parents) place(p);
    order.push_back(by_ns.at(ns));
  };
  std::vector<const ClassInfo*> by_path;
  for (const std::int64_t ns : chosen) by_path.push_back(by_ns.at(ns));
  std::ranges::sort(by_path, {}, &ClassInfo::path);
  for (const ClassInfo* c : by_path) place(c->ns);

  edit::TypeMaker tm(editor);
  const auto stored = [&](const std::string& path) -> DataTypePtr {
    if (path.empty()) return nullptr;
    const program::DataTypeRecord* r = types.listed_named(path);
    if (r == nullptr) return nullptr;
    auto t = tm.stored(r->id);
    return t ? *t : nullptr;
  };

  // Each class's names, bases, members, slots and constructors, and the types they use.
  std::vector<DataTypePtr> used;
  const auto use = [&](const DataTypePtr& t) {
    if (t != nullptr) used.push_back(t);
  };
  std::map<std::int64_t, ClassOut> out;
  std::map<std::vector<std::string>, std::set<std::string>> names_in;  // C++ names taken in each namespace
  // A namespace holding a nested class (Outer::Inner, Outer a class) can't share the class's name.
  std::set<std::string> class_paths;
  for (const ClassInfo* c : order) class_paths.insert(c->path);
  for (const ClassInfo* c : order) {
    ClassOut& o = out[c->ns];
    o.info = c;
    std::vector<std::string> parts = split_path(c->path);
    const std::string own = parts.back();
    parts.pop_back();
    std::vector<std::string> spaces;
    std::string prefix;
    for (const std::string& p : parts) {
      prefix += (prefix.empty() ? "" : "::") + p;
      std::set<std::string> scratch;
      std::string name = identifier(p, scratch);
      if (class_paths.contains(prefix)) name += "_ns";
      names_in[spaces].insert(name);
      spaces.push_back(name);
    }
    o.spaces = spaces;
    o.name = identifier(own, names_in[spaces]);
    for (std::size_t i = 0; i < c->parents.size(); ++i) {
      if (!chosen.contains(c->parents[i])) continue;
      if (std::ranges::any_of(o.bases, [&](const auto& b) { return b.first == c->parents[i]; })) continue;
      o.bases.emplace_back(c->parents[i], i < c->virtual_parents.size() && c->virtual_parents[i]);
    }
    // The ancestors' structures and data: what the bases hold.
    std::set<std::string> inherited;
    const std::function<void(std::int64_t)> ancestors = [&](std::int64_t ns) {
      const auto it = by_ns.find(ns);
      if (it == by_ns.end()) return;
      for (const std::int64_t p : it->second->parents) {
        const auto pi = by_ns.find(p);
        if (pi == by_ns.end()) continue;
        if (!pi->second->structure.empty()) {
          inherited.insert(pi->second->structure);
          inherited.insert(pi->second->structure + "_data");
        }
        ancestors(p);
      }
    };
    ancestors(c->ns);
    // Its own members: Ghidra's <Class>_data flattened; the vftable and vbtable pointers and what
    // the bases hold left to C++.
    std::set<std::string> member_names;
    const auto add_members = [&](const DataTypePtr& s, int base, auto&& self) -> void {
      if (s == nullptr) return;
      for (const DataType::Component& k : s->components) {
        if (k.type == nullptr) continue;
        const std::string field = k.name.value_or("");
        if (field.starts_with("vftablePtr") || field.starts_with("vbtablePtr")) continue;
        const std::string type_path = k.type->program_id ? types.path(*k.type->program_id) : std::string();
        if (!type_path.empty() && inherited.contains(type_path)) continue;
        // Ghidra's <Class>_data: the class's own members, beside its structure.
        if (!c->structure.empty() && type_path == c->structure + "_data" && k.type->kind == K::Structure) {
          self(k.type, base + k.offset, self);
          continue;
        }
        if (k.type->kind == K::Default) continue;
        o.members.push_back({k.type, identifier(field.empty() ? "field_" + hex(static_cast<std::uint64_t>(base + k.offset)).substr(2) : field, member_names),
                             base + k.offset});
        use(k.type);
      }
    };
    add_members(stored(c->structure), 0, add_members);
    // Its virtual methods: each vftable's slots, the first's first, a slot met again left out. A
    // later vftable's slot that holds a method already declared, or a thunk to one (a this
    // adjustment, then a jump to it), is that method: it's said in its comment, not declared again.
    std::map<program::Address, std::size_t> declared;  // a slot's function -> its Slot
    for (std::size_t vi = 0; vi < c->vftables.size(); ++vi) {
      const ClassVftable& v = c->vftables[vi];
      const DataTypePtr vs = stored(v.structure);
      if (vs == nullptr) continue;
      std::string base;
      if (const std::size_t at = vs->name.find("_vftable_for_"); at != std::string::npos) base = vs->name.substr(at + 13);
      for (std::size_t i = 0; i < vs->components.size(); ++i) {
        const DataType::Component& k = vs->components[i];
        ClassOut::Slot slot;
        slot.index = static_cast<int>(i) + 1;
        slot.name = k.name.value_or("vfunction" + std::to_string(i + 1));
        if (k.type != nullptr && k.type->kind == K::Pointer && k.type->target != nullptr && k.type->target->kind == K::Function) slot.function = k.type->target;
        if (i < v.slots.size()) slot.at = v.slots[i];
        if (vi > 0 && slot.at) {
          bool thunk = false;
          auto same = declared.find(*slot.at);
          if (same == declared.end()) {
            if (const std::optional<program::Address> to = thunk_target(model, *slot.at)) {
              same = declared.find(*to);
              thunk = same != declared.end();
            }
          }
          if (same != declared.end()) {
            o.slots[same->second].also.push_back((base.empty() ? std::string("slot ") : "for " + base + " ") + std::to_string(i + 1) + (thunk ? " (thunk)" : ""));
            continue;
          }
        }
        if (slot.function != nullptr) {
          use(slot.function->target);
          for (const DataType::Parameter& p : slot.function->parameters) use(p.type);
        }
        if (slot.at) declared.try_emplace(*slot.at, o.slots.size());
        o.slots.push_back(std::move(slot));
      }
    }
    // Its constructors and destructors, by their functions' signatures.
    for (const ClassRole& r : c->roles) {
      const bool constructor = r.role == "constructor";
      const bool destructor = r.role == "destructor";
      if (!constructor && !destructor) continue;
      const program::Function* f = model.function_at(r.function);
      if (f == nullptr) continue;
      ClassOut::Special sp;
      sp.at = r.function;
      sp.destructor = destructor;
      sp.role = r.role;
      if (constructor) {
        for (const program::Variable& v : functions.parameters(*f)) {
          if (v.name == "this") continue;
          sp.params.push_back(classes::var_type_of(tm, functions.data_type(v)));
          sp.param_names.push_back(v.name);
          use(sp.params.back());
        }
      }
      o.specials.push_back(std::move(sp));
    }
  }

  // The C types they use, as C++ takes them.
  const std::string guard_raw = options.guard.empty() ? std::string("GERYON_CLASSES_HPP") : options.guard;
  std::string guard;
  for (const char ch : guard_raw) guard += std::isalnum(static_cast<unsigned char>(ch)) != 0 ? static_cast<char>(std::toupper(static_cast<unsigned char>(ch))) : '_';
  if (guard.empty() || std::isdigit(static_cast<unsigned char>(guard.front())) != 0 || guard.front() == '_') guard = "H_" + guard;
  edit::CHeaderOptions c_options;
  c_options.cpp = true;
  c_options.guard = guard + "_TYPES";
  auto c_types = edit::CompilableTypes::write(editor, used, c_options);
  if (!c_types) return std::unexpected(c_types.error());

  const std::string outer = [&] {
    std::set<std::string> none;
    return identifier(options.outer_namespace.empty() ? std::string("classes") : options.outer_namespace, none);
  }();
  const auto qualified = [&](std::int64_t ns) {
    const ClassOut& o = out.at(ns);
    std::string q = "::" + outer;
    for (const std::string& s : o.spaces) q += "::" + s;
    return q + "::" + o.name;
  };
  const auto addr = [&](program::Address a) { return program::ghidra_address_string(a); };
  const auto declare = [&](const DataTypePtr& t, const std::string& name) {
    if (t == nullptr) return std::string("void") + (name.empty() ? "" : " " + name);
    return c_types->declare(t, name);
  };
  const auto signature = [&](const std::vector<DataTypePtr>& params, const std::vector<std::string>& names, bool varargs) {
    std::set<std::string> taken;
    std::string text;
    for (std::size_t i = 0; i < params.size(); ++i) {
      if (i > 0) text += ", ";
      const std::string name = identifier(i < names.size() && !names[i].empty() ? names[i] : "param_" + std::to_string(i + 1), taken);
      text += declare(params[i], name);
    }
    if (varargs) text += params.empty() ? "..." : ", ...";
    return text;
  };

  std::string h;
  const std::string program_name = model.program().name();
  h += "// The C++ classes Geryon's Recover Classes recovered from " + program_name + ": their bases,\n";
  h += "// virtual methods in slot order, constructors, destructors and members. Member offsets are the\n";
  h += "// program's, in comments; C++ lays the classes out as its compiler does.\n\n";
  h += "#ifndef " + guard + "\n#define " + guard + "\n\n";
  h += c_types->text();
  h += "\nnamespace " + outer + " {\n\n";
  // Every class declared first, by namespace.
  std::map<std::vector<std::string>, std::vector<std::string>> declared;
  for (const ClassInfo* c : order) declared[out.at(c->ns).spaces].push_back(out.at(c->ns).name);
  const auto open = [&](const std::vector<std::string>& spaces) {
    std::string t;
    for (const std::string& s : spaces) t += "namespace " + s + " {\n";
    return t;
  };
  const auto close = [&](const std::vector<std::string>& spaces) {
    std::string t;
    for (auto it = spaces.rbegin(); it != spaces.rend(); ++it) t += "}  // namespace " + *it + "\n";
    return t;
  };
  for (const auto& [spaces, names] : declared) {
    h += open(spaces);
    for (const std::string& n : names) h += "class " + n + ";\n";
    h += close(spaces) + "\n";
  }
  for (const ClassInfo* c : order) {
    const ClassOut& o = out.at(c->ns);
    h += open(o.spaces);
    h += "// " + c->path;
    if (!c->structure.empty()) h += ", the structure " + c->structure;
    if (options.addresses && c->descriptor) h += ", RTTI at " + addr(*c->descriptor);
    h += "\nclass " + o.name;
    for (std::size_t i = 0; i < o.bases.size(); ++i) h += std::string(i == 0 ? " : " : ", ") + (o.bases[i].second ? "public virtual " : "public ") + qualified(o.bases[i].first);
    h += " {\n public:\n";
    std::set<std::string> keys;
    std::set<std::string> method_names;
    for (const ClassOut::Member& m : o.members) method_names.insert(m.name);
    const auto line = [&](const std::string& text, const std::string& note) {
      h += "  " + text + ";";
      if (!note.empty()) h += "  // " + note;
      h += "\n";
    };
    // Constructors, then a destructor (one: C++ has no second).
    bool has_destructor = false;
    for (const ClassOut::Special& sp : o.specials) {
      if (sp.destructor) continue;
      const std::string params = signature(sp.params, sp.param_names, false);
      std::string key = "ctor(" + params + ")";
      // Two constructors of the same parameters: the types only, to tell them apart.
      if (!keys.insert(key).second) continue;
      line(o.name + "(" + params + ")", options.addresses ? "constructor at " + addr(sp.at) : std::string());
    }
    const bool virtual_class = !o.slots.empty();
    std::string destructor_note;
    for (const ClassOut::Special& sp : o.specials) {
      if (sp.destructor && destructor_note.empty() && options.addresses) destructor_note = "destructor at " + addr(sp.at);
    }
    for (const ClassOut::Slot& s : o.slots) {
      const bool is_destructor = s.name.find("destructor") != std::string::npos || s.name.starts_with("~");
      if (is_destructor && !has_destructor) {
        has_destructor = true;
        std::string note = "slot " + std::to_string(s.index) + " (" + s.name + ")";
        if (options.addresses && s.at) note += " at " + addr(*s.at);
        for (const ClassOut::Slot& other : o.slots) {
          const bool other_destructor = other.name.find("destructor") != std::string::npos || other.name.starts_with("~");
          if (!other_destructor) continue;
          for (const std::string& a : other.also) note += "; " + a;
        }
        if (!destructor_note.empty()) note += "; " + destructor_note;
        line("virtual ~" + o.name + "()", note);
      }
    }
    if (!has_destructor && (!destructor_note.empty() || virtual_class)) {
      line(std::string(virtual_class ? "virtual " : "") + "~" + o.name + "()", destructor_note);
      has_destructor = true;
    }
    for (const ClassOut::Slot& s : o.slots) {
      const bool is_destructor = s.name.find("destructor") != std::string::npos || s.name.starts_with("~");
      if (is_destructor) continue;
      std::set<std::string> scratch = method_names;
      scratch.insert(o.name);
      std::string name = identifier(s.name, scratch);
      if (name == o.name) name += "_";
      std::vector<DataTypePtr> params;
      std::vector<std::string> param_names;
      DataTypePtr ret;
      bool varargs = false;
      if (s.function != nullptr) {
        ret = s.function->target;
        varargs = s.function->varargs;
        for (std::size_t i = 0; i < s.function->parameters.size(); ++i) {
          const DataType::Parameter& p = s.function->parameters[i];
          if (i == 0 && p.name == std::optional<std::string>("this")) continue;
          params.push_back(p.type);
          param_names.push_back(p.name.value_or(""));
        }
      }
      const std::string ps = signature(params, param_names, varargs);
      if (!keys.insert(name + "(" + ps + ")").second) continue;  // a slot met again, in another vftable
      method_names.insert(name);
      std::string note = "slot " + std::to_string(s.index);
      if (options.addresses && s.at) note += " at " + addr(*s.at);
      for (const std::string& a : s.also) note += "; " + a;
      // A return of undefined (Ghidra's default) is said as void.
      const std::string declared_as = ret == nullptr || ret->kind == K::Default ? "void " + name + "(" + ps + ")" : declare(ret, name + "(" + ps + ")");
      line("virtual " + declared_as, note);
    }
    for (const ClassOut::Member& m : o.members) line(declare(m.type, m.name), options.addresses ? "offset " + hex(static_cast<std::uint64_t>(m.offset)) : std::string());
    h += "};\n";
    h += close(o.spaces) + "\n";
  }
  h += "}  // namespace " + outer + "\n\n#endif  // " + guard + "\n";
  return h;
}

}  // namespace geryon::analysis
