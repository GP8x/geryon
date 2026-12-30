// C++ Class Recovery: which classes a run takes, what it ended with as the public API gives
// it, and the records of it the program keeps for the Classes view.

#include <algorithm>
#include <cctype>
#include <map>
#include <set>

#include <nlohmann/json.hpp>

#include "classes/recovery.hh"
#include "geryon/analysis/classes.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using json = nlohmann::json;
using program::Address;

constexpr std::string_view kDescriptorLabel = "RTTI_Class_Hierarchy_Descriptor";  // as recovery.cc's

/// The one line a role's step stands for: what the step looked for and found.
std::string reason_for(std::string_view role, std::string_view step) {
  const bool constructor = role.find("constructor") != std::string_view::npos;
  const std::string_view kind = constructor ? "constructor" : "destructor";
  const auto starts = [&](std::string_view prefix) { return step.starts_with(prefix); };
  if (role == "deleting_destructor") return "A virtual function that calls the class's destructor and then operator delete";
  if (role == "clone") return "A virtual function that allocates an object of the class and calls its constructor";
  if (role == "vbase_destructor") return "Destroys the class's virtual bases after calling its destructor";
  if (role == "nonthis_destructor") return "A destructor that isn't given the object as `this`";
  if (role == "indeterminate" || role == "indeterminate_inline") {
    return "Refers to the class's vftable, but no step told constructor from destructor";
  }
  if (starts("00-pdb")) return "Named a " + std::string(kind) + " by the debug information";
  if (starts("g01-")) return "Named a " + std::string(kind) + " by its symbol";
  if (starts("g02-")) return "In a vftable whose deleting destructor calls it before operator delete, or only returns";
  if (starts("00-discovery") || starts("01-")) return "Refers to the class's vftable";
  if (starts("03-")) return "Called by the class's deleting destructor before operator delete";
  if (starts("04-")) return "Registered with atexit to destroy a global object";
  if (starts("05-")) return "Writes more than one class's vftable: a parent's " + std::string(kind) + " is inlined in it";
  if (starts("06-")) {
    return constructor ? "Calls its parent's constructor before writing the class's vftable"
                       : "Writes the class's vftable before calling its parent's destructor";
  }
  if (starts("07-")) {
    return constructor ? "Writes a parent's vftable before the class's own: a parent's constructor inlined"
                       : "Writes the class's vftable before a parent's: a parent's destructor inlined";
  }
  if (starts("08-")) return "Calls an ancestor's " + std::string(kind);
  if (starts("09-")) return "Called as a related class's " + std::string(kind) + " is";
  if (starts("10-")) return "Settled by what it calls and the vftables it writes";
  if (starts("12-")) return "Allocates an object and writes the class's vftable in it: an inlined constructor";
  if (starts("13-")) return "Takes no parameters and returns nothing, and writes the class's vftable";
  if (starts("15-")) return "Destroys the class's virtual bases";
  return "Found by " + std::string(step);
}

std::string address_text(Address a) { return program::ghidra_address_string(a); }

/// The Itanium ABI's constructor or destructor variants that `mangled` names for a class called
/// `name` (its source name, before any template arguments): "C1"…"D2", a thunk's "Tv:D1".
std::vector<std::string> itanium_variants(std::string_view mangled, std::string_view name) {
  std::vector<std::string> out;
  if (!mangled.starts_with("_Z") || name.empty()) return out;
  for (const char ch : name) {
    if (std::isalnum(static_cast<unsigned char>(ch)) == 0 && ch != '_') return out;
  }
  std::string thunk;
  if (mangled.starts_with("_ZTv") || mangled.starts_with("_ZTh")) thunk = std::string(mangled.substr(2, 2)) + ":";
  // <length><name>, its template arguments if any, the variant, ABI tags, then the nested name's end.
  const std::string source = std::to_string(name.size()) + std::string(name);
  for (std::size_t at = mangled.find(source); at != std::string_view::npos; at = mangled.find(source, at + 1)) {
    // The class's name stands alone, not the tail of a longer length's.
    if (at > 0 && std::isdigit(static_cast<unsigned char>(mangled[at - 1])) != 0) continue;
    std::size_t i = at + source.size();
    if (i < mangled.size() && mangled[i] == 'I') {
      // Template arguments: to the 'E' that balances them, names skipped by their lengths.
      int depth = 0;
      while (i < mangled.size()) {
        const char ch = mangled[i];
        if (std::isdigit(static_cast<unsigned char>(ch)) != 0) {
          std::size_t length = 0;
          while (i < mangled.size() && std::isdigit(static_cast<unsigned char>(mangled[i])) != 0) length = length * 10 + static_cast<std::size_t>(mangled[i++] - '0');
          i += length;
          continue;
        }
        if (ch == 'I' || ch == 'N' || ch == 'L') ++depth;
        if (ch == 'E' && --depth == 0) {
          ++i;
          break;
        }
        ++i;
      }
    }
    std::string code;
    if (mangled.substr(i, 2) == "CI" && i + 2 < mangled.size() && (mangled[i + 2] == '1' || mangled[i + 2] == '2')) {
      code = std::string(mangled.substr(i, 3));
    } else if (i + 1 < mangled.size() && ((mangled[i] == 'C' && mangled[i + 1] >= '1' && mangled[i + 1] <= '3') ||
                                          (mangled[i] == 'D' && mangled[i + 1] >= '0' && mangled[i + 1] <= '2'))) {
      code = std::string(mangled.substr(i, 2));
    }
    if (code.empty()) continue;
    std::size_t end = i + code.size();
    while (end < mangled.size() && mangled[end] == 'B') {  // [[gnu::abi_tag]]s
      ++end;
      std::size_t length = 0;
      while (end < mangled.size() && std::isdigit(static_cast<unsigned char>(mangled[end])) != 0) length = length * 10 + static_cast<std::size_t>(mangled[end++] - '0');
      end += length;
    }
    if (end < mangled.size() && mangled[end] == 'E') out.push_back(thunk + code);
  }
  return out;
}

/// How a role's reason ends for its variants.
std::string variant_text(const std::string& variant) {
  if (variant.empty()) return {};
  const auto describe = [](std::string_view code) -> std::string {
    std::string prefix;
    if (code.starts_with("Tv:")) prefix = "virtual thunk to the ";
    if (code.starts_with("Th:")) prefix = "non-virtual thunk to the ";
    if (!prefix.empty()) code.remove_prefix(3);
    static const std::map<std::string_view, std::string_view> names = {
        {"C1", "complete-object constructor"}, {"C2", "base-object constructor"},       {"C3", "allocating constructor"},
        {"CI1", "complete-object inheriting constructor"}, {"CI2", "base-object inheriting constructor"},
        {"D0", "deleting destructor"},         {"D1", "complete-object destructor"},    {"D2", "base-object destructor"}};
    const auto it = names.find(code);
    return prefix + std::string(it != names.end() ? it->second : code);
  };
  std::string descriptions;
  std::string codes;
  std::size_t from = 0;
  while (from < variant.size()) {
    const std::size_t space = variant.find(' ', from);
    const std::string code = variant.substr(from, space == std::string::npos ? std::string::npos : space - from);
    descriptions += (descriptions.empty() ? "" : " and ") + describe(code);
    codes += (codes.empty() ? "" : ", ") + code;
    if (space == std::string::npos) break;
    from = space + 1;
  }
  return "; by its mangled name the " + descriptions + " (" + codes + ")";
}

}  // namespace

std::string role_title(std::string_view role) {
  std::string out(role);
  std::ranges::replace(out, '_', ' ');
  if (out == "nonthis destructor") out = "non-this destructor";
  if (out == "indeterminate inline") out = "indeterminate (inlined)";
  if (!out.empty()) out[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(out[0])));
  return out;
}

void rebase(ClassRecoveryResult& result, const program::AddressFactory& onto) {
  const auto move = [&](Address& a) {
    if (a.valid()) a.space = onto.find(a.space->name);  // none: NO ADDRESS, not a space that's gone
  };
  for (ClassInfo& c : result.classes) {
    if (c.descriptor) move(*c.descriptor);
    for (ClassVftable& v : c.vftables) {
      move(v.address);
      for (std::optional<Address>& slot : v.slots) {
        if (slot) move(*slot);
      }
    }
    for (ClassRole& r : c.roles) {
      move(r.function);
      for (Address& a : r.links) move(a);
    }
  }
  for (Address& a : result.made_functions) move(a);
}

namespace classes {

std::optional<Address> Recovery::class_descriptor(std::int64_t ns) const {
  // The class's RTTI, which keys its record: the Itanium ABI's typeinfo, MSVC's Class
  // Hierarchy Descriptor.
  if (gcc_->active) {
    for (const auto& [c, typeinfo] : gcc_->class_to_typeinfo) {
      if (c->ns == ns) return typeinfo;
    }
    return std::nullopt;
  }
  const std::vector<const program::Symbol*> found = symbols_named_in(std::string(kDescriptorLabel), ns, false);
  if (found.empty()) return std::nullopt;
  return found.front()->address;
}

bool Recovery::class_recorded(std::int64_t ns) const {
  // Recovered already: the script's folder in /ClassDataTypes, or a record of a run of Geryon's.
  if (data_type_category_exists(ns)) return true;
  const std::optional<Address> at = class_descriptor(ns);
  return at && recorded_classes_.contains(*at);
}

Result<void> Recovery::limit_scope(std::vector<ClassRef>& classes) {
  if (options_.scope == ClassScope::All) return {};
  // The connected hierarchies, over every class the run knows of: the ones it takes and the
  // parents it met in their RTTI (a class recovered already is met there, not taken).
  std::map<ClassRef, ClassRef> parent_of;
  const auto find = [&](ClassRef c) {
    ClassRef root = c;
    for (auto it = parent_of.find(root); it != parent_of.end() && it->second != root; it = parent_of.find(root)) root = it->second;
    return root;
  };
  const auto join = [&](ClassRef a, ClassRef b) {
    parent_of.try_emplace(a, a);
    parent_of.try_emplace(b, b);
    const ClassRef ra = find(a), rb = find(b);
    if (ra != rb) parent_of[ra] = rb;
  };
  for (RecoveredClass& c : classes_) {
    parent_of.try_emplace(&c, &c);
    for (const ClassRef p : c.parent_list) join(&c, p);
    for (const ClassRef h : c.class_hierarchy) join(&c, h);
    for (const ClassRef k : c.child_classes) join(&c, k);
  }
  std::set<ClassRef> keep;
  if (options_.scope == ClassScope::Hierarchy) {
    const ClassRef chosen = class_of(options_.hierarchy_of);
    if (chosen == nullptr || std::ranges::find(classes, chosen) == classes.end()) {
      return fail(Errc::NotFound, class_recorded(options_.hierarchy_of) ? "The class is recovered already" : "The class has no RTTI the recovery can read");
    }
    const ClassRef root = find(chosen);
    for (RecoveredClass& c : classes_) {
      if (find(&c) == root) keep.insert(&c);
    }
  } else {
    // NotRecovered: the hierarchies none of whose classes is recovered.
    std::set<ClassRef> recovered_roots;
    for (RecoveredClass& c : classes_) {
      if (class_recorded(c.ns)) recovered_roots.insert(find(&c));
    }
    for (RecoveredClass& c : classes_) {
      if (!recovered_roots.contains(find(&c))) keep.insert(&c);
    }
  }
  std::erase_if(classes, [&](ClassRef c) { return !keep.contains(c); });
  return {};
}

std::vector<ClassInfo> Recovery::summary(const std::vector<ClassRef>& classes) {
  const program::SymbolTable& table = m_.model().symbols();
  const program::DataTypeManager& types = m_.model().types();
  std::vector<ClassInfo> out;
  // The functions with a constructor's or destructor's role anywhere in the run, for the links.
  std::set<Address> with_roles;
  for (const ClassRef c : classes) {
    for (const auto* list : {&c->constructor_list, &c->destructor_list, &c->inlined_constructor_list, &c->inlined_destructor_list,
                             &c->deleting_destructors, &c->non_this_destructors}) {
      with_roles.insert(list->begin(), list->end());
    }
  }
  for (const ClassRef c : classes) {
    ClassInfo info;
    info.ns = c->ns;
    if (const program::Symbol* s = table.find(c->ns)) {
      info.name = table.name(*s);
      info.path = table.path(*s);
    }
    info.descriptor = class_descriptor(c->ns);
    if (const TypePtr s = class_structure_from_data_type_manager(*c); s != nullptr && s->program_id) info.structure = types.path(*s->program_id);
    for (const ClassRef p : c->parent_list) {
      info.parents.push_back(p->ns);
      const bool* virtual_base = c->parent_to_base_type.get(p);
      info.virtual_parents.push_back(virtual_base != nullptr && *virtual_base);
    }
    info.single_inheritance = c->single_inheritance;
    info.multiple_inheritance = c->multiple_inheritance;
    info.virtual_inheritance = c->inherits_virtual_ancestor || c->multiple_virtual_inheritance;
    for (const Address vftable : c->vftable_addresses) {
      ClassVftable v;
      v.address = vftable;
      if (const program::DefinedData* d = defined_data_at(vftable); d != nullptr && types.find(d->type) != nullptr) v.structure = types.path(d->type);
      if (const auto* slots = c->virtual_functions(vftable)) v.slots = *slots;
      info.vftables.push_back(std::move(v));
    }
    const auto role = [&](std::string_view name, const std::vector<Address>& list) {
      for (const Address f : list) {
        ClassRole r;
        r.function = f;
        r.role = std::string(name);
        const auto e = std::ranges::find_if(c->evidence, [&](const RecoveredClass::RoleEvidence& x) { return x.function == f && x.role == name; });
        r.step = e != c->evidence.end() ? e->step : std::string();
        r.reason = reason_for(name, r.step);
        // The Itanium ABI's variant, where its mangled names say (names stay Ghidra's).
        if (gcc_->active) {
          const std::string source = c->name.substr(0, c->name.find('<'));
          std::vector<std::string> codes;
          for (const program::Symbol* s : symbols_at(f)) {
            for (const std::string& code : itanium_variants(symbol_name(*s), source)) {
              if (std::ranges::find(codes, code) == codes.end()) codes.push_back(code);
            }
          }
          std::ranges::sort(codes);
          for (const std::string& code : codes) r.variant += (r.variant.empty() ? "" : " ") + code;
          r.reason += variant_text(r.variant);
        }
        // The links: the vftables it writes, then the constructors and destructors it calls.
        if (const std::vector<Address>* refs = vftable_references(f)) {
          for (const Address ref : *refs) {
            if (const Address* v = vftable_ref_to_vftable_.get(ref); v != nullptr && std::ranges::find(r.links, *v) == r.links.end()) r.links.push_back(*v);
          }
        }
        for (const Address called : called_functions(f)) {
          if (called != f && with_roles.contains(called)) r.links.push_back(called);
        }
        info.roles.push_back(std::move(r));
      }
    };
    role("constructor", c->constructor_list);
    role("inlined_constructor", c->inlined_constructor_list);
    role("destructor", c->destructor_list);
    role("inlined_destructor", c->inlined_destructor_list);
    role("nonthis_destructor", c->non_this_destructors);
    role("deleting_destructor", c->deleting_destructors);
    role("clone", c->clone_functions);
    role("indeterminate", c->indeterminate_list);
    role("indeterminate_inline", c->indeterminate_inline_list);
    if (c->vbase_destructor) role("vbase_destructor", {*c->vbase_destructor});
    out.push_back(std::move(info));
  }
  return out;
}

void Recovery::write_records(const std::vector<ClassInfo>& infos) {
  // Each class at its descriptor; each function's roles at its entry, the classes' together.
  std::map<Address, json> roles;
  for (const ClassInfo& c : infos) {
    for (const ClassRole& r : c.roles) {
      json links = json::array();
      for (const Address a : r.links) links.push_back(address_text(a));
      json entry = {{"class", c.ns}, {"role", r.role}, {"step", r.step}, {"reason", r.reason}, {"links", links}};
      if (!r.variant.empty()) entry["variant"] = r.variant;
      roles[r.function].push_back(std::move(entry));
    }
  }
  auto r = write("Record Classes", [&]() -> Result<void> {
    for (const ClassInfo& c : infos) {
      if (!c.descriptor) continue;
      json parents = json::array();
      for (std::size_t i = 0; i < c.parents.size(); ++i) parents.push_back({{"ns", c.parents[i]}, {"virtual", c.virtual_parents[i]}});
      json vftables = json::array();
      for (const ClassVftable& v : c.vftables) {
        json slots = json::array();
        for (const std::optional<Address>& s : v.slots) slots.push_back(s ? json(address_text(*s)) : json(nullptr));
        vftables.push_back({{"at", address_text(v.address)}, {"structure", v.structure}, {"slots", slots}});
      }
      const json record = {{"v", 1},
                           {"ns", c.ns},
                           {"structure", c.structure},
                           {"parents", parents},
                           {"single", c.single_inheritance},
                           {"multiple", c.multiple_inheritance},
                           {"virtual", c.virtual_inheritance},
                           {"vftables", vftables}};
      program::PropertyValue value;
      value.map = std::string(kClassRecordMap);
      value.kind = program::PropertyValue::String;
      value.address = *c.descriptor;
      value.text = record.dump();
      if (auto w = m_.editor().set_property(*c.descriptor, value); !w) return w;
    }
    for (const auto& [at, list] : roles) {
      program::PropertyValue value;
      value.map = std::string(kClassRoleMap);
      value.kind = program::PropertyValue::String;
      value.address = at;
      value.text = list.dump();
      if (auto w = m_.editor().set_property(at, value); !w) return w;
    }
    return {};
  });
  if (!r) warnings_.push_back("The classes' records weren't written: " + r.error().message);
}

void Recovery::read_records() {
  recorded_classes_.clear();
  const db::TableInfo* table = m_.program().db().find_table("Property Map - " + std::string(kClassRecordMap));
  if (table == nullptr) return;
  (void)m_.program().db().scan(*table, [&](const db::Record& row) {
    recorded_classes_.insert(m_.program().decode(row.key.integer));
    return true;
  });
}

}  // namespace classes

Result<ClassRecoveryResult> recover_classes(Manager& manager, const ClassRecoveryOptions& options) {
  classes::Options o;
  o.fixup_program = options.fixup;
  o.data_members = options.data_members;
  o.commit_signatures = options.commit_signatures;
  o.make_vfunctions_thiscalls = options.thiscalls;
  o.bookmark_found_functions = options.bookmarks;
  o.short_template_names = options.short_template_names;
  o.virtual_inheritance = options.virtual_inheritance;
  o.library_bases = options.library_bases;
  o.scope = options.scope;
  o.hierarchy_of = options.hierarchy_of;
  o.trace_file = options.trace_file;
  classes::Recovery recovery(manager, o);
  auto recovered = recovery.run();
  if (!recovered) return std::unexpected(recovered.error());
  ClassRecoveryResult out;
  out.classes = recovery.last_summary();
  out.made_functions = recovery.made_functions();
  out.warnings = recovery.warnings();
  return out;
}

std::vector<ClassInfo> stored_classes(const listing::ListingModel& model) {
  const program::Program& p = model.program();
  const program::SymbolTable& table = model.symbols();
  std::vector<ClassInfo> out;
  std::map<std::int64_t, std::size_t> by_ns;
  const auto parse = [&](const json& text) -> std::optional<Address> {
    if (!text.is_string()) return std::nullopt;
    return p.addresses().parse(text.get<std::string>());
  };
  if (const db::TableInfo* t = p.db().find_table("Property Map - " + std::string(kClassRecordMap))) {
    (void)p.db().scan(*t, [&](const db::Record& row) {
      const json j = json::parse(row.values.empty() ? std::string() : row.values[0].bytes, nullptr, false);
      if (!j.is_object() || !j.contains("ns") || !j["ns"].is_number_integer()) return true;
      const program::Symbol* s = table.find(j["ns"].get<std::int64_t>());
      if (s == nullptr) return true;  // its namespace is gone
      ClassInfo c;
      c.ns = s->id;
      c.name = table.name(*s);
      c.path = table.path(*s);
      c.descriptor = p.decode(row.key.integer);
      c.structure = j.value("structure", std::string());
      if (j.contains("parents") && j["parents"].is_array()) {
        for (const json& parent : j["parents"]) {
          if (!parent.is_object() || !parent.contains("ns") || !parent["ns"].is_number_integer()) continue;
          c.parents.push_back(parent["ns"].get<std::int64_t>());
          c.virtual_parents.push_back(parent.value("virtual", false));
        }
      }
      c.single_inheritance = j.value("single", false);
      c.multiple_inheritance = j.value("multiple", false);
      c.virtual_inheritance = j.value("virtual", false);
      if (j.contains("vftables") && j["vftables"].is_array()) {
        for (const json& v : j["vftables"]) {
          if (!v.is_object()) continue;
          const std::optional<Address> at = v.contains("at") ? parse(v["at"]) : std::nullopt;
          if (!at) continue;
          ClassVftable vf;
          vf.address = *at;
          vf.structure = v.value("structure", std::string());
          if (v.contains("slots") && v["slots"].is_array()) {
            for (const json& slot : v["slots"]) vf.slots.push_back(parse(slot));
          }
          c.vftables.push_back(std::move(vf));
        }
      }
      by_ns[c.ns] = out.size();
      out.push_back(std::move(c));
      return true;
    });
  }
  if (const db::TableInfo* t = p.db().find_table("Property Map - " + std::string(kClassRoleMap))) {
    (void)p.db().scan(*t, [&](const db::Record& row) {
      const json j = json::parse(row.values.empty() ? std::string() : row.values[0].bytes, nullptr, false);
      if (!j.is_array()) return true;
      for (const json& r : j) {
        if (!r.is_object() || !r.contains("class") || !r["class"].is_number_integer()) continue;
        const auto at = by_ns.find(r["class"].get<std::int64_t>());
        if (at == by_ns.end()) continue;
        ClassRole role;
        role.function = p.decode(row.key.integer);
        role.role = r.value("role", std::string());
        role.step = r.value("step", std::string());
        role.reason = r.value("reason", std::string());
        role.variant = r.value("variant", std::string());
        if (r.contains("links") && r["links"].is_array()) {
          for (const json& l : r["links"]) {
            if (auto a = parse(l)) role.links.push_back(*a);
          }
        }
        out[at->second].roles.push_back(std::move(role));
      }
      return true;
    });
  }
  std::ranges::sort(out, {}, &ClassInfo::path);
  return out;
}

}  // namespace geryon::analysis
