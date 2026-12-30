// Labels and cross-references: LabelFieldFactory, XRefHeaderFieldFactory, XRefFieldFactory.

#include <algorithm>
#include <tuple>

#include "fields.hh"

namespace geryon::listing {

namespace {

using program::Address;
using program::Symbol;

/// A symbol as the label field lists it: stored, or the dynamic one at a referenced address.
struct LabelSym {
  const Symbol* stored = nullptr;
  Address address;
  bool operator==(const LabelSym& o) const { return stored == o.stored && address == o.address; }
};

/// The namespace display options of a field ("… Field.Display Namespace").
struct NamespaceOptions {
  bool local = false, non_local = true, prefix_override = false;
  std::string local_prefix;

  static NamespaceOptions of(const Options& o, std::string_view name) {
    NamespaceOptions n;
    n.local = o.state(name, "showLocalNamespace").value_or("false") == "true";
    n.non_local = o.state(name, "showNonLocalNamespace").value_or("true") == "true";
    n.prefix_override = o.state(name, "useLocalPrefixOverride").value_or("false") == "true";
    n.local_prefix = o.state(name, "localPrefix").value_or("local::");
    return n;
  }
};

std::string symbol_name(const Context& c, const LabelSym& s) {
  return s.stored != nullptr ? c.symbols->shown_name(*s.stored) : c.markup->dynamic_name(s.address);
}

/// LabelFieldFactory.getLabelString.
std::string label_string(const Context& c, const NamespaceOptions& ns, const LabelSym& s) {
  const std::string name = symbol_name(c, s);
  if ((!ns.local && !ns.non_local) || s.stored == nullptr) return c.simplify(name);
  const bool local = c.symbols->parent_namespace(*s.stored) == c.namespace_at(s.address);
  if (!local) return c.simplify(ns.non_local ? c.symbols->shown_path(*s.stored) : name);
  if (!ns.local) return c.simplify(name);
  if (ns.prefix_override) return c.simplify(ns.local_prefix + name);
  return c.simplify(c.symbols->shown_path(*s.stored));
}

Style label_style(const Context& c, const LabelSym& s) {
  if (s.stored == nullptr) return Style::Label;
  if (c.symbols->external(*s.stored)) return Style::LabelExternal;
  if (s.stored->type == c.symbols->function_type) return Style::FunctionName;
  return c.symbols->primary(*s.stored) ? Style::LabelPrimary : Style::LabelNonPrimary;
}

}  // namespace

// --- LabelFieldFactory -----------------------------------------------------------------------

bool label_field(Context& c, const Proxy& p, Field& f) {
  if (p.cu == nullptr || (p.kind != Proxy::Kind::CodeUnit && p.kind != Proxy::Kind::OpenData)) return false;
  const CodeUnit& cu = *p.cu;
  const Options& o = c.config.options;
  const int max = o.integer("Labels Field.Maximum Number of Labels to Display", 10);
  const bool show_functions = o.boolean("Labels Field.Display Function Label", true);
  const auto ignored = [&](const LabelSym& s) {
    return s.stored != nullptr && s.stored->type == c.symbols->function_type && !show_functions;
  };

  // LabelFieldSymbolLoader: the non-primary symbols, then the primary one ...
  std::vector<LabelSym> real, offcuts;
  bool more = false;
  const Address a = cu.address;
  std::optional<LabelSym> primary;
  if (const Symbol* s = c.primary_symbol(a)) {
    primary = LabelSym{s, a};
  } else if (c.has_dynamic_symbol(a)) {
    primary = LabelSym{nullptr, a};
  }
  if (primary) {
    const bool show_primary = !ignored(*primary);
    const std::size_t remaining = static_cast<std::size_t>(std::max(0, show_primary ? max - 1 : max));
    if (auto it = c.symbols_at.find(a); it != c.symbols_at.end()) {
      for (const Symbol* s : it->second) {
        if (s == primary->stored) continue;
        if (real.size() == remaining) {
          more = true;
          break;
        }
        if (ignored({s, a})) continue;
        real.push_back({s, a});
      }
    }
    if (show_primary) real.push_back(*primary);
  }
  // ... and before them, the symbols at addresses inside the code unit.
  const auto size = [&] { return static_cast<int>(real.size() + offcuts.size()); };
  if (max != 0 && cu.length > 1 && !more) {
    const Address end = cu.end();
    const auto& levels = c.refs->levels();
    for (auto it = levels.upper_bound(a); it != levels.end() && it->first.space == a.space && it->first <= end; ++it) {
      if (max == size()) {
        more = true;
        break;
      }
      if (const Symbol* s = c.primary_symbol(it->first)) {
        offcuts.push_back({s, it->first});
      } else {
        offcuts.push_back({nullptr, it->first});
      }
    }
    if (!more) {
      for (auto it = c.symbols_at.upper_bound(a); it != c.symbols_at.end() && it->first.space == a.space && it->first <= end;
           ++it) {
        for (const Symbol* s : it->second) {
          if (max == size()) {
            more = true;
            break;
          }
          std::erase(offcuts, LabelSym{s, it->first});
          offcuts.push_back({s, it->first});
        }
        if (more) break;
      }
    }
  }
  if (real.empty() && offcuts.empty()) return false;

  const NamespaceOptions ns = NamespaceOptions::of(o, "Labels Field.Display Namespace");
  // LabelCodeUnitFormat's offcut labels: "name (<code unit's label or address>+diff)".
  const auto decorated = [&](const std::string& name, Address at) {
    std::string where;
    if (const Symbol* prim = c.primary_symbol(a)) {
      where = c.symbols->shown_name(*prim);
    } else {
      std::optional<std::uint32_t> seg;
      if (a.space->segmented) {
        if (const program::MemoryBlock* b = c.block_at(a)) seg = b->segment;
      }
      where = program::ghidra_address_string(a, seg, true);
    }
    const std::int64_t diff = static_cast<std::int64_t>(at.offset - a.offset);
    char buf[24];
    if (diff < 10) {
      std::snprintf(buf, sizeof buf, "%lld", static_cast<long long>(diff));
    } else {
      std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(diff));
    }
    return name + " (" + where + "+" + buf + ")";
  };
  for (const LabelSym& s : offcuts) {
    // getOffcutText: a dynamic symbol's name; a stored one decorated (inside data, as the
    // primary symbol at its address).
    std::string text;
    if (s.stored == nullptr) {
      text = c.markup->dynamic_name(s.address);
    } else if (cu.is_instruction()) {
      text = decorated(c.simplify(c.symbols->shown_name(*s.stored)), s.address);
    } else {
      const Symbol* prim = c.primary_symbol(s.address);
      text = decorated(c.simplify(c.symbols->shown_name(prim != nullptr ? *prim : *s.stored)), s.address);
    }
    f.elements.emplace_back(std::move(text), Style::LabelLocal);
  }
  for (const LabelSym& s : real) {
    f.elements.emplace_back(label_string(c, ns, s), label_style(c, s));
    if (s.stored != nullptr) f.elements.back().runs.back().mark = c.symbols->provenance(*s.stored);
  }
  if (more) {
    // "[more]", above the primary symbol.
    const auto at = f.elements.end() - 1;
    f.elements.insert(at, Element("[more]", real.empty() ? Style::Label : label_style(c, real.front())));
  }
  f.flow = Field::Flow::Lines;
  return true;
}

// --- XRefHeaderFieldFactory and XRefFieldFactory ---------------------------------------------

namespace {

/// The references to a code unit and to addresses inside it (XReferenceUtils), sorted as
/// the XRef field sorts them, and how many there are in all.
struct XRefs {
  std::vector<XRef> direct, offcut;
  int total = 0;
};

/// Reference.compareTo: by source, operand, then destination; the entry point first.
bool xref_less(const XRef& l, const XRef& r) {
  if (l.entry != r.entry) return l.entry;
  // ThunkReference's operand is OTHER (-2), before the mnemonic's.
  const int lop = l.ref != nullptr ? l.ref->op : -2, rop = r.ref != nullptr ? r.ref->op : -2;
  const Address lto = l.ref != nullptr ? l.ref->to : Address{}, rto = r.ref != nullptr ? r.ref->to : Address{};
  if (l.from != r.from) return l.from < r.from;
  if (lop != rop) return lop < rop;
  return lto.valid() && rto.valid() && lto < rto;
}

XRefs collect_xrefs(const Context& c, const CodeUnit& cu, int max) {
  XRefs x;
  const Address a = cu.address;
  // getXReferences: the references to the start, then thunks of a function there.
  x.total += c.xref_count(a);
  for (const XRef& r : c.xrefs_to(a, false)) {
    if (static_cast<int>(x.direct.size()) >= max) break;
    x.direct.push_back(r);
  }
  if (const program::Function* f = c.function_at_address(a)) {
    const std::vector<Address> thunks = c.thunks_of(*f);
    x.total += static_cast<int>(thunks.size());
    for (Address t : thunks) {
      if (static_cast<int>(x.direct.size()) >= max) break;
      x.direct.push_back({nullptr, t, false, true});
    }
  }
  // getOffcutXReferences: those to the rest of the code unit.
  if (cu.length > 1) {
    const int max_offcuts = std::max(0, max - static_cast<int>(x.direct.size()));
    const Address end = cu.end();
    for (auto it = c.refs_to().upper_bound(a); it != c.refs_to().end() && it->first.space == a.space && it->first <= end; ++it) {
      x.total += static_cast<int>(it->second.size());
      for (const XRef& r : it->second) {
        if (static_cast<int>(x.offcut.size()) >= max_offcuts) break;
        x.offcut.push_back(r);
      }
    }
  }
  std::ranges::stable_sort(x.direct, xref_less);
  std::ranges::stable_sort(x.offcut, xref_less);
  return x;
}

}  // namespace

bool xref_header_field(Context& c, const Proxy& p, Field& f) {
  if (p.cu == nullptr || (p.kind != Proxy::Kind::CodeUnit && p.kind != Proxy::Kind::OpenData)) return false;
  const int max = c.config.options.integer("XREFs Field.Maximum Number of XREFs to Display", 20);
  const CodeUnit& cu = *p.cu;
  // getXRefHeaderString: the full count of direct references, and of offcut ones if any.
  int direct = c.xref_count(cu.address);
  if (const program::Function* fn = c.function_at_address(cu.address)) direct += static_cast<int>(c.thunks_of(*fn).size());
  int offcut = 0;
  if (cu.length > 1) {
    const Address end = cu.end();
    for (auto it = c.refs_to().upper_bound(cu.address); it != c.refs_to().end() && it->first.space == cu.address.space && it->first <= end;
         ++it) {
      offcut += static_cast<int>(it->second.size());
    }
    offcut = std::min(offcut, max);
  }
  std::string text;
  if (offcut > 0) {
    text = "XREF[" + std::to_string(direct) + "," + std::to_string(offcut) + "]: ";
  } else if (direct > 0) {
    text = "XREF[" + std::to_string(direct) + "]: ";
  } else {
    return false;
  }
  f.elements.emplace_back(std::move(text), Style::XrefHeader);
  return true;
}

bool xref_field(Context& c, const Proxy& p, Field& f) {
  if (p.cu == nullptr || (p.kind != Proxy::Kind::CodeUnit && p.kind != Proxy::Kind::OpenData)) return false;
  const Options& o = c.config.options;
  const int max = o.integer("XREFs Field.Maximum Number of XREFs to Display", 20);
  const std::string delim = o.text("XREFs Field.Delimiter", ", ");
  const bool show_type = o.boolean("XREFs Field.Display Reference Type", true);
  const bool block_names = o.boolean("XREFs Field.Display Local Block", false);
  const NamespaceOptions ns = NamespaceOptions::of(o, "XREFs Field.Display Namespace");
  const bool by_function = o.boolean("XREFs Field.Group by Function", false);
  const CodeUnit& cu = *p.cu;
  XRefs x = collect_xrefs(c, cu, max);
  if (x.total == 0) return false;
  if (o.text("XREFs Field.Sort References by", "Address") == "Type") {
    // typeComparator: by the type's name (RefType.toString), then as references compare.
    const auto& types = c.program->profile().ref_types;
    const auto type_name = [&](const XRef& r) -> std::string_view {
      if (r.thunk) return "THUNK";
      if (r.entry || r.ref == nullptr) return "EXTERNAL";  // an entry point's EXTERNAL_REF
      const auto it = std::ranges::find_if(types, [&](const auto& e) { return e.id == r.ref->type; });
      if (it == types.end()) return {};
      return it->name == std::string_view("EXTERNAL_REF") ? std::string_view("EXTERNAL") : std::string_view(it->name);
    };
    const auto by_type = [&](const XRef& l, const XRef& r) {
      const std::string_view a = type_name(l), b = type_name(r);
      if (a != b) return a < b;
      return xref_less(l, r);
    };
    std::ranges::stable_sort(x.direct, by_type);
    std::ranges::stable_sort(x.offcut, by_type);
  }
  const program::Function* current = c.function_containing(cu.address);
  const bool too_many = x.total > max;
  const int n = too_many ? max : x.total;

  const auto element_runs = [&](const XRef& r, bool offcut, const std::string& prefix, Element& e) {
    // Address.toString(prefix): the space name only without a prefix.
    std::string addr;
    if (r.entry) {
      addr = "Entry Point";
    } else {
      std::optional<std::uint32_t> seg;
      if (r.from.space->segmented) {
        if (const program::MemoryBlock* b = c.block_at(r.from)) seg = b->segment;
      }
      addr = prefix + program::ghidra_address_string(r.from, seg, prefix.empty());
    }
    e.runs.push_back({std::move(addr), offcut ? Style::XrefOffcut : Style::Xref, r.from});
    if (show_type) {
      // getRefTypeDisplayString.
      if (r.thunk) {
        e.runs.push_back({"(T)", Style::Xref});
      } else {
        const RefKind k = r.entry ? RefKind{true} : c.kind(r.ref->type);
        if (k.read && k.write) {
          e.runs.push_back({"(R", Style::XrefRead});
          e.runs.push_back({"W)", Style::XrefWrite});
        } else {
          const Style st = k.read || k.indirect ? Style::XrefRead : k.write ? Style::XrefWrite : k.data ? Style::XrefOther : Style::Xref;
          std::string t;
          if (k.data) {
            t = k.read || k.indirect ? "(R)" : k.write ? "(W)" : "(*)";
          } else if (k.call) {
            t = "(c)";
          } else if (k.jump) {
            t = "(j)";
          }
          if (!t.empty()) e.runs.push_back({std::move(t), st});
        }
      }
    }
  };
  const auto block_prefix = [&](const XRef& r) {
    if (!block_names || !r.from.valid()) return std::string();
    const program::MemoryBlock* b = c.block_at(r.from);
    return (b != nullptr ? b->name : std::string()) + ":";
  };
  const auto element = [&](const XRef& r, bool offcut) {
    // getPrefix: the block, and the referring function's name when it's another function.
    std::string prefix = block_prefix(r);
    if (r.from.valid() && (ns.local || ns.non_local)) {
      if (const program::Function* from = c.function_containing(r.from)) {
        if (from != current) {
          if (ns.non_local) prefix += c.symbols->shown_name(*from->symbol) + ":";
        } else if (ns.local) {
          prefix += ns.prefix_override ? ns.local_prefix : c.symbols->shown_name(*current->symbol) + ":";
        }
      }
    }
    Element e;
    element_runs(r, offcut, prefix, e);
    e.runs.push_back({delim, Style::Default});
    f.elements.push_back(std::move(e));
  };

  if (by_function) {
    // getFieldByFunction: a row per referring function, by entry point ("name[n]: " and up to
    // ten of its references), then a row of those from no function, then "[more]".
    std::vector<std::pair<const program::Function*, std::vector<std::pair<const XRef*, bool>>>> rows;
    std::vector<std::pair<const XRef*, bool>> loose;
    for (const auto* list : {&x.direct, &x.offcut}) {
      for (const XRef& r : *list) {
        const bool offcut = list == &x.offcut;
        const program::Function* from = r.from.valid() ? c.function_containing(r.from) : nullptr;
        if (from == nullptr) {
          loose.emplace_back(&r, offcut);
          continue;
        }
        auto it = std::ranges::find(rows, from, &decltype(rows)::value_type::first);
        if (it == rows.end()) it = rows.insert(rows.end(), {from, {}});
        it->second.emplace_back(&r, offcut);
      }
    }
    std::ranges::stable_sort(rows, {}, [](const auto& row) { return row.first->entry; });
    for (const auto& [from, refs] : rows) {
      Element e;
      const std::string size = refs.size() > 1 ? "[" + std::to_string(refs.size()) + "]: " : ": ";
      e.runs.push_back({(from->symbol != nullptr ? c.symbols->shown_name(*from->symbol) : std::string()) + size, Style::Xref});
      const std::size_t shown = std::min<std::size_t>(10, refs.size());
      for (std::size_t i = 0; i < shown; ++i) {
        // getMergedPrefix: the block, and the local prefix override for the function it's in.
        std::string prefix = block_prefix(*refs[i].first);
        if ((ns.local || ns.non_local) && from == current && ns.prefix_override) prefix += ns.local_prefix;
        element_runs(*refs[i].first, refs[i].second, prefix, e);
        // The last one's delimiter hidden: a space (it has none of its own).
        e.runs.push_back({i + 1 == shown ? std::string(" ") : delim, Style::Default});
      }
      f.elements.push_back(std::move(e));
    }
    if (!loose.empty()) {
      Element e;
      for (const auto& [r, offcut] : loose) {
        element_runs(*r, offcut, block_prefix(*r), e);
        e.runs.push_back({delim, Style::Default});
      }
      f.elements.push_back(std::move(e));
    }
    if (f.elements.empty()) return false;
    if (too_many) f.elements.emplace_back("[more]", Style::Xref);
    f.flow = Field::Flow::Lines;
    f.max_lines = max;
    return true;
  }

  int count = 0;
  for (std::size_t i = 0; i < x.direct.size() && count < n; ++i, ++count) element(x.direct[i], false);
  for (std::size_t i = 0; i < x.offcut.size() && count < n; ++i, ++count) element(x.offcut[i], true);
  if (f.elements.empty()) return false;
  if (!too_many) {
    // hideDelimiter: spaces as wide as the delimiter.
    f.elements.back().runs.back().text = std::string(std::max<std::size_t>(1, delim.size()), ' ');
  } else {
    f.elements.emplace_back("[more]", Style::Xref);
  }
  f.flow = Field::Flow::Packed;
  f.max_lines = static_cast<int>(f.elements.size());
  return true;
}

}  // namespace geryon::listing
