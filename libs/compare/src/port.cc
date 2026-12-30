#include "geryon/compare/port.hh"

#include <optional>
#include <set>

#include "geryon/compare/apply.hh"
#include "geryon/compare/correlation.hh"
#include "geryon/compare/pinning.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::compare {

namespace {

using changeset::Item;
using changeset::Value;

[[nodiscard]] bool default_name(const std::string& name) {
  for (const std::string_view prefix : {"FUN_", "thunk_FUN_", "LAB_", "SUB_", "DAT_", "PTR_", "s_", "u_", "UNK_"}) {
    if (name.starts_with(prefix)) return true;
  }
  return false;
}

/// Whether two signatures' texts are the same once each one's function name is taken out.
[[nodiscard]] bool same_but_names(std::string x, const std::string& x_name, std::string y, const std::string& y_name) {
  if (const auto at = x.find(x_name + "("); at != std::string::npos) x.erase(at, x_name.size());
  if (const auto at = y.find(y_name + "("); at != std::string::npos) y.erase(at, y_name.size());
  return x == y;
}

Item item(std::string op, Value::Object fields, std::string rationale) {
  Item out;
  out.op = std::move(op);
  out.fields = std::move(fields);
  out.source = changeset::Source::Imported;
  out.rationale = std::move(rationale);
  return out;
}

/// The data label `from` has at `at` worth porting: its primary one, of a source above default
/// and not a default-looking name; with its namespace path, empty for the global one.
struct DataLabel {
  std::string name, ns;
};
[[nodiscard]] std::optional<DataLabel> data_label(const listing::ListingModel& from, program::Address at) {
  const program::SymbolTable& symbols = from.symbols();
  for (const listing::ListingModel::StoredSymbol& s : from.symbols_at(at)) {
    if (!s.primary || s.function || s.name.empty() || default_name(s.name)) continue;
    const program::Symbol* symbol = symbols.find(s.id);
    if (symbol == nullptr || symbol->source == symbols.default_source) return std::nullopt;
    DataLabel out{s.name, {}};
    if (const std::int64_t parent = symbols.parent_namespace(*symbol); parent != 0) {
      if (const program::Symbol* p = symbols.find(parent)) out.ns = symbols.path(*p);
    }
    return out;
  }
  return std::nullopt;
}

}  // namespace

Result<Ported> port(listing::ListingModel& to, listing::ListingModel& from, const std::vector<FunctionMatch>& pairs, const std::vector<DataMatch>& data,
                    const std::string& from_name, const PortOptions& options, const PortDecompile& decompile, const std::function<bool()>& stop) {
  if (options.variables != PortOptions::Variables::None && !decompile) return fail(Errc::InvalidArgument, "porting variables needs a decompiler");
  Ported ported;
  changeset::ChangeSet& out = ported.changes;
  out.label = "Port from " + from_name;
  out.origin = "Match Programs";
  for (const FunctionMatch& p : pairs) {
    if (stop && stop()) return fail(Errc::Canceled, "stopped");
    const program::Function* a = to.function_at(p.a);
    const program::Function* b = from.function_at(p.b);
    if (a == nullptr || b == nullptr || a->symbol == nullptr || b->symbol == nullptr) continue;
    const ApplySide here{&to, a, nullptr, {}};
    const ApplySide there{&from, b, nullptr, from_name};
    if (options.names && !default_name(from.symbols().name(*b->symbol)) && to.symbols().name(*a->symbol) != from.symbols().name(*b->symbol)) {
      out.items.push_back(apply_name(here, there));
    }
    const bool signature = options.signature != PortOptions::Signature::None && !a->thunked && !b->thunked &&
                           from.functions().signature_source(*b) != from.symbols().default_source &&
                           !same_but_names(to.signature(*a), to.symbols().name(*a->symbol), from.signature(*b), from.symbols().name(*b->symbol));
    if (signature) out.items.push_back(apply_signature(here, there, options.signature == PortOptions::Signature::Skeleton));
    if (options.tags) {
      for (changeset::Item& item : apply_tags(here, there)) out.items.push_back(std::move(item));
    }
    if (options.variables != PortOptions::Variables::None && !a->thunked && !b->thunked) {
      const std::string which = to.symbols().name(*a->symbol) + " (" + a->entry.str() + ")";
      auto da = decompile(to, *a);
      auto db = da ? decompile(from, *b) : Result<std::shared_ptr<const decomp::DecodedFunction>>(std::unexpected(da.error()));
      if (!da || !db) {
        ported.skipped.push_back("the variables of " + which + ": " + (da ? db.error() : da.error()).message);
      } else if (!(*da)->tree || !(*db)->tree) {
        ported.skipped.push_back("the variables of " + which + ": a decompile has no syntax tree");
      } else {
        const program::Program& pa = to.program();
        const program::Program& pb = from.program();
        auto pinned = pin({&*(*da)->tree, pa.pointer_size(), pa.addresses().variable_space()}, {&*(*db)->tree, pb.pointer_size(), pb.addresses().variable_space()});
        if (!pinned) {
          ported.skipped.push_back("the variables of " + which + ": " + pinned.error().message);
        } else {
          std::map<int, int> b_to_a;
          for (const auto& [x, y] : pinned->varnodes) b_to_a.emplace(y, x);
          const ApplySide decoded_here{&to, a, da->get(), {}};
          const ApplySide decoded_there{&from, b, db->get(), from_name};
          // Where the signature is ported its parameters come with it, names and all
          // (FunctionUtility.updateFunction): the variables are then the locals.
          std::set<std::string> parameters;
          if (signature) {
            for (const decomp::HighSymbol& h : (*da)->locals.symbols) {
              if (h.is_parameter()) parameters.insert(h.name);
            }
          }
          for (changeset::Item& item : apply_all_variables(decoded_here, decoded_there, b_to_a, options.variables == PortOptions::Variables::Skeleton, true)) {
            if (!parameters.contains(item.text_or("name", ""))) out.items.push_back(std::move(item));
          }
        }
      }
    }
    if ((!options.comments.empty() || options.labels) && !a->thunked && !b->thunked) {
      auto c = correlate({&to, a}, {&from, b});
      if (!c) continue;
      if (!options.comments.empty()) {
        for (changeset::Item& item : apply_comments(here, there, c->b_to_a, options.comments, options.keep_comments)) out.items.push_back(std::move(item));
      }
      if (options.labels) {
        for (changeset::Item& item : apply_labels(here, there, c->b_to_a)) out.items.push_back(std::move(item));
      }
    }
  }
  for (const DataMatch& d : data) {
    if (options.data_labels) {
      if (const auto label = data_label(from, d.b)) {
        bool present = false, primary = false;
        for (const listing::ListingModel::StoredSymbol& s : to.symbols_at(d.a)) {
          if (s.name != label->name) continue;
          present = true;
          primary = s.primary;
        }
        if (!primary) {
          const std::string why = "Label " + label->name + " from " + d.b.str() + " in " + from_name;
          if (!present) {
            Value::Object fields{{"address", Value::text(d.a.str())}, {"name", Value::text(label->name)}};
            if (!label->ns.empty()) fields.emplace_back("namespace", Value::text(label->ns));
            out.items.push_back(item("create_label", std::move(fields), why));
          }
          out.items.push_back(item("set_primary", {{"address", Value::text(d.a.str())}, {"name", Value::text(label->name)}}, why));
        }
      }
    }
    if (options.data_types) {
      const auto theirs = from.defined_data().find(d.b);
      if (theirs == from.defined_data().end() || theirs->second.type == 0) continue;
      const std::string path = from.types().path(theirs->second.type);
      const auto mine = to.defined_data().find(d.a);
      if (mine != to.defined_data().end() && to.types().path(mine->second.type) == path) continue;
      out.items.push_back(item("create_data", {{"address", Value::text(d.a.str())}, {"type", Value::text(path)}, {"from", Value::text(from_name)}, {"clear", Value::text("single")}},
                               "Data " + path + " from " + d.b.str() + " in " + from_name));
    }
  }
  return ported;
}

}  // namespace geryon::compare
