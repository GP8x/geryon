// gy.sarif: a SARIF log's results placed in a program, as the Results panel places
// them. python/geryon/sarif.py wraps this.

#include <fstream>
#include <sstream>
#include <string>

#include <nanobind/stl/string.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/analysis/sarif.hh"
#include "geryon/formats/sarif.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "view.hh"

namespace geryon::script::detail {

namespace {

nb::object function_or_none(const ViewPtr& view, const std::optional<program::Address>& entry) {
  if (!entry) return nb::none();
  const program::Function* f = view->live().function_at(*entry);
  return f != nullptr ? nb::cast(PyFunction{view, f->id}) : nb::none();
}

nb::dict place_dict(const ViewPtr& view, const analysis::sarif::Place& p) {
  nb::dict d;
  d["by"] = p.by;
  d["addresses"] = PyAddressSet{view, p.addresses};
  d["address"] = p.addresses.empty() ? nb::none() : nb::cast(PyAddress{view, p.addresses.first()});
  d["problem"] = p.problem;
  return d;
}

}  // namespace

void bind_sarif(nb::module_& m) {
  m.def(
      "_sarif_read",
      [](const std::string& path, const PyProgram& program, bool source_lines) {
        std::ifstream in(path, std::ios::binary);
        if (!in) raise_error("NotFound", "can't read " + path);
        std::ostringstream text;
        text << in.rdbuf();
        auto log = formats::sarif::read(text.str());
        if (!log) throw nb::value_error((path + ": " + log.error().message).c_str());
        const ViewPtr& view = program.view;
        const analysis::sarif::Placement placement = analysis::sarif::place(*log, view->live(), {.source_lines = source_lines});
        nb::list results;
        for (const analysis::sarif::Placed& p : placement.results) {
          const formats::sarif::Run& run = log->runs[p.run];
          const formats::sarif::Result& r = run.results[p.index];
          nb::dict d;
          d["run"] = p.run;
          d["index"] = p.index;
          d["tool"] = run.tool;
          d["rule"] = r.rule_id ? nb::cast(*r.rule_id) : nb::none();
          d["level"] = formats::sarif::level_of(run, r);
          d["kind"] = r.kind.value_or("");
          d["message"] = r.message;
          const formats::sarif::Rule* rule = run.rule_of(r);
          d["rule_help"] = rule != nullptr ? rule->help.value_or(rule->full_description.value_or(rule->short_description.value_or(""))) : std::string();
          d["address"] = p.address ? nb::cast(PyAddress{view, *p.address}) : nb::none();
          d["addresses"] = PyAddressSet{view, p.addresses};
          d["function"] = function_or_none(view, p.function);
          nb::list locations;
          for (const auto& l : p.locations) locations.append(place_dict(view, l));
          d["locations"] = locations;
          nb::list flows;
          for (const auto& flow : p.flows) {
            nb::list steps;
            for (const auto& s : flow) {
              nb::dict step = place_dict(view, s.place);
              step["message"] = s.message;
              step["nesting"] = s.nesting;
              steps.append(step);
            }
            flows.append(steps);
          }
          d["flows"] = flows;
          nb::dict properties;
          for (const auto& prop : r.properties) properties[prop.name.c_str()] = prop.value;
          d["properties"] = properties;
          d["problem"] = p.problem;
          results.append(d);
        }
        nb::dict out;
        out["version"] = log->version;
        out["tools"] = [&] {
          nb::list tools;
          for (const auto& run : log->runs) tools.append(run.tool);
          return tools;
        }();
        out["warnings"] = [&] {
          nb::list warnings;
          for (const auto& w : log->warnings) warnings.append(w);
          return warnings;
        }();
        out["results"] = results;
        return out;
      },
      nb::arg("path"), nb::arg("program"), nb::arg("source_lines") = true);
}

}  // namespace geryon::script::detail
