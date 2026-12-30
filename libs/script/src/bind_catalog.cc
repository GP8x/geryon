// gy.decompiler: the decompiler's own catalog, read only. Every option, rule, action,
// group and simplification style it has, with what its source says of each and what the
// settings have it set to for the user, for a program or for one function. Nothing here stores
// anything: a call's overrides are the call's (Function.decompile), and what is stored is
// changed in Settings.

#include <algorithm>
#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/compat/compat.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/program/functions.hh"
#include "geryon/settings/store.hh"
#include "host.hh"

namespace geryon::script::detail {

namespace {

struct PyCatalog {};
struct PyCatalogOption {
  const compat::DecompilerOption* option;
};
struct PyCatalogRule {
  const compat::DecompilerRule* rule;
};
struct PyCatalogAction {
  const compat::DecompilerAction* action;
};
struct PyCatalogGroup {
  std::string name;
};
struct PyCatalogStyle {
  const compat::DecompilerRoot* root;
};

[[nodiscard]] const compat::Profile& catalog() { return compat::newest_profile(); }

/// Whose settings are asked about: the user's with None, a program's, or one function's.
struct Asked {
  const settings::Store* store;
  settings::Context context;
};

[[nodiscard]] Asked asked_of(nb::handle target) {
  if (target.is_none()) return {unwrap(Host::get().store()), {}};
  if (nb::isinstance<PyProgram>(target)) {
    const ViewPtr& view = nb::cast<const PyProgram&>(target).view;
    (void)view->live();
    const settings::Store* store = unwrap(view->settings_store());
    return {store, view->scopes.context};
  }
  if (nb::isinstance<PyFunction>(target)) {
    const PyFunction& given = nb::cast<const PyFunction&>(target);
    const program::Function* function = given.view->live().functions().find(given.id);
    if (function == nullptr) raise_error("NotFound", "the function is gone");
    const settings::Store* store = unwrap(given.view->settings_store());
    return {store, given.view->scopes.of(function->entry)};
  }
  throw nb::type_error("the settings asked about are the user's (None), a Program's or a Function's");
}

[[nodiscard]] std::optional<std::string> said(std::string_view doc) { return doc.empty() ? std::nullopt : std::optional(std::string(doc)); }

/// "default", "on" or "off": what a rule's or a group's setting has at a scope.
[[nodiscard]] std::string switch_at(const std::string& setting, const Asked& asked) { return asked.store->get(settings::Key<std::string>{setting}, asked.context); }

/// The root action that is in force at a scope, or the one a caller names.
[[nodiscard]] const compat::DecompilerRoot& root_at(const Asked& asked, const std::optional<std::string>& style) {
  const std::string name = style ? *style : asked.store->get(settings::Key<std::string>{decomp::catalog::kRootActionSetting}, asked.context);
  for (const compat::DecompilerRoot& root : catalog().decompiler_roots) {
    if (root.name == name) return root;
  }
  throw nb::value_error(("the decompiler has no simplification style \"" + name + "\"").c_str());
}

/// Whether a group runs: as its setting says, or as the style has it.
[[nodiscard]] bool group_on(std::string_view group, const Asked& asked, const compat::DecompilerRoot& root) {
  const std::string set = switch_at(decomp::catalog::group_setting(group), asked);
  if (set != "default") return set == "on";
  return std::ranges::find(root.groups, group) != root.groups.end();
}

template <class Entry, class Range, class Name>
[[nodiscard]] nb::dict by_name(const Range& entries, Name name) {
  nb::dict out;
  for (const auto& entry : entries) out[nb::str(std::string(name(entry)).c_str())] = nb::cast(Entry{&entry});
  return out;
}

}  // namespace

void bind_catalog(nb::module_& m) {
  nb::class_<PyCatalogOption>(m, "DecompilerOption",
                              "One of the decompiler's own options, by the name the decompiler knows it by. Most\n"
                              "are sent from settings; ``sent()`` says what, where the settings stand.\n\n"
                              "    >>> o = gy.decompiler.options[\"inferconstptr\"]\n"
                              "    >>> o.params, o.settings\n"
                              "    (('bool',), ['decompiler.analysis.infer_constant_pointers'])\n"
                              "    >>> o.sent(fn)        # nothing: the decompiler's own default stands")
      .def_prop_ro("name", [](const PyCatalogOption& o) { return std::string(o.option->name); }, "Its name, as ``decompile(options={name: …})`` takes it.")
      .def_prop_ro("doc", [](const PyCatalogOption& o) { return said(o.option->doc); }, "What the decompiler's source says of it, or None.")
      .def_prop_ro(
          "params",
          [](const PyCatalogOption& o) {
            nb::list parts;
            for (const std::string_view p : o.option->params) parts.append(std::string(p));
            return nb::tuple(parts);
          },
          "What it takes, in order: each ``'bool'``, ``'int'`` or ``'string'``.")
      .def_prop_ro(
          "settings", [](const PyCatalogOption& o) { return decomp::catalog::option_settings(o.option->name); },
          "The settings that send it, by key (docs/reference/settings.md); none for one that is\n"
          "always sent the same, or that rules and groups have settings of their own for.")
      .def(
          "sent",
          [](const PyCatalogOption& o, nb::handle target) {
            const Asked asked = asked_of(target);
            nb::list out;
            for (const decomp::DecompileOption& option : decomp::decompile_options(*asked.store, asked.context)) {
              if (option.element != o.option->name) continue;
              nb::list values;
              const std::array<const std::string*, 3> all = {&option.p1, &option.p2, &option.p3};
              std::size_t count = 3;
              while (count > 0 && all[count - 1]->empty()) --count;
              for (std::size_t i = 0; i < count; ++i) values.append(*all[i]);
              out.append(nb::tuple(values));
            }
            return out;
          },
          nb::arg("target") = nb::none(),
          "What the settings have the decompiler sent for it, each time it is sent, as tuples of\n"
          "its values: for the user with nothing given, for a ``Program``, or for a ``Function``\n"
          "with its own settings over the program's. Empty where nothing is sent, and the\n"
          "decompiler's own default stands.")
      .def("__repr__", [](const PyCatalogOption& o) { return "<DecompilerOption " + std::string(o.option->name) + ">"; });

  nb::class_<PyCatalogRule>(m, "DecompilerRule",
                            "One of the decompiler's simplification rules.\n\n"
                            "    >>> r = gy.decompiler.rules[\"collect_terms\"]\n"
                            "    >>> r.class_name, r.group, r.value(fn), r.enabled(fn)\n"
                            "    ('RuleCollectTerms', 'analysis', 'default', True)")
      .def_prop_ro("name", [](const PyCatalogRule& r) { return std::string(r.rule->name); }, "Its name, as the decompiler knows it.")
      .def_prop_ro("class_name", [](const PyCatalogRule& r) { return std::string(r.rule->class_name); }, "Its class in the decompiler's source: ``'RuleCollectTerms'``.")
      .def_prop_ro("group", [](const PyCatalogRule& r) { return std::string(r.rule->group); }, "The group it is in, which it is switched with.")
      .def_prop_ro("doc", [](const PyCatalogRule& r) { return said(r.rule->doc); }, "What the decompiler's source says of it, or None.")
      .def_prop_ro("setting", [](const PyCatalogRule& r) { return decomp::catalog::rule_setting(r.rule->name); }, "The setting that switches it, by key.")
      .def(
          "value", [](const PyCatalogRule& r, nb::handle target) { return switch_at(decomp::catalog::rule_setting(r.rule->name), asked_of(target)); },
          nb::arg("target") = nb::none(),
          "What its setting has: ``'default'`` (as its group has it), ``'on'`` or ``'off'``, for the\n"
          "user, a ``Program`` or a ``Function``.")
      .def(
          "enabled",
          [](const PyCatalogRule& r, nb::handle target, const std::optional<std::string>& style) {
            const Asked asked = asked_of(target);
            if (switch_at(decomp::catalog::rule_setting(r.rule->name), asked) == "off") return false;
            return group_on(r.rule->group, asked, root_at(asked, style));
          },
          nb::arg("target") = nb::none(), nb::kw_only(), nb::arg("style") = nb::none(),
          "Whether the decompiler runs it as the settings stand: it isn't switched off, and its\n"
          "group runs under the simplification style (the settings' own, unless one is given).")
      .def("__repr__", [](const PyCatalogRule& r) { return "<DecompilerRule " + std::string(r.rule->name) + " [" + std::string(r.rule->group) + "]>"; });

  nb::class_<PyCatalogAction>(m, "DecompilerAction",
                              "One of the decompiler's actions: a step of its work. Actions are switched by group.\n\n"
                              "    >>> [(a.name, a.group) for a in gy.decompiler.actions][:3]")
      .def_prop_ro("name", [](const PyCatalogAction& a) { return std::string(a.action->name); }, "Its name.")
      .def_prop_ro("class_name", [](const PyCatalogAction& a) { return std::string(a.action->class_name); }, "Its class in the decompiler's source: ``'ActionDeadCode'``.")
      .def_prop_ro("group", [](const PyCatalogAction& a) { return std::string(a.action->group); }, "The group it is in, which it is switched with.")
      .def_prop_ro("doc", [](const PyCatalogAction& a) { return said(a.action->doc); }, "What the decompiler's source says of it, or None.")
      .def("__repr__", [](const PyCatalogAction& a) { return "<DecompilerAction " + std::string(a.action->name) + " [" + std::string(a.action->group) + "]>"; });

  nb::class_<PyCatalogGroup>(m, "DecompilerGroup",
                             "A group of the decompiler's actions and rules: what it switches on and off together.\n\n"
                             "    >>> g = gy.decompiler.groups[\"deadcode\"]\n"
                             "    >>> g.actions, len(g.rules), g.enabled(fn)")
      .def_prop_ro("name", [](const PyCatalogGroup& g) { return g.name; }, "Its name, as ``decompile(groups={name: …})`` takes it.")
      .def_prop_ro(
          "actions",
          [](const PyCatalogGroup& g) {
            std::vector<std::string> out;
            for (const compat::DecompilerAction& a : catalog().decompiler_actions) {
              if (a.group == g.name && std::ranges::find(out, a.name) == out.end()) out.emplace_back(a.name);
            }
            return out;
          },
          "The actions in it, by name, each once however often it runs.")
      .def_prop_ro(
          "rules",
          [](const PyCatalogGroup& g) {
            std::vector<std::string> out;
            for (const compat::DecompilerRule& r : catalog().decompiler_rules) {
              if (r.group == g.name) out.emplace_back(r.name);
            }
            return out;
          },
          "The rules in it, by name.")
      .def_prop_ro("setting", [](const PyCatalogGroup& g) { return decomp::catalog::group_setting(g.name); }, "The setting that switches it, by key.")
      .def(
          "value", [](const PyCatalogGroup& g, nb::handle target) { return switch_at(decomp::catalog::group_setting(g.name), asked_of(target)); },
          nb::arg("target") = nb::none(),
          "What its setting has: ``'default'`` (as the simplification style has it), ``'on'`` or\n"
          "``'off'``, for the user, a ``Program`` or a ``Function``.")
      .def(
          "enabled",
          [](const PyCatalogGroup& g, nb::handle target, const std::optional<std::string>& style) {
            const Asked asked = asked_of(target);
            return group_on(g.name, asked, root_at(asked, style));
          },
          nb::arg("target") = nb::none(), nb::kw_only(), nb::arg("style") = nb::none(),
          "Whether it runs as the settings stand: switched on, or left as the simplification\n"
          "style has it (the settings' own, unless one is given) and that style has it.")
      .def("__repr__", [](const PyCatalogGroup& g) { return "<DecompilerGroup " + g.name + ">"; });

  nb::class_<PyCatalogStyle>(m, "DecompilerStyle",
                             "A simplification style: one of the decompiler's root actions, each a pipeline of\n"
                             "its own with the groups it runs.\n\n"
                             "    >>> gy.decompiler.styles[\"normalize\"].groups")
      .def_prop_ro("name", [](const PyCatalogStyle& s) { return std::string(s.root->name); }, "Its name, as ``high_pcode(style=…)`` takes it.")
      .def_prop_ro(
          "groups",
          [](const PyCatalogStyle& s) {
            std::vector<std::string> out;
            for (const std::string_view group : s.root->groups) out.emplace_back(group);
            return out;
          },
          "The groups it runs, in its order.")
      .def("__repr__", [](const PyCatalogStyle& s) { return "<DecompilerStyle " + std::string(s.root->name) + ">"; });

  nb::class_<PyCatalog>(m, "DecompilerCatalog",
                        "What the decompiler has to set, as ``gy.decompiler``: every option, rule, action,\n"
                        "group and simplification style of it, read only. Each says what the settings have\n"
                        "it at for the user, for a program or for one function. A call changes them for\n"
                        "itself (``fn.decompile(rules={…})``); what is stored is changed in Settings.\n\n"
                        "    >>> len(gy.decompiler.rules), sorted(gy.decompiler.styles)\n"
                        "    >>> [r.name for r in gy.decompiler.rules.values() if r.value(fn) != \"default\"]\n"
                        "    >>> gy.decompiler.options[\"maxlinewidth\"].sent(p)")
      .def_prop_ro(
          "options", [](const PyCatalog&) { return by_name<PyCatalogOption>(catalog().decompiler_options, [](const compat::DecompilerOption& o) { return o.name; }); },
          "Its options, by name.")
      .def_prop_ro(
          "rules", [](const PyCatalog&) { return by_name<PyCatalogRule>(catalog().decompiler_rules, [](const compat::DecompilerRule& r) { return r.name; }); },
          "Its simplification rules, by name.")
      .def_prop_ro(
          "actions",
          [](const PyCatalog&) {
            std::vector<PyCatalogAction> out;
            for (const compat::DecompilerAction& a : catalog().decompiler_actions) out.push_back({&a});
            return out;
          },
          "Its actions, in the decompiler's order. One name can be in several groups.")
      .def_prop_ro(
          "groups",
          [](const PyCatalog&) {
            nb::dict out;
            for (const std::string& group : decomp::catalog::groups()) out[nb::str(group.c_str())] = nb::cast(PyCatalogGroup{group});
            return out;
          },
          "The groups its actions and rules are switched by, by name.")
      .def_prop_ro(
          "styles", [](const PyCatalog&) { return by_name<PyCatalogStyle>(catalog().decompiler_roots, [](const compat::DecompilerRoot& r) { return r.name; }); },
          "Its simplification styles, by name.")
      .def("__repr__", [](const PyCatalog&) {
        const compat::Profile& c = catalog();
        return "<DecompilerCatalog: " + std::to_string(c.decompiler_options.size()) + " options, " + std::to_string(c.decompiler_rules.size()) + " rules, " +
               std::to_string(decomp::catalog::groups().size()) + " groups, " + std::to_string(c.decompiler_roots.size()) + " styles>";
      });

  m.attr("decompiler") = PyCatalog{};
}

}  // namespace geryon::script::detail
