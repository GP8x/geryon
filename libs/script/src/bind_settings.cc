// Scripts' own settings: what gy.setting declares and gy.settings reads, through the
// application's settings.

#include <optional>
#include <string>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/settings/spec.hh"
#include "geryon/settings/store.hh"
#include "host.hh"
#include "view.hh"

namespace geryon::script::detail {

namespace {

/// A Python value as a setting's.
[[nodiscard]] settings::Value value_of(nb::handle value, settings::Type type) {
  switch (type) {
    case settings::Type::Bool: return nb::cast<bool>(value);
    case settings::Type::Int: return nb::cast<std::int64_t>(value);
    case settings::Type::Float: return nb::cast<double>(value);
    case settings::Type::List: return nb::cast<std::vector<std::string>>(value);
    default: return nb::cast<std::string>(value);
  }
}

[[nodiscard]] nb::object python_of(const settings::Value& value) {
  return std::visit([](const auto& v) -> nb::object { return nb::cast(v); }, value);
}

}  // namespace

void bind_settings(nb::module_& m) {
  m.def(
      "_declare_setting",
      [](const std::string& key, const std::string& kind, nb::handle fallback, const std::string& doc, const std::string& category,
         const std::vector<std::string>& choices, std::optional<double> minimum, std::optional<double> maximum, const std::string& title) {
        settings::Store* store = Host::get().declarable();
        if (store == nullptr) return false;  // nowhere to declare it: its default stands
        settings::Spec spec;
        spec.key = key;
        spec.type = kind == "bool" ? settings::Type::Bool
                    : kind == "int" ? settings::Type::Int
                    : kind == "float" ? settings::Type::Float
                    : kind == "list" ? settings::Type::List
                    : !choices.empty() ? settings::Type::Enum
                                       : settings::Type::String;
        spec.default_value = value_of(fallback, spec.type);
        spec.enum_values = choices;
        spec.min = minimum;
        spec.max = maximum;
        spec.doc = doc;
        spec.title = title;
        spec.category = category;
        spec.scopes = settings::kUpToProgram;
        if (auto declared = store->declare(std::move(spec)); !declared) raise(declared.error());
        return true;
      },
      nb::arg("key"), nb::arg("kind"), nb::arg("default"), nb::arg("doc"), nb::arg("category"), nb::arg("choices"), nb::arg("minimum").none(),
      nb::arg("maximum").none(), nb::arg("title") = "", "Declares a script's setting in the application's settings; False where there are none to declare it in.");
  m.def(
      "_setting",
      [](const std::string& key, nb::handle program) -> nb::object {
        const settings::Store* store = nullptr;
        settings::Context context;
        if (nb::isinstance<PyProgram>(program)) {
          // As the program's own scope has it, and its project's.
          const ViewPtr& view = nb::cast<const PyProgram&>(program).view;
          (void)view->live();
          store = unwrap(view->settings_store());
          context = view->scopes.context;
        } else {
          store = unwrap(Host::get().store());
        }
        auto resolved = store->resolve(key, context);
        if (!resolved) return nb::none();  // not declared there: the script's own default stands
        return python_of(resolved->value);
      },
      nb::arg("key"), nb::arg("program").none(), "A setting's value, as it stands for a program (or for the user), or None if it isn't one.");
}

}  // namespace geryon::script::detail
