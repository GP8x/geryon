// gy's p.jni: a native library's JNI methods, as the JNI Natives analyzer finds them.

#include <optional>
#include <string>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "geryon/analysis/jni.hh"
#include "geryon/listing/model.hh"
#include "view.hh"

namespace geryon::script::detail {

namespace {

/// One method: what the analyzer knows of its Java side, and the function.
struct PyJniMethod {
  ViewPtr view;
  analysis::jni::Native native;
};

}  // namespace

void bind_jni(nb::module_& m) {
  nb::class_<PyJniMethod>(m, "JniMethod",
                          "A native method of the program (``p.jni.methods()``): its Java side as far as it's known, the function, and how it was found.")
      .def_prop_ro("java_name", [](const PyJniMethod& j) { return j.native.java_name(); },
                   "``'com.example.Foo.bar(int, java.lang.String)'``; ``(…)`` where the arguments aren't known, no class for a RegisterNatives table's.")
      .def_prop_ro("class_name", [](const PyJniMethod& j) { return j.native.class_name.empty() ? std::optional<std::string>() : j.native.class_name; },
                   "The class, dotted; None where only a RegisterNatives table names the method.")
      .def_prop_ro("method", [](const PyJniMethod& j) { return j.native.method; }, "The method's name.")
      .def_prop_ro("descriptor", [](const PyJniMethod& j) { return j.native.descriptor; },
                   "Its descriptor, ``'(ILjava/lang/String;)V'``, where it's known whole: from a table, or from the container's classes.")
      .def_prop_ro("arguments", [](const PyJniMethod& j) { return j.native.arguments; }, "An overloaded ``Java_`` name's arguments, ``'ILjava/lang/String;'``.")
      .def_prop_ro("is_static", [](const PyJniMethod& j) { return j.native.is_static; }, "Whether it's static, where its class says; else None.")
      .def_prop_ro("function", [](const PyJniMethod& j) { return PyAddress{j.view, j.native.function}; }, "The function's entry.")
      .def_prop_ro("symbol", [](const PyJniMethod& j) { return j.native.symbol.empty() ? std::optional<std::string>() : j.native.symbol; },
                   "The ``Java_`` export's name; None for a table's.")
      .def_prop_ro("found", [](const PyJniMethod& j) { return std::string(analysis::jni::found_name(j.native.found)); },
                   "How: ``'export'`` (a ``Java_`` name), ``'overload'`` (with its arguments), ``'container'`` (the descriptor from a class in the program's "
                   "APK or jar) or ``'RegisterNatives'`` (a JNINativeMethod table).")
      .def_prop_ro("table", [](const PyJniMethod& j) { return j.native.table ? std::optional<PyAddress>(PyAddress{j.view, *j.native.table}) : std::nullopt; },
                   "The JNINativeMethod table it's in; None for an export.")
      .def("__repr__", [](const PyJniMethod& j) { return "<gy.JniMethod " + j.native.java_name() + " at " + j.native.function.str() + ">"; });

  nb::class_<PyJni>(m, "Jni", "The program's JNI side (``p.jni``).")
      .def(
          "methods",
          [](const PyJni& j, bool container) {
            analysis::jni::FindOptions options;
            options.container = container;
            std::vector<PyJniMethod> out;
            for (analysis::jni::Native& n : analysis::jni::find_natives(j.view->live(), options)) out.push_back({j.view, std::move(n)});
            return out;
          },
          nb::arg("container") = true,
          "Its native methods: its ``Java_`` functions, with the descriptors the DEX and class files of the container it came from give (unless "
          "``container`` is False), then the entries of the RegisterNatives tables in its data (looked for where it has ``Java_`` functions or a "
          "JNI_OnLoad). Read from the program as it is: nothing is applied.");
}

}  // namespace geryon::script::detail
