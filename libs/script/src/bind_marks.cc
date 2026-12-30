// What is said of addresses besides names and comments: register values, equates, background
// colors and property maps (p.registers, p.equates, p.colors, p.properties).

#include <algorithm>
#include <cstdio>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/pair.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/registers.hh"

namespace geryon::script::detail {

namespace {

// --- registers

[[nodiscard]] const program::Register& register_of(const PyRegister& r) {
  (void)r.view->live();
  const std::vector<program::Register>& all = r.view->program->registers().all();
  if (r.index < 0 || static_cast<std::size_t>(r.index) >= all.size()) raise_error("NotFound", "no such register");
  return all[static_cast<std::size_t>(r.index)];
}

[[nodiscard]] PyRegister register_named(const ViewPtr& view, const std::string& name) {
  (void)view->live();
  const program::RegisterModel& registers = view->program->registers();
  const program::Register* found = registers.find(name);
  if (found == nullptr) raise_error("NotFound", "the processor has no register " + name);
  return {view, static_cast<int>(found - registers.all().data())};
}

/// A register's value as a Python int, however wide the register is.
[[nodiscard]] nb::object as_int(const program::RegisterValue& value) {
  const std::string hex = value.unsigned_hex();
  return nb::steal(PyLong_FromString(hex.empty() ? "0" : hex.c_str(), nullptr, 16));
}

// --- equates

[[nodiscard]] std::vector<program::Equate> equates_of(const ViewPtr& view) {
  (void)view->live();
  std::vector<program::Equate> all = unwrap(view->program->equates());
  std::ranges::sort(all, {}, &program::Equate::name);
  return all;
}

[[nodiscard]] program::Equate equate_of(const PyEquate& e) {
  for (program::Equate& each : equates_of(e.view)) {
    if (each.name == e.name) return std::move(each);
  }
  raise_error("NotFound", "no equate is called " + e.name);
}

// --- colors

/// A color as "#rrggbb", or "#rrggbbaa" for one that isn't opaque, from Ghidra's ARGB int.
[[nodiscard]] std::string color_text(std::int32_t argb) {
  const auto value = static_cast<std::uint32_t>(argb);
  char text[16];
  if ((value >> 24) == 0xff) {
    std::snprintf(text, sizeof text, "#%06x", value & 0xffffff);
  } else {
    std::snprintf(text, sizeof text, "#%06x%02x", value & 0xffffff, value >> 24);
  }
  return text;
}

/// "#rrggbb", "#rrggbbaa", or a number 0xRRGGBB, as Ghidra's ARGB int.
[[nodiscard]] std::int64_t color_value(nb::handle color) {
  if (PyLong_Check(color.ptr())) {
    const std::int64_t rgb = nb::cast<std::int64_t>(color);
    if (rgb < 0 || rgb > 0xffffff) throw nb::value_error("a color as a number is 0xRRGGBB");
    return static_cast<std::int32_t>(0xff000000u | static_cast<std::uint32_t>(rgb));
  }
  if (PyUnicode_Check(color.ptr())) {
    const std::string text = nb::cast<std::string>(color);
    const bool hex = text.size() > 1 && text[0] == '#' && std::all_of(text.begin() + 1, text.end(), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; });
    if (hex && (text.size() == 7 || text.size() == 9)) {
      const std::uint32_t rgb = static_cast<std::uint32_t>(std::stoul(text.substr(1, 6), nullptr, 16));
      const std::uint32_t alpha = text.size() == 9 ? static_cast<std::uint32_t>(std::stoul(text.substr(7, 2), nullptr, 16)) : 0xffu;
      return static_cast<std::int32_t>((alpha << 24) | rgb);
    }
  }
  throw nb::value_error("a color is \"#rrggbb\", \"#rrggbbaa\" or a number 0xRRGGBB");
}

// --- properties

[[nodiscard]] std::vector<program::PropertyValue> values_of(const ViewPtr& view, const std::string* map = nullptr) {
  (void)view->live();
  std::vector<program::PropertyValue> all = unwrap(view->program->property_values());
  if (map != nullptr) std::erase_if(all, [&](const program::PropertyValue& v) { return v.map != *map; });
  return all;
}

[[nodiscard]] nb::object value_of(const program::PropertyValue& v) {
  switch (v.kind) {
    case program::PropertyValue::Int:
    case program::PropertyValue::Long: return nb::int_(v.number);
    case program::PropertyValue::String: return nb::str(v.text.c_str(), v.text.size());
    default: return nb::bool_(true);  // a void map says only that the address has the property
  }
}

/// The kind of map a value makes, where there is none yet to say: a number an int map (a long
/// one if it needs the room), text a string map, True a void one.
[[nodiscard]] const char* kind_for(nb::handle value) {
  if (PyBool_Check(value.ptr())) {
    if (!nb::cast<bool>(value)) throw nb::value_error("a property is set with True, a number or text; `del` takes it away");
    return "void";
  }
  if (PyLong_Check(value.ptr())) {
    const std::int64_t number = nb::cast<std::int64_t>(value);
    return number >= INT32_MIN && number <= INT32_MAX ? "int" : "long";
  }
  if (PyUnicode_Check(value.ptr())) return "string";
  throw nb::type_error("a property is set with True, a number or text");
}

void set_property(const ViewPtr& view, const std::string& map, nb::handle address, nb::handle value) {
  // An existing map keeps its kind; a new one takes the value's.
  std::string kind;
  for (const program::PropertyValue& v : values_of(view, &map)) {
    kind = std::string(program::property_kind_name(v.kind));
    break;
  }
  if (kind.empty()) kind = kind_for(value);
  for (char& c : kind) c = static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
  changeset::Value::Object fields{{"address", address_field(to_address(view, address))}, {"map", text_field(map)}, {"kind", text_field(kind)}};
  if (kind == "string") {
    if (!PyUnicode_Check(value.ptr())) throw nb::type_error(("the property map " + map + " holds text").c_str());
    fields.emplace_back("value", text_field(nb::cast<std::string>(value)));
  } else if (kind == "int" || kind == "long") {
    if (!PyLong_Check(value.ptr()) || PyBool_Check(value.ptr())) throw nb::type_error(("the property map " + map + " holds numbers").c_str());
    fields.emplace_back("value", changeset::Value::integer(nb::cast<std::int64_t>(value)));
  } else if (!PyBool_Check(value.ptr()) || !nb::cast<bool>(value)) {
    throw nb::type_error(("the property map " + map + " holds no values: an address has the property (True) or doesn't").c_str());
  }
  (void)write(view, "prop_set", std::move(fields));
}

}  // namespace

std::optional<std::string> equate_at(const ViewPtr& view, const program::Address& address, int operand) {
  for (const program::Equate& equate : equates_of(view)) {
    for (const program::EquateRef& ref : equate.refs) {
      if (ref.address == address && ref.operand == operand) return equate.name;
    }
  }
  return std::nullopt;
}

nb::object register_value_at(const ViewPtr& view, const std::string& name, const program::Address& address) {
  const PyRegister reg = register_named(view, name);
  const auto value = view->live().register_context().value(register_of(reg), address);
  return value && value->has_value() ? as_int(*value) : nb::none();
}

void bind_marks(nb::module_& m) {
  nb::class_<PyRegister>(m, "Register",
                         "One of the processor's registers, and the values the program says it has where:\n"
                         "what the disassembler and the decompiler take it to hold.\n\n"
                         "    >>> tmode = p.registers[\"TMode\"]\n"
                         "    >>> tmode.at(0x8000)\n"
                         "    >>> tmode.set(0x8000, 0x80ff, 1)        # Thumb code from here to there")
      .def_prop_ro("name", [](const PyRegister& r) { return register_of(r).name; }, "Its name.")
      .def_prop_ro("size", [](const PyRegister& r) { return register_of(r).min_bytes(); }, "Its size in bytes.")
      .def_prop_ro("bits", [](const PyRegister& r) { return register_of(r).bit_length; }, "Its size in bits.")
      .def_prop_ro("is_context", [](const PyRegister& r) { return register_of(r).context; }, "Whether it is processor context: what says how bytes are to be read as instructions.")
      .def(
          "at",
          [](const PyRegister& r, nb::handle address) -> nb::object {
            const auto value = r.view->live().register_context().value(register_of(r), to_address(r.view, address));
            return value && value->has_value() ? as_int(*value) : nb::none();
          },
          nb::arg("address").none(), "The value it is taken to have at an address, or None where nothing says.")
      .def_prop_ro(
          "ranges",
          [](const PyRegister& r) {
            const program::Register& reg = register_of(r);
            std::vector<std::pair<PyAddress, PyAddress>> out;
            for (const auto& [first, last] : r.view->live().register_context().ranges(reg)) out.emplace_back(PyAddress{r.view, first}, PyAddress{r.view, last});
            return out;
          },
          "The ranges over which the program gives it a value, each as its first and last address.")
      .def(
          "set",
          [](const PyRegister& r, nb::handle first, nb::handle last, nb::handle value) {
            if (!PyLong_Check(value.ptr())) throw nb::type_error("a register's value is a number");
            const unsigned long long number = PyLong_AsUnsignedLongLongMask(value.ptr());
            if (PyObject_RichCompareBool(value.ptr(), nb::int_(number).ptr(), Py_EQ) != 1 && PyObject_RichCompareBool(value.ptr(), nb::int_(static_cast<std::int64_t>(number)).ptr(), Py_EQ) != 1) {
              throw nb::value_error("a register's value is set as a number of up to 64 bits");
            }
            const program::Address a = to_address(r.view, first);
            (void)write(r.view, "register_value",
                        {{"address", address_field(a)},
                         {"end", address_field(last.is_none() ? a : to_address(r.view, last))},
                         {"register", text_field(register_of(r).name)},
                         {"value", changeset::Value::integer(static_cast<std::int64_t>(number))}});
          },
          nb::arg("first").none(), nb::arg("last").none(), nb::arg("value"),
          "Says the register holds a value from ``first`` to ``last`` (or at ``first`` alone, with\n"
          "None for ``last``), as Set Register Values does.")
      .def(
          "clear",
          [](const PyRegister& r, nb::handle first, nb::handle last) {
            const program::Address a = to_address(r.view, first);
            (void)write(r.view, "register_value",
                        {{"address", address_field(a)}, {"end", address_field(last.is_none() ? a : to_address(r.view, last))}, {"register", text_field(register_of(r).name)}});
          },
          nb::arg("first").none(), nb::arg("last") = nb::none(), "Takes back what the program says the register holds from ``first`` to ``last``.")
      .def("__eq__",
           [](const PyRegister& r, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyRegister>(other)) return nb::borrow(Py_NotImplemented);
             const PyRegister& o = nb::cast<const PyRegister&>(other);
             return nb::bool_(r.view == o.view && r.index == o.index);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyRegister& r) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(r.view.get()), r.index).ptr()); })
      .def("__repr__", [](const PyRegister& r) { return r.view->closed() ? std::string("<Register (gone)>") : "<Register " + register_of(r).name + ">"; });

  nb::class_<PyRegisterSet>(m, "RegisterSet",
                            "The processor's registers, by name.\n\n"
                            "    >>> [r.name for r in p.registers if r.is_context]\n"
                            "    >>> p.registers[\"RSP\"].size")
      .def("__len__", [](const PyRegisterSet& s) { (void)s.view->live(); return s.view->program->registers().all().size(); })
      .def("__iter__",
           [](const PyRegisterSet& s) {
             (void)s.view->live();
             std::vector<PyRegister> out;
             for (std::size_t i = 0; i < s.view->program->registers().all().size(); ++i) out.push_back({s.view, static_cast<int>(i)});
             return nb::iter(nb::cast(out));
           })
      .def("__getitem__", [](const PyRegisterSet& s, const std::string& name) { return register_named(s.view, name); }, nb::arg("name"),
           "The register of a name, or of one of its aliases, in either case. Raises :class:`NotFound` for none.")
      .def("__contains__",
           [](const PyRegisterSet& s, nb::handle value) {
             (void)s.view->live();
             return PyUnicode_Check(value.ptr()) && s.view->program->registers().find(nb::cast<std::string>(value)) != nullptr;
           },
           nb::arg("other").none())
      .def_prop_ro(
          "with_values",
          [](const PyRegisterSet& s) {
            const program::RegisterModel& registers = s.view->program->registers();
            std::vector<PyRegister> out;
            for (const program::Register* reg : s.view->live().register_context().with_values()) out.push_back({s.view, static_cast<int>(reg - registers.all().data())});
            return out;
          },
          "The registers the program, or its language, gives values anywhere.");

  nb::class_<PyEquate>(m, "Equate",
                       "A name for a number, and the operands that show it in place of the number.\n\n"
                       "    >>> e = p.equates[\"O_RDONLY\"]\n"
                       "    >>> e.value, [(a, operand) for a, operand in e.references]")
      .def_prop_rw(
          "name", [](const PyEquate& e) { return equate_of(e).name; },
          [](PyEquate& e, const std::string& name) {
            (void)write(e.view, "equate_rename", {{"name", text_field(equate_of(e).name)}, {"new_name", text_field(name)}});
            e.name = name;
          },
          "Its name. Setting it renames the equate everywhere it is used.")
      .def_prop_ro("value", [](const PyEquate& e) { return equate_of(e).value; }, "The number it stands for.")
      .def_prop_ro(
          "references",
          [](const PyEquate& e) {
            std::vector<std::pair<PyAddress, int>> out;
            for (const program::EquateRef& ref : equate_of(e).refs) out.emplace_back(PyAddress{e.view, ref.address}, ref.operand);
            std::ranges::sort(out, [](const auto& a, const auto& b) { return a.first.address == b.first.address ? a.second < b.second : a.first.address < b.first.address; });
            return out;
          },
          "Where it is used: each an address and the operand there.")
      .def("delete", [](PyEquate& e) { (void)write(e.view, "equate_remove", {{"name", text_field(equate_of(e).name)}}); }, "Removes the equate, from everywhere it is used.")
      .def("__eq__",
           [](const PyEquate& e, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyEquate>(other)) return nb::borrow(Py_NotImplemented);
             const PyEquate& o = nb::cast<const PyEquate&>(other);
             return nb::bool_(e.view == o.view && e.name == o.name);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyEquate& e) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(e.view.get()), e.name).ptr()); })
      .def("__repr__", [](const PyEquate& e) { return "<Equate " + e.name + ">"; });

  nb::class_<PyEquateSet>(m, "EquateSet",
                          "A program's equates, by name.\n\n"
                          "    >>> p.equates.define(\"O_RDONLY\", 0)\n"
                          "    >>> insn.operands[1].equate = \"O_RDONLY\"\n"
                          "    >>> [e.name for e in p.equates]")
      .def("__len__", [](const PyEquateSet& s) { return equates_of(s.view).size(); })
      .def("__iter__",
           [](const PyEquateSet& s) {
             std::vector<PyEquate> out;
             for (const program::Equate& e : equates_of(s.view)) out.push_back({s.view, e.name});
             return nb::iter(nb::cast(out));
           })
      .def("__getitem__", [](const PyEquateSet& s, const std::string& name) {
             PyEquate e{s.view, name};
             (void)equate_of(e);
             return e;
           },
           nb::arg("name"), "The equate of a name. Raises :class:`NotFound` for none.")
      .def("__contains__",
           [](const PyEquateSet& s, nb::handle value) {
             if (!PyUnicode_Check(value.ptr())) return false;
             const std::string name = nb::cast<std::string>(value);
             return std::ranges::any_of(equates_of(s.view), [&](const program::Equate& e) { return e.name == name; });
           },
           nb::arg("other").none())
      .def(
          "define",
          [](const PyEquateSet& s, const std::string& name, std::int64_t value) {
            (void)write(s.view, "equate_define", {{"name", text_field(name)}, {"value", changeset::Value::integer(value)}});
            return PyEquate{s.view, name};
          },
          nb::arg("name"), nb::arg("value"), "Makes an equate with nothing using it yet, and gives it.")
      .def(
          "at",
          [](const PyEquateSet& s, nb::handle address, const std::optional<int>& operand) {
            const program::Address at = to_address(s.view, address);
            std::vector<PyEquate> out;
            for (const program::Equate& e : equates_of(s.view)) {
              if (std::ranges::any_of(e.refs, [&](const program::EquateRef& ref) { return ref.address == at && (!operand || ref.operand == *operand); })) out.push_back({s.view, e.name});
            }
            return out;
          },
          nb::arg("address").none(), nb::arg("operand") = nb::none(), "The equates used at an address, or on one operand of it.")
      .def(
          "set",
          [](const PyEquateSet& s, nb::handle address, int operand, std::int64_t value, const std::string& name) {
            (void)write(s.view, "equate_set",
                        {{"address", address_field(to_address(s.view, address))}, {"op_index", changeset::Value::integer(operand)}, {"value", changeset::Value::integer(value)}, {"name", text_field(name)}});
            return PyEquate{s.view, name};
          },
          nb::arg("address").none(), nb::arg("operand"), nb::arg("value"), nb::arg("name"),
          "Shows a name in place of a number on an operand, the equate made if it isn't there:\n"
          "``p.equates.set(insn, 1, 0x2a, \"ANSWER\")``. An instruction's operand does the same as\n"
          "``insn.operands[1].equate = \"ANSWER\"``.")
      .def(
          "clear",
          [](const PyEquateSet& s, nb::handle address, int operand) {
            (void)write(s.view, "equate_clear", {{"address", address_field(to_address(s.view, address))}, {"op_index", changeset::Value::integer(operand)}});
          },
          nb::arg("address").none(), nb::arg("operand"), "Takes the equate off an operand, which shows its number again.");

  nb::class_<PyColorSet>(m, "ColorSet",
                         "The background colors the listing gives ranges of addresses.\n\n"
                         "    >>> p.colors.set(fn.body.min, fn.body.max, \"#ffe0e0\")\n"
                         "    >>> p.colors.at(fn)")
      .def(
          "at",
          [](const PyColorSet& s, nb::handle address) -> std::optional<std::string> {
            const auto color = s.view->live().background_color(to_address(s.view, address));
            return color ? std::optional(color_text(*color)) : std::nullopt;
          },
          nb::arg("address").none(), "The color at an address as ``'#rrggbb'`` (``'#rrggbbaa'`` for one that isn't opaque), or None.")
      .def_prop_ro(
          "ranges",
          [](const PyColorSet& s) {
            (void)s.view->live();
            nb::list out;
            for (const program::ColorRange& range : unwrap(s.view->program->color_ranges())) {
              out.append(nb::make_tuple(PyAddress{s.view, range.first}, PyAddress{s.view, range.last}, color_text(range.rgba)));
            }
            return out;
          },
          "Every colored range: its first address, its last, and its color.")
      .def(
          "set",
          [](const PyColorSet& s, nb::handle first, nb::handle last, nb::handle color) {
            const program::Address a = to_address(s.view, first);
            (void)write(s.view, "color_set",
                        {{"address", address_field(a)}, {"end", address_field(last.is_none() ? a : to_address(s.view, last))}, {"rgba", changeset::Value::integer(color_value(color))}});
          },
          nb::arg("first").none(), nb::arg("last").none(), nb::arg("color"),
          "Colors the addresses from ``first`` to ``last`` (``first`` alone, with None for ``last``):\n"
          "``\"#rrggbb\"``, ``\"#rrggbbaa\"`` or a number ``0xRRGGBB``.")
      .def(
          "clear",
          [](const PyColorSet& s, nb::handle first, nb::handle last) {
            const program::Address a = to_address(s.view, first);
            (void)write(s.view, "color_set", {{"address", address_field(a)}, {"end", address_field(last.is_none() ? a : to_address(s.view, last))}});
          },
          nb::arg("first").none(), nb::arg("last") = nb::none(), "Takes the color off the addresses from ``first`` to ``last``.");

  nb::class_<PyPropertyMap>(m, "PropertyMap",
                            "One of a program's property maps: values of one kind, by address.\n\n"
                            "    >>> seen = p.properties[\"Reviewed\"]\n"
                            "    >>> seen[fn] = \"by me\"\n"
                            "    >>> seen.get(fn), fn in seen, len(seen)\n"
                            "    >>> del seen[fn]")
      .def_prop_ro("name", [](const PyPropertyMap& p) { return p.name; }, "Its name.")
      .def_prop_ro(
          "kind",
          [](const PyPropertyMap& p) -> std::optional<std::string> {
            for (const program::PropertyValue& v : values_of(p.view, &p.name)) {
              std::string kind(program::property_kind_name(v.kind));
              for (char& c : kind) c = static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
              return kind;
            }
            return std::nullopt;
          },
          "What it holds: ``'int'``, ``'long'``, ``'string'`` or ``'void'`` (an address has the property\n"
          "or doesn't); None for a map with nothing in it yet, which takes its kind from its first value.")
      .def("__len__", [](const PyPropertyMap& p) { return values_of(p.view, &p.name).size(); })
      .def("__iter__",
           [](const PyPropertyMap& p) {
             std::vector<PyAddress> out;
             for (const program::PropertyValue& v : values_of(p.view, &p.name)) out.push_back({p.view, v.address});
             return nb::iter(nb::cast(out));
           })
      .def("items",
           [](const PyPropertyMap& p) {
             nb::list out;
             for (const program::PropertyValue& v : values_of(p.view, &p.name)) out.append(nb::make_tuple(PyAddress{p.view, v.address}, value_of(v)));
             return out;
           },
           "Each address that has the property, with its value (True in a void map), in address order.")
      .def("__contains__",
           [](const PyPropertyMap& p, nb::handle address) {
             const program::Address at = to_address(p.view, address);
             return std::ranges::any_of(values_of(p.view, &p.name), [&](const program::PropertyValue& v) { return v.address == at; });
           },
           nb::arg("address").none())
      .def(
          "get",
          [](const PyPropertyMap& p, nb::handle address, nb::object otherwise) -> nb::object {
            const program::Address at = to_address(p.view, address);
            for (const program::PropertyValue& v : values_of(p.view, &p.name)) {
              if (v.address == at) return value_of(v);
            }
            return otherwise;
          },
          nb::arg("address").none(), nb::arg("default") = nb::none(), "The value at an address, or ``default`` where the address hasn't the property.")
      .def("__getitem__",
           [](const PyPropertyMap& p, nb::handle address) -> nb::object {
             const program::Address at = to_address(p.view, address);
             for (const program::PropertyValue& v : values_of(p.view, &p.name)) {
               if (v.address == at) return value_of(v);
             }
             raise_error("NotFound", address_text(at) + " hasn't the property " + p.name);
           },
           nb::arg("address").none())
      .def("__setitem__", [](const PyPropertyMap& p, nb::handle address, nb::handle value) { set_property(p.view, p.name, address, value); }, nb::arg("address").none(), nb::arg("value"))
      .def("__delitem__",
           [](const PyPropertyMap& p, nb::handle address) { (void)write(p.view, "prop_remove", {{"address", address_field(to_address(p.view, address))}, {"map", text_field(p.name)}}); },
           nb::arg("address").none())
      .def("__repr__", [](const PyPropertyMap& p) { return "<PropertyMap " + p.name + ">"; });

  nb::class_<PyPropertySet>(m, "PropertySet",
                            "A program's property maps, by name. A map is there once an address has its property;\n"
                            "``p.properties[\"name\"]`` gives one to write to whether it is there yet or not.\n\n"
                            "    >>> p.properties[\"Reviewed\"][0x401000] = True\n"
                            "    >>> list(p.properties)")
      .def("__iter__",
           [](const PyPropertySet& s) {
             std::vector<std::string> names;
             for (const program::PropertyValue& v : values_of(s.view)) {
               if (std::ranges::find(names, v.map) == names.end()) names.push_back(v.map);
             }
             return nb::iter(nb::cast(names));
           })
      .def("__len__",
           [](const PyPropertySet& s) {
             std::vector<std::string> names;
             for (const program::PropertyValue& v : values_of(s.view)) {
               if (std::ranges::find(names, v.map) == names.end()) names.push_back(v.map);
             }
             return names.size();
           })
      .def("__contains__",
           [](const PyPropertySet& s, nb::handle value) {
             if (!PyUnicode_Check(value.ptr())) return false;
             const std::string name = nb::cast<std::string>(value);
             return !values_of(s.view, &name).empty();
           },
           nb::arg("other").none())
      .def("__getitem__", [](const PyPropertySet& s, const std::string& name) {
             (void)s.view->live();
             return PyPropertyMap{s.view, name};
           },
           nb::arg("name"), "The property map of a name, to read or to write to.");
}

}  // namespace geryon::script::detail
