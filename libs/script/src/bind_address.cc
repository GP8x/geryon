// gy.Address, gy.AddressRange and gy.AddressSet, and what turns an address-like value into one.

#include <charconv>
#include <compare>
#include <optional>
#include <set>
#include <string_view>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "host.hh"
#include "geryon/base/strings.hh"
#include "geryon/program/symbols.hh"

namespace geryon::script::detail {

namespace {

[[nodiscard]] bool in_default_space(const PyAddress& a) { return a.address.space == a.view->program->addresses().default_space(); }

/// The offset as a Python int: a stack offset is signed.
[[nodiscard]] nb::int_ offset_int(const program::Address& a) {
  if (a.space != nullptr && a.space->is_stack()) return nb::int_(static_cast<std::int64_t>(a.offset));
  return nb::int_(a.offset);
}

/// The same place: in one program by its space, across programs by the space's name.
[[nodiscard]] bool same(const PyAddress& a, const PyAddress& b) {
  if (a.address.offset != b.address.offset) return false;
  if (a.address.space == b.address.space) return true;
  if (a.view->program == b.view->program) return false;
  return a.address.space != nullptr && b.address.space != nullptr && a.address.space->name == b.address.space->name;
}

[[nodiscard]] std::strong_ordering order(const PyAddress& a, const PyAddress& b) {
  if (a.view->program == b.view->program || a.address.space == b.address.space) return a.address <=> b.address;
  if (auto c = a.address.space->name <=> b.address.space->name; c != 0) return c;
  return a.address.offset <=> b.address.offset;
}

[[nodiscard]] program::Address moved(const program::Address& a, std::int64_t by) {
  const std::uint64_t to = a.offset + static_cast<std::uint64_t>(by);
  const bool wrapped = by >= 0 ? to < a.offset : to > a.offset;
  if (a.space == nullptr || (!a.space->is_stack() && (wrapped || to > a.space->max_offset()))) {
    PyErr_SetString(PyExc_OverflowError, "the address would leave its address space");
    throw nb::python_error();
  }
  return {a.space, a.space->normal_offset(to)};
}

[[nodiscard]] std::string_view trimmed(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1);
  return text;
}

/// "0x20" or "32".
[[nodiscard]] std::optional<std::uint64_t> number(std::string_view text) {
  int base = 10;
  if (text.starts_with("0x") || text.starts_with("0X")) {
    text.remove_prefix(2);
    base = 16;
  }
  std::uint64_t value = 0;
  const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value, base);
  if (text.empty() || ec != std::errc{} || end != text.data() + text.size()) return std::nullopt;
  return value;
}

/// Where a symbol of that name or full name is; none for no such symbol, and gy.Conflict when
/// symbols of the name are at different addresses.
[[nodiscard]] std::optional<program::Address> named(const ViewPtr& view, std::string_view name) {
  const program::SymbolTable& symbols = view->live().symbols();
  const ProgramView::Names& names = view->names();
  std::set<program::Address> places;
  const std::string key(name);
  for (const auto* index : {&names.symbol_paths, &names.symbols}) {
    const auto [first, last] = index->equal_range(key);
    for (auto it = first; it != last; ++it) {
      const program::Symbol* s = symbols.find(it->second);
      // A parameter's or a local's address is its storage, not a place in the program.
      if (s == nullptr || !s->address.valid() || s->type == symbols.parameter_type || s->type == symbols.local_type) continue;
      places.insert(s->address);
    }
    if (!places.empty()) break;  // a full name outranks a plain one
  }
  if (places.empty()) return std::nullopt;
  if (places.size() > 1) {
    std::string where;
    for (const program::Address& a : places) where += (where.empty() ? "" : ", ") + address_text(a);
    raise_error("Conflict", std::to_string(places.size()) + " symbols are named " + key + ", at " + where + ": give its full name or its address");
  }
  return *places.begin();
}

[[nodiscard]] std::optional<program::Address> place(const ViewPtr& view, std::string_view text) {
  if (!text.starts_with("0x") && !text.starts_with("0X")) {
    if (auto a = named(view, text)) return a;
  }
  return view->program->addresses().parse(text);
}

[[nodiscard]] program::Address from_text(const ViewPtr& view, std::string_view given) {
  const std::string_view text = trimmed(given);
  if (text.empty()) throw nb::value_error("an address can't be empty text");
  if (auto a = place(view, text)) return *a;
  // "name+0x20", "0x401000-8": the last sign that leaves a number after it and a place before.
  for (std::size_t at = text.size(); at-- > 1;) {
    if (text[at] != '+' && text[at] != '-') continue;
    const auto offset = number(trimmed(text.substr(at + 1)));
    if (!offset) continue;
    if (auto base = place(view, trimmed(text.substr(0, at)))) {
      return moved(*base, text[at] == '+' ? static_cast<std::int64_t>(*offset) : -static_cast<std::int64_t>(*offset));
    }
  }
  raise_error("NotFound", "nothing is named \"" + std::string(text) + "\", and it isn't an address");
}

[[nodiscard]] nb::object not_implemented() { return nb::borrow(Py_NotImplemented); }

}  // namespace

std::string address_text(const program::Address& address) { return address.valid() ? program::ghidra_address_string(address) : std::string("<no address>"); }

PyAddressSet make_set(const ViewPtr& view, const std::vector<std::pair<program::Address, program::Address>>& ranges) {
  PyAddressSet out{view, {}};
  for (const auto& [first, last] : ranges) out.set.add(first, last);
  return out;
}

TextFilter::TextFilter(nb::handle value, const char* keyword) {
  if (value.is_none()) return;
  if (PyUnicode_Check(value.ptr())) {
    glob_ = nb::cast<std::string>(value);
    return;
  }
  if (!nb::hasattr(value, "search")) {
    throw nb::type_error((std::string(keyword) + "= takes a glob as text (\"str*\") or a compiled re pattern").c_str());
  }
  pattern_ = value.ptr();
}

TextFilter TextFilter::exactly(std::string text) {
  TextFilter filter;
  filter.exact_ = std::move(text);
  return filter;
}

bool TextFilter::operator()(const std::string& text) const {
  if (exact_) return text == *exact_;
  if (glob_) return glob_match(*glob_, text);
  if (pattern_ != nullptr) return !nb::handle(pattern_).attr("search")(text).is_none();
  return true;
}

std::optional<program::AddressSet> addresses_within(const ViewPtr& view, nb::handle value) {
  if (value.is_none()) return std::nullopt;
  const auto same_program = [&](const ViewPtr& other) {
    if (other != view) throw nb::value_error("within= is of another program");
  };
  program::AddressSet set;
  if (nb::isinstance<PyAddressSet>(value)) {
    const PyAddressSet& given = nb::cast<const PyAddressSet&>(value);
    same_program(given.view);
    set = given.set;
  } else if (nb::isinstance<PyAddressRange>(value)) {
    const PyAddressRange& given = nb::cast<const PyAddressRange&>(value);
    same_program(given.view);
    set.add(given.first, given.last);
  } else if (nb::isinstance<PyBlock>(value)) {
    const PyBlock& given = nb::cast<const PyBlock&>(value);
    same_program(given.view);
    const auto [first, last] = block_range(given);
    set.add(first, last);
  } else if (nb::isinstance<PyFunction>(value)) {
    const PyFunction& given = nb::cast<const PyFunction&>(value);
    same_program(given.view);
    const program::Function* function = view->live().functions().find(given.id);
    if (function == nullptr) raise_error("NotFound", "the function is gone");
    for (const auto& [first, last] : function->body) set.add(first, last);
  } else if (PyTuple_Check(value.ptr()) && nb::borrow<nb::tuple>(value).size() == 2) {
    // From one address to another, each anything address-like.
    const nb::tuple pair = nb::borrow<nb::tuple>(value);
    const program::Address first = to_address(view, pair[0]), last = to_address(view, pair[1]);
    if (first.space != last.space || last < first) throw nb::value_error("within= as a pair is a first address and a last, in that order and in one address space");
    set.add(first, last);
  } else {
    throw nb::type_error("within= takes an AddressSet, an AddressRange, a MemoryBlock, a Function, or a pair of addresses (first, last)");
  }
  return set;
}

std::string source_name_of(const std::string& name) {
  std::string upper;
  for (const char c : name) upper.push_back(static_cast<char>(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c));
  if (upper == "USER") upper = "USER_DEFINED";
  for (const char* known : {"USER_DEFINED", "ANALYSIS", "IMPORTED", "AI", "DEFAULT"}) {
    if (upper == known) return upper;
  }
  throw nb::value_error(("a source is \"user\", \"analysis\", \"imported\", \"ai\" or \"default\", not \"" + name + "\"").c_str());
}

program::Address to_address(const ViewPtr& view, nb::handle value) {
  (void)view->live();
  const program::Program& program = *view->program;
  if (nb::isinstance<PyAddress>(value)) {
    const PyAddress& a = nb::cast<const PyAddress&>(value);
    if (a.view->program == view->program) return a.address;
    // Another program's: the same place in this one, by its space's name.
    const program::AddressSpace* space = a.address.space != nullptr ? program.addresses().find(a.address.space->name) : nullptr;
    if (space == nullptr) raise_error("NotFound", "this program has no address space " + (a.address.space != nullptr ? a.address.space->name : std::string("like that")));
    return {space, a.address.offset};
  }
  if (PyLong_Check(value.ptr())) {
    const unsigned long long offset = PyLong_AsUnsignedLongLong(value.ptr());
    if (offset == static_cast<unsigned long long>(-1) && PyErr_Occurred() != nullptr) {
      PyErr_Clear();
      throw nb::value_error("an address as a number is from 0 to 2**64 - 1");
    }
    return {program.addresses().default_space(), offset};
  }
  if (PyUnicode_Check(value.ptr())) return from_text(view, nb::cast<std::string>(value));
  // An object's own `address` may be Python code: the views stay as they are meanwhile.
  const NoSync holding;
  if (nb::hasattr(value, "address")) {
    nb::object inner = value.attr("address");
    if (inner.is_none()) throw nb::value_error("it has no address");
    if (!inner.is(value)) return to_address(view, inner);
  }
  throw nb::type_error("expected an address: an Address, a number, a symbol's name or an address as text, or something with an address");
}

void bind_address(nb::module_& m) {
  nb::class_<PyAddress>(m, "Address",
                        "An address in a program.\n\n"
                        "It works as a number where one is wanted: ``int(a)``, ``hex(a)``, ``a + 4``,\n"
                        "``a - b``, ``f\"{a:#x}\"``, and ``a == 0x401000`` for an address in the program's\n"
                        "default space. ``str(a)`` is the address as Ghidra shows it.\n\n"
                        "    >>> fn.address\n"
                        "    Address('00401000')\n"
                        "    >>> fn.address + 4 == 0x401004\n"
                        "    True")
      .def_prop_ro("offset", [](const PyAddress& a) { return offset_int(a.address); }, "The offset in its address space.")
      .def_prop_ro(
          "space", [](const PyAddress& a) { return a.address.space != nullptr ? a.address.space->name : std::string(); },
          "The name of its address space: ``'ram'``, ``'EXTERNAL'``, an overlay's …")
      .def("__int__", [](const PyAddress& a) { return offset_int(a.address); })
      .def("__index__", [](const PyAddress& a) { return offset_int(a.address); })
      .def("__str__", [](const PyAddress& a) { return address_text(a.address); })
      .def("__repr__", [](const PyAddress& a) { return "Address('" + address_text(a.address) + "')"; })
      .def("__format__",
           [](const PyAddress& a, nb::str spec) -> nb::object {
             if (nb::len(spec) == 0) return nb::str(address_text(a.address).c_str());
             return nb::steal(PyObject_Format(offset_int(a.address).ptr(), spec.ptr()));
           })
      .def("__hash__",
           [](const PyAddress& a) -> Py_hash_t {
             // An address of the default space equals its offset, so it hashes as one.
             if (in_default_space(a)) return PyObject_Hash(offset_int(a.address).ptr());
             return PyObject_Hash(nb::make_tuple(a.address.space != nullptr ? a.address.space->name : std::string(), offset_int(a.address)).ptr());
           })
      .def("__eq__",
           [](const PyAddress& a, nb::handle other) -> nb::object {
             if (nb::isinstance<PyAddress>(other)) return nb::bool_(same(a, nb::cast<const PyAddress&>(other)));
             if (PyLong_Check(other.ptr())) return nb::bool_(in_default_space(a) && offset_int(a.address).equal(other));
             return not_implemented();
           }, nb::arg("other").none())
      .def("__ne__",
           [](const PyAddress& a, nb::handle other) -> nb::object {
             if (nb::isinstance<PyAddress>(other)) return nb::bool_(!same(a, nb::cast<const PyAddress&>(other)));
             if (PyLong_Check(other.ptr())) return nb::bool_(!(in_default_space(a) && offset_int(a.address).equal(other)));
             return not_implemented();
           }, nb::arg("other").none())
      .def("__lt__",
           [](const PyAddress& a, nb::handle other) -> nb::object {
             if (nb::isinstance<PyAddress>(other)) return nb::bool_(order(a, nb::cast<const PyAddress&>(other)) < 0);
             if (PyLong_Check(other.ptr()) && in_default_space(a)) return nb::steal(PyObject_RichCompare(offset_int(a.address).ptr(), other.ptr(), Py_LT));
             return not_implemented();
           }, nb::arg("other").none())
      .def("__le__",
           [](const PyAddress& a, nb::handle other) -> nb::object {
             if (nb::isinstance<PyAddress>(other)) return nb::bool_(order(a, nb::cast<const PyAddress&>(other)) <= 0);
             if (PyLong_Check(other.ptr()) && in_default_space(a)) return nb::steal(PyObject_RichCompare(offset_int(a.address).ptr(), other.ptr(), Py_LE));
             return not_implemented();
           }, nb::arg("other").none())
      .def("__gt__",
           [](const PyAddress& a, nb::handle other) -> nb::object {
             if (nb::isinstance<PyAddress>(other)) return nb::bool_(order(a, nb::cast<const PyAddress&>(other)) > 0);
             if (PyLong_Check(other.ptr()) && in_default_space(a)) return nb::steal(PyObject_RichCompare(offset_int(a.address).ptr(), other.ptr(), Py_GT));
             return not_implemented();
           }, nb::arg("other").none())
      .def("__ge__",
           [](const PyAddress& a, nb::handle other) -> nb::object {
             if (nb::isinstance<PyAddress>(other)) return nb::bool_(order(a, nb::cast<const PyAddress&>(other)) >= 0);
             if (PyLong_Check(other.ptr()) && in_default_space(a)) return nb::steal(PyObject_RichCompare(offset_int(a.address).ptr(), other.ptr(), Py_GE));
             return not_implemented();
           }, nb::arg("other").none())
      .def("__add__", [](const PyAddress& a, std::int64_t by) { return PyAddress{a.view, moved(a.address, by)}; }, nb::is_operator())
      .def("__radd__", [](const PyAddress& a, std::int64_t by) { return PyAddress{a.view, moved(a.address, by)}; }, nb::is_operator())
      .def(
          "__sub__",
          [](const PyAddress& a, nb::handle other) -> nb::object {
            if (nb::isinstance<PyAddress>(other)) {
              const PyAddress& b = nb::cast<const PyAddress&>(other);
              if (a.address.space != b.address.space && !(a.view->program != b.view->program && a.address.space->name == b.address.space->name)) {
                throw nb::value_error("the addresses are in different address spaces");
              }
              return nb::steal(PyNumber_Subtract(offset_int(a.address).ptr(), offset_int(b.address).ptr()));
            }
            if (PyLong_Check(other.ptr())) return nb::cast(PyAddress{a.view, moved(a.address, -nb::cast<std::int64_t>(other))});
            return not_implemented();
          }, nb::arg("other").none());

  nb::class_<PyAddressRange>(m, "AddressRange",
                             "A run of addresses, from ``first`` to ``last`` inclusive.\n\n"
                             "    >>> r = fn.body.ranges[0]\n"
                             "    >>> r.first, r.last, r.size\n"
                             "    (Address('00401000'), Address('0040100a'), 11)")
      .def_prop_ro("first", [](const PyAddressRange& r) { return PyAddress{r.view, r.first}; }, "Its first address.")
      .def_prop_ro("last", [](const PyAddressRange& r) { return PyAddress{r.view, r.last}; }, "Its last address, which is part of it.")
      .def_prop_ro(
          "size",
          [](const PyAddressRange& r) -> nb::object {
            return nb::steal(PyNumber_Add(nb::int_(r.last.offset - r.first.offset).ptr(), nb::int_(1).ptr()));
          },
          "How many addresses it holds.")
      .def("__contains__",
           [](const PyAddressRange& r, nb::handle value) {
             const program::Address a = to_address(r.view, value);
             return a.space == r.first.space && a >= r.first && a <= r.last;
           }, nb::arg("other").none())
      .def("__eq__",
           [](const PyAddressRange& r, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyAddressRange>(other)) return not_implemented();
             const PyAddressRange& o = nb::cast<const PyAddressRange&>(other);
             return nb::bool_(same(PyAddress{r.view, r.first}, PyAddress{o.view, o.first}) && same(PyAddress{r.view, r.last}, PyAddress{o.view, o.last}));
           }, nb::arg("other").none())
      .def("__hash__",
           [](const PyAddressRange& r) -> Py_hash_t {
             return PyObject_Hash(nb::make_tuple(r.first.space != nullptr ? r.first.space->name : std::string(), nb::int_(r.first.offset), nb::int_(r.last.offset)).ptr());
           })
      .def("__repr__", [](const PyAddressRange& r) { return "AddressRange('" + address_text(r.first) + "', '" + address_text(r.last) + "')"; });

  nb::class_<PyAddressSet>(m, "AddressSet",
                           "A set of addresses, as ranges that don't touch, in address order.\n\n"
                           "    >>> body = fn.body\n"
                           "    >>> 0x401004 in body, len(body), body.min, body.max\n"
                           "    (True, 11, Address('00401000'), Address('0040100a'))\n"
                           "    >>> for r in body: print(r.first, r.last)")
      .def_prop_ro(
          "ranges",
          [](const PyAddressSet& s) {
            std::vector<PyAddressRange> out;
            for (const program::AddressSet::Range& r : s.set.ranges()) out.push_back({s.view, r.first, r.last});
            return out;
          },
          "Its ranges, in address order.")
      .def_prop_ro(
          "min", [](const PyAddressSet& s) -> std::optional<PyAddress> { return s.set.empty() ? std::nullopt : std::optional(PyAddress{s.view, s.set.first()}); },
          "Its lowest address, or None if it's empty.")
      .def_prop_ro(
          "max", [](const PyAddressSet& s) -> std::optional<PyAddress> { return s.set.empty() ? std::nullopt : std::optional(PyAddress{s.view, s.set.last()}); },
          "Its highest address, or None if it's empty.")
      .def("__iter__",
           [](const PyAddressSet& s) {
             std::vector<PyAddressRange> out;
             for (const program::AddressSet::Range& r : s.set.ranges()) out.push_back({s.view, r.first, r.last});
             return nb::iter(nb::cast(out));
           })
      .def("__len__", [](const PyAddressSet& s) { return s.set.count(); })
      .def("__bool__", [](const PyAddressSet& s) { return !s.set.empty(); })
      .def("__contains__", [](const PyAddressSet& s, nb::handle value) { return s.set.contains(to_address(s.view, value)); }, nb::arg("other").none())
      .def("__eq__",
           [](const PyAddressSet& s, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyAddressSet>(other)) return not_implemented();
             const PyAddressSet& o = nb::cast<const PyAddressSet&>(other);
             if (s.view->program == o.view->program) return nb::bool_(s.set == o.set);
             const auto a = s.set.ranges(), b = o.set.ranges();
             if (a.size() != b.size()) return nb::bool_(false);
             for (std::size_t i = 0; i < a.size(); ++i) {
               if (!same(PyAddress{s.view, a[i].first}, PyAddress{o.view, b[i].first}) || !same(PyAddress{s.view, a[i].last}, PyAddress{o.view, b[i].last})) return nb::bool_(false);
             }
             return nb::bool_(true);
           }, nb::arg("other").none())
      .def("__repr__", [](const PyAddressSet& s) {
        std::string text = "AddressSet(";
        std::size_t shown = 0;
        for (const program::AddressSet::Range& r : s.set.ranges()) {
          if (shown == 4) {
            text += ", …";
            break;
          }
          text += (shown++ == 0 ? "" : ", ") + address_text(r.first) + "-" + address_text(r.last);
        }
        return text + ")";
      });
}

}  // namespace geryon::script::detail
