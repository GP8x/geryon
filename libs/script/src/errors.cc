#include "errors.hh"

#include <nanobind/nanobind.h>

namespace nb = nanobind;

namespace geryon::script::detail {

void raise_error(const char* type, const std::string& message) {
  nb::object cls = nb::module_::import_("geryon._errors").attr(type);
  PyErr_SetString(cls.ptr(), message.c_str());
  throw nb::python_error();
}

void warn(const std::string& message) { PySys_WriteStderr("%.900s\n", message.c_str()); }

void raise(const Error& error) {
  switch (error.code) {
    case Errc::NotFound: raise_error("NotFound", error.message);
    case Errc::InvalidArgument: throw nb::value_error(error.message.c_str());
    case Errc::Io:
      PyErr_SetString(PyExc_OSError, error.message.c_str());
      throw nb::python_error();
    case Errc::PermissionDenied:
    case Errc::Locked: raise_error("ReadOnly", error.message);
    case Errc::Canceled: raise_error("Canceled", error.message);
    case Errc::Parse:
    case Errc::Unsupported:
    case Errc::Internal: break;
  }
  raise_error("Error", error.message);
}

}  // namespace geryon::script::detail
