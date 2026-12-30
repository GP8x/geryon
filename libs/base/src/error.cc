#include "geryon/base/error.hh"

namespace geryon {

std::string_view errc_name(Errc code) {
  switch (code) {
    case Errc::NotFound: return "not found";
    case Errc::InvalidArgument: return "invalid argument";
    case Errc::Parse: return "parse error";
    case Errc::Io: return "I/O error";
    case Errc::Unsupported: return "unsupported";
    case Errc::PermissionDenied: return "permission denied";
    case Errc::Locked: return "locked";
    case Errc::Internal: return "internal error";
    case Errc::Canceled: return "canceled";
  }
  return "error";
}

std::string Error::to_string() const {
  std::string out(errc_name(code));
  if (!message.empty()) {
    out += ": ";
    out += message;
  }
  return out;
}

}  // namespace geryon
