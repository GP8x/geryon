#define PCRE2_CODE_UNIT_WIDTH 8
#include "regex.hh"

#include <pcre2.h>

#include <string>

namespace geryon::search::detail {

struct Regex::Impl {
  pcre2_code* code = nullptr;
  pcre2_match_data* data = nullptr;
  bool utf = false;
  ~Impl() {
    if (data != nullptr) pcre2_match_data_free(data);
    if (code != nullptr) pcre2_code_free(code);
  }
};

Regex::Regex(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Regex::Regex(Regex&&) noexcept = default;
Regex& Regex::operator=(Regex&&) noexcept = default;
Regex::~Regex() = default;

Result<Regex> Regex::compile(std::string_view pattern, bool case_sensitive, Subject subject, bool dot_all) {
  std::uint32_t options = dot_all ? PCRE2_DOTALL : 0;
  if (!case_sensitive) options |= PCRE2_CASELESS;
  if (subject == Subject::Text) options |= PCRE2_UTF | PCRE2_MATCH_INVALID_UTF;
  int error = 0;
  PCRE2_SIZE offset = 0;
  auto impl = std::make_unique<Impl>();
  impl->utf = subject == Subject::Text;
  impl->code = pcre2_compile(reinterpret_cast<PCRE2_SPTR>(pattern.data()), pattern.size(), options, &error, &offset, nullptr);
  if (impl->code == nullptr) {
    PCRE2_UCHAR message[256];
    pcre2_get_error_message(error, message, sizeof message);
    return fail(Errc::Parse, std::string(reinterpret_cast<const char*>(message)) + " (at character " + std::to_string(offset + 1) + ")");
  }
  (void)pcre2_jit_compile(impl->code, PCRE2_JIT_COMPLETE);  // slower without, not wrong
  impl->data = pcre2_match_data_create_from_pattern(impl->code, nullptr);
  if (impl->data == nullptr) return fail(Errc::Internal, "no memory for a regular expression's matches");
  return Regex(std::move(impl));
}

std::optional<std::pair<std::size_t, std::size_t>> Regex::find(std::span<const std::uint8_t> subject, std::size_t from, bool at_end) const {
  for (std::size_t at = from; at <= subject.size();) {
    const int rc = pcre2_match(impl_->code, subject.data(), subject.size(), at, at_end ? 0 : PCRE2_NOTEOL, impl_->data, nullptr);
    if (rc < 0) return std::nullopt;
    const PCRE2_SIZE* v = pcre2_get_ovector_pointer(impl_->data);
    if (v[1] > v[0]) return std::pair{static_cast<std::size_t>(v[0]), static_cast<std::size_t>(v[1] - v[0])};
    // An empty match finds nothing: look past it.
    at = static_cast<std::size_t>(v[0]) + 1;
  }
  return std::nullopt;
}

std::optional<std::pair<std::size_t, std::size_t>> Regex::find(std::string_view subject, std::size_t from) const {
  return find(std::span(reinterpret_cast<const std::uint8_t*>(subject.data()), subject.size()), from, true);
}

Result<std::string> Regex::substitute(std::string_view subject, std::string_view replacement) const {
  std::string out(subject.size() + replacement.size() + 64, '\0');
  for (int attempt = 0; attempt < 2; ++attempt) {
    PCRE2_SIZE length = out.size();
    const int rc = pcre2_substitute(impl_->code, reinterpret_cast<PCRE2_SPTR>(subject.data()), subject.size(), 0,
                                    PCRE2_SUBSTITUTE_GLOBAL | PCRE2_SUBSTITUTE_OVERFLOW_LENGTH | PCRE2_SUBSTITUTE_UNSET_EMPTY, impl_->data, nullptr,
                                    reinterpret_cast<PCRE2_SPTR>(replacement.data()), replacement.size(), reinterpret_cast<PCRE2_UCHAR*>(out.data()), &length);
    if (rc == PCRE2_ERROR_NOMEMORY) {
      out.resize(length);
      continue;
    }
    if (rc < 0) {
      PCRE2_UCHAR message[256];
      pcre2_get_error_message(rc, message, sizeof message);
      return fail(Errc::Parse, "the replacement: " + std::string(reinterpret_cast<const char*>(message)));
    }
    out.resize(length);
    return out;
  }
  return fail(Errc::Internal, "the replacement didn't fit");
}

}  // namespace geryon::search::detail
