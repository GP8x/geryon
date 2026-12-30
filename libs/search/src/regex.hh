#pragma once

// Regular expressions through PCRE2: over bytes (each byte a Latin-1 character), as the memory
// search's Regex format reads memory, or over UTF-8 text.

#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "geryon/base/error.hh"

namespace geryon::search::detail {

class Regex {
 public:
  enum class Subject { Bytes, Text };
  /// Case folds ASCII letters only over bytes, every letter over text. `dot_all`: "." matches a
  /// line's end too.
  [[nodiscard]] static Result<Regex> compile(std::string_view pattern, bool case_sensitive, Subject subject, bool dot_all = true);
  Regex(Regex&&) noexcept;
  Regex& operator=(Regex&&) noexcept;
  ~Regex();

  /// The first match starting at or after `from`: its start and length. `at_end`: the subject's
  /// end is the end of what's searched, so `$` may match there.
  [[nodiscard]] std::optional<std::pair<std::size_t, std::size_t>> find(std::span<const std::uint8_t> subject, std::size_t from, bool at_end = true) const;
  [[nodiscard]] std::optional<std::pair<std::size_t, std::size_t>> find(std::string_view subject, std::size_t from) const;
  /// Every match replaced by `replacement`, its $1, ${name} and $$ standing for groups and a
  /// dollar (pcre2_substitute).
  [[nodiscard]] Result<std::string> substitute(std::string_view subject, std::string_view replacement) const;

 private:
  struct Impl;
  explicit Regex(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace geryon::search::detail
