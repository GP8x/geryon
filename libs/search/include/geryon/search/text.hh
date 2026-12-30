#pragma once

// The Search panel's Text mode: the words of the program's fields. By default it looks in
// the fields a user picks, each as the listing shows it (Ghidra's Program Database source); "as
// displayed" walks every field of every row the listing lays out.

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "geryon/base/error.hh"
#include "geryon/search/search.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::search {

/// How the text is matched, as the panels' filters match: within a field, at its start, the whole
/// field, Ghidra's wildcards (`*` any run, `?` any character, `\*` and `\?` themselves), or a
/// regular expression.
enum class TextMatch { Contains, StartsWith, Exact, Glob, Regex };
[[nodiscard]] std::string_view match_name(TextMatch match);
[[nodiscard]] std::optional<TextMatch> match_named(std::string_view name);

enum class TextSource {
  Fields,     ///< the fields chosen, each as the listing shows it
  Displayed,  ///< every field of every row the listing lays out (the find bar's, finding all)
};

/// The fields a Fields search looks in. Ghidra's defaults: the comments.
struct TextFields {
  bool plate = true, pre = true, eol = true, repeatable = true, post = true;
  bool labels = false;
  /// A function's signature, and its parameters' and locals' types, names, storage and comments.
  bool functions = false;
  bool instruction_mnemonics = false, instruction_operands = false;
  bool data_mnemonics = false, data_values = false;

  [[nodiscard]] bool any() const;
};

struct TextQuery {
  std::string text;
  TextMatch match = TextMatch::Glob;
  bool case_sensitive = false;
  bool whole_word = false;
  TextSource source = TextSource::Fields;
  TextFields fields;
};

namespace detail {
class Regex;
}

/// A text pattern as the Text mode and Replace match it: a field's line at a time, every match
/// found from where the last one ended.
class TextPattern {
 public:
  [[nodiscard]] static Result<TextPattern> make(std::string_view text, TextMatch match, bool case_sensitive, bool whole_word);
  TextPattern(TextPattern&&) noexcept;
  TextPattern& operator=(TextPattern&&) noexcept;
  ~TextPattern();
  /// The first match at or after `from`: its start and length.
  [[nodiscard]] std::optional<std::pair<std::size_t, std::size_t>> find(std::string_view text, std::size_t from = 0) const;
  /// Every match replaced: by `replacement` as it is, or with `groups` its $1, ${name} and $$
  /// standing for a group and a dollar. Text with no match comes back as it is.
  [[nodiscard]] Result<std::string> replace_all(std::string_view text, std::string_view replacement, bool groups) const;

 private:
  explicit TextPattern(std::unique_ptr<detail::Regex> regex);
  std::unique_ptr<detail::Regex> regex_;
};

/// Checks a query: an empty one, a pattern that's only wildcards, a regular expression that
/// doesn't compile, no fields chosen.
[[nodiscard]] Result<void> check(const TextQuery& query);

/// A Text search over the scope, in address order; at one address the fields come as the listing
/// lays them out (plate comment, function, pre-comment, labels, the code unit, end-of-line,
/// repeatable and post comments). A match's address is the code unit holding what matched (a
/// function's for its signature and variables); its field is the listing's field name; its text the
/// field's line. Reads the model a slice at a time, so it runs on the model's thread.
[[nodiscard]] Result<std::unique_ptr<Search>> find_text(listing::ListingModel& model, const TextQuery& query, const Scope& scope, std::size_t max);

}  // namespace geryon::search
