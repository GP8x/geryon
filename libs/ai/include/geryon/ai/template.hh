#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/base/error.hh"

namespace geryon::ai {

/// A prompt template, in a Mustache-like language:
///
/// - `{{name}}` is a value, looked up from the innermost section outwards; `{{a.b}}` goes into
///   one, and `{{.}}` is the section's own. A string goes in as it is, nothing is escaped, a
///   missing value or null is nothing, and a list or an object is its JSON.
///   `{{{name}}}` and `{{&name}}` are the same, for Mustache's sake.
/// - `{{#name}}…{{/name}}` is shown for each item of a list, once for an object or any other value
///   that isn't false, null, "" or an empty list, and not at all for those. Inside a list's,
///   `{{@index}}`, `{{@first}}` and `{{@last}}` say where the item is.
/// - `{{^name}}…{{/name}}` is shown where `#` wouldn't be.
/// - `{{! …}}` is a comment, and `{{> name}}` another template put in (a partial), each of its
///   lines indented as the tag is.
/// - A line holding a section's tag, a comment or a partial and nothing else goes, newline and
///   all, so a template can be laid out on lines of its own.
/// - A line of the template's own (or a partial's) that is `[[system]]`, `[[user]]` or
///   `[[assistant]]` alone starts a chat message of that role; what comes before the first is the
///   system's. A value never starts one, whatever it holds: what a program says can't speak as
///   the system.
class Template {
 public:
  using Partials = std::function<const Template*(std::string_view name)>;

  /// An unclosed section, a close that doesn't match, an empty tag or a change of delimiters
  /// (not supported) is an error that names the line.
  [[nodiscard]] static Result<Template> parse(std::string_view text, std::string name = {});

  /// A partial that isn't there is an error, and so are partials more than 16 deep. Role lines
  /// are written as they are in the template.
  [[nodiscard]] Result<std::string> render(const nlohmann::json& context, const Partials& partials = {}) const;
  /// As chat messages, [{"role", "content"}…]: blank lines at a message's ends go, and a message
  /// left empty is dropped. None at all is an error.
  [[nodiscard]] Result<nlohmann::json> render_messages(const nlohmann::json& context, const Partials& partials = {}) const;

  /// The names it looks up (sections' and partials' too, a partial's as ">name"), each once, in
  /// the order they first come.
  [[nodiscard]] std::vector<std::string> names() const;
  [[nodiscard]] const std::string& name() const { return name_; }

  /// What it was parsed into.
  struct Node {
    enum class Kind { Text, Value, Section, Inverted, Partial, Role } kind = Kind::Text;
    std::string text;    ///< the text, the name, or a role
    std::string indent;  ///< a standalone partial's
    int line = 0;
    std::vector<Node> children;
  };
  [[nodiscard]] const std::vector<Node>& nodes() const { return nodes_; }

 private:
  std::vector<Node> nodes_;
  std::string name_;
};

}  // namespace geryon::ai
