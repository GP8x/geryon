#pragma once

// The XML layer Ghidra's XML Input Format loader reads through: ThreadedXmlPullParserImpl
// over a non-validating Xerces, as a whole document parsed up front (the "eager producer" of the
// port spec). Its events, its processing instructions, where it failed, and the pull API over
// them with the failure surfacing where Java's 1000-event queue lets it.

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace geryon::loaders::xml {

/// A Java exception out of the XML layer or a section, by its class's full name: what
/// getMessage() and toString() give, where a log or a LoadException shows them.
class JavaError : public std::runtime_error {
 public:
  JavaError(std::string type_name, std::string message) : std::runtime_error(message), type(std::move(type_name)) {}
  std::string type;
  /// What a class's own toString gives instead, if it has one.
  std::string shown;
  /// Throwable.toString: the class, then ": " and the message if there is one.
  [[nodiscard]] std::string to_string() const {
    if (!shown.empty()) return shown;
    return type + (std::string_view(what()).empty() ? "" : ": " + std::string(what()));
  }
};

/// new SAXParseException(message, null, null, line, column): toString puts the place first, each
/// part after a "; " (none for -1).
[[nodiscard]] JavaError sax_exception(std::string message, int line, int column);

/// An XmlElement: a start or an end. A start has its attributes in document order (DTD defaults
/// after the given ones); an end has the text since the last tag. Both carry the locator Xerces
/// had as it reported the tag: just past it, 1-based.
struct Event {
  bool start = false;
  std::string name;
  int level = 0;
  std::vector<std::pair<std::string, std::string>> attributes;
  std::string text;
  int line = 0, column = 0;

  [[nodiscard]] const std::string* attribute(std::string_view key) const {
    for (const auto& [k, v] : attributes) {
      if (k == key) return &v;
    }
    return nullptr;
  }
  [[nodiscard]] bool has(std::string_view key) const { return attribute(key) != nullptr; }
};

/// A whole parse: the events Xerces reported, the processing instructions as each event saw
/// them, and the fatal error that ended it, if any (as SAXParseException.toString words it).
struct Document {
  std::vector<Event> events;
  /// Each PI's target (upper-cased) and its "attr=value" pairs (upper-cased), with the number of
  /// events reported before it, which decides when a consumer can see it.
  struct Pi {
    std::size_t before = 0;
    std::string target;
    std::map<std::string, std::string> values;
  };
  std::vector<Pi> pis;
  std::optional<JavaError> failure;
};

/// Parses `bytes` as XmlPullParserFactory.create's SAX parser would: no validation and no external
/// DTD, but the internal subset's attribute types (non-CDATA values collapsed), defaults and
/// element content (whitespace in element-only content ignorable, so dropped) applied, and the
/// JDK's limits on depth, attributes and names.
[[nodiscard]] std::shared_ptr<const Document> parse(std::span<const std::byte> bytes);

/// ThreadedXmlPullParserImpl's API over a parse, consumed as Java's consumer does: once the
/// consumer is within 1000 events of where the parse failed (the queue's capacity), every call
/// throws RuntimeException(cause), as its check() does.
class PullParser {
 public:
  explicit PullParser(std::shared_ptr<const Document> doc) : doc_(std::move(doc)) {}

  [[nodiscard]] bool has_next();
  /// The next event, not consumed; null at the end.
  [[nodiscard]] const Event* peek();
  /// The next event, consumed; null at the end.
  const Event* next();
  /// XmlException unless the next is a start (one of `names`, if any).
  const Event& start(std::initializer_list<std::string_view> names = {});
  const Event& end();
  const Event& end(const Event& of);
  /// The next if it's a start (one of `names`), consumed; else null, consuming nothing.
  const Event* soft_start(std::initializer_list<std::string_view> names = {});
  /// discardSubTree(peek()), discardSubTree(e), discardSubTree(name): how many consumed.
  int discard_subtree();
  int discard_subtree(const Event& e);
  int discard_subtree(std::string_view name);
  /// getLineNumber, getColumnNumber and getCurrentLevel: the next event's, -1 at the end.
  [[nodiscard]] int line_number();
  [[nodiscard]] int column_number();
  [[nodiscard]] int current_level();
  /// getProcessingInstruction: the PI's value for an attribute, as far as the parse had got.
  [[nodiscard]] std::optional<std::string> processing_instruction(std::string_view target, std::string_view attribute);
  /// dispose(): every later call throws.
  void dispose() { disposed_ = true; }

 private:
  void check() const;
  [[nodiscard]] const Event* slot();

  std::shared_ptr<const Document> doc_;
  std::size_t pos_ = 0;       ///< the next event not consumed
  std::size_t dequeued_ = 0;  ///< how many the consumer has taken from the queue (into its slot)
  bool disposed_ = false;
};

/// XmlException's "[ a, b ]" of the names a call expected.
[[nodiscard]] std::string collapse(std::initializer_list<std::string_view> names);

}  // namespace geryon::loaders::xml
