#include "xml_document.hh"

#include <expat.h>

#include <algorithm>
#include <cstring>
#include <unordered_map>

namespace geryon::loaders::xml {

namespace {

/// The JDK's limits in force for the oracle's parse (jaxp.properties): past them a parse fails.
constexpr int kMaxDepth = 100, kMaxAttributes = 200;
constexpr std::size_t kMaxName = 1000;

/// String.toUpperCase for what an XML name or PI value is in practice: ASCII.
std::string upper(std::string s) {
  for (char& c : s) {
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
  }
  return s;
}

bool xml_space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

/// The parse's state, as the SAX handler keeps it.
struct State {
  XML_Parser parser = nullptr;
  std::span<const std::byte> bytes;
  std::shared_ptr<Document> doc = std::make_shared<Document>();
  /// Elements declared with element-only content, whose whitespace is ignorable.
  std::unordered_map<std::string, bool> element_only;
  std::vector<std::string> open;  ///< the elements open, innermost last
  std::string text;               ///< characters since the last tag
  bool failed = false;
  // Where a locator was last worked out to: byte offset, line, column (in UTF-16 units).
  std::size_t at = 0;
  int line = 1, column = 1;

  /// The locator just past `end` (a byte offset), counted on from the last one.
  std::pair<int, int> locator(std::size_t end) {
    end = std::min(end, bytes.size());
    for (; at < end; ++at) {
      const auto c = static_cast<unsigned char>(bytes[at]);
      if (c == '\n') {
        // A "\r\n" ended the line at its '\r' already.
        if (at == 0 || static_cast<unsigned char>(bytes[at - 1]) != '\r') ++line;
        column = 1;
      } else if (c == '\r') {
        ++line;
        column = 1;
      } else if (c < 0x80 || c >= 0xc0) {
        column += c >= 0xf0 ? 2 : 1;  // a supplementary character is two Java chars
      }
    }
    return {line, column};
  }

  void fail(std::string type, std::string message) {
    if (failed) return;
    failed = true;
    doc->failure = JavaError(std::move(type), std::move(message));
    XML_StopParser(parser, XML_FALSE);
  }
};

void on_element_decl(void* data, const XML_Char* name, XML_Content* model) {
  auto* s = static_cast<State*>(data);
  s->element_only[name] = model->type == XML_CTYPE_CHOICE || model->type == XML_CTYPE_SEQ || model->type == XML_CTYPE_NAME;
  XML_FreeContentModel(s->parser, model);
}

void on_start(void* data, const XML_Char* name, const XML_Char** atts) {
  auto* s = static_cast<State*>(data);
  if (s->failed) return;
  const auto [line, column] = s->locator(static_cast<std::size_t>(XML_GetCurrentByteIndex(s->parser) + XML_GetCurrentByteCount(s->parser)));
  if (std::strlen(name) > kMaxName) {
    s->fail("org.xml.sax.SAXParseException", "lineNumber: " + std::to_string(line) + "; columnNumber: " + std::to_string(column) +
                                                 "; JAXP00010005: The length of entity \"[xml]\" is \"" + std::to_string(std::strlen(name)) +
                                                 "\" that exceeds the \"" + std::to_string(kMaxName) + "\" limit set by \"jdk.xml.maxXMLNameLimit\".");
    return;
  }
  if (static_cast<int>(s->open.size()) + 1 > kMaxDepth) {
    s->fail("org.xml.sax.SAXParseException", "lineNumber: " + std::to_string(line) + "; columnNumber: " + std::to_string(column) +
                                                 "; JAXP00010006: The element \"" + name + "\" has a depth of \"" + std::to_string(s->open.size() + 1) +
                                                 "\" that exceeds the limit \"" + std::to_string(kMaxDepth) + "\" set by \"jdk.xml.maxElementDepth\".");
    return;
  }
  Event e;
  e.start = true;
  e.name = name;
  e.level = static_cast<int>(s->open.size());
  for (const XML_Char** a = atts; *a != nullptr; a += 2) e.attributes.emplace_back(a[0], a[1]);
  if (static_cast<int>(e.attributes.size()) > kMaxAttributes) {
    s->fail("org.xml.sax.SAXParseException", "lineNumber: " + std::to_string(line) + "; columnNumber: " + std::to_string(column) +
                                                 "; JAXP00010002: The element \"" + name + "\" has more than \"" + std::to_string(kMaxAttributes) +
                                                 "\" attributes, \"" + std::to_string(kMaxAttributes) + "\" is the limit imposed by the application.");
    return;
  }
  e.line = line;
  e.column = column;
  s->text.clear();
  s->open.emplace_back(name);
  s->doc->events.push_back(std::move(e));
}

void on_end(void* data, const XML_Char* name) {
  auto* s = static_cast<State*>(data);
  if (s->failed) return;
  Event e;
  e.name = name;
  s->open.pop_back();
  e.level = static_cast<int>(s->open.size());
  if (XML_GetCurrentByteCount(s->parser) == 0 && !s->doc->events.empty()) {
    // An empty-element tag: its end has its start's locator.
    e.line = s->doc->events.back().line;
    e.column = s->doc->events.back().column;
  } else {
    std::tie(e.line, e.column) = s->locator(static_cast<std::size_t>(XML_GetCurrentByteIndex(s->parser) + XML_GetCurrentByteCount(s->parser)));
  }
  e.text = std::move(s->text);
  s->text.clear();
  s->doc->events.push_back(std::move(e));
}

void on_characters(void* data, const XML_Char* chars, int len) {
  auto* s = static_cast<State*>(data);
  if (s->failed) return;
  const std::string_view run(chars, static_cast<std::size_t>(len));
  // In element-only content, whitespace is ignorableWhitespace, which the handler doesn't keep.
  if (!s->open.empty()) {
    const auto it = s->element_only.find(s->open.back());
    if (it != s->element_only.end() && it->second && std::ranges::all_of(run, xml_space)) return;
  }
  s->text.append(run);
}

void on_pi(void* data, const XML_Char* target, const XML_Char* body) {
  auto* s = static_cast<State*>(data);
  if (s->failed) return;
  // StringTokenizer over " \t\n\r\f", each "attr=value" token kept, quotes around the value
  // stripped, both upper-cased.
  Document::Pi pi;
  pi.before = s->doc->events.size();
  pi.target = upper(target);
  const std::string_view text(body);
  for (std::size_t i = 0; i < text.size();) {
    const std::size_t from = text.find_first_not_of(" \t\n\r\f", i);
    if (from == std::string_view::npos) break;
    const std::size_t to = std::min(text.find_first_of(" \t\n\r\f", from), text.size());
    const std::string_view token = text.substr(from, to - from);
    i = to;
    const std::size_t eq = token.find('=');
    if (eq == std::string_view::npos || eq < 1 || eq == token.size() - 1) continue;
    std::string value(token.substr(eq + 1));
    if (value.front() == '"' && value.back() == '"') {
      if (value.size() < 2) {
        // substring(1, 0) of "\"": thrown from the handler, and the parse ends with it.
        s->fail("java.lang.StringIndexOutOfBoundsException", "begin 1, end 0, length 1");
        return;
      }
      value = value.substr(1, value.size() - 2);
    }
    pi.values[upper(std::string(token.substr(0, eq)))] = upper(value);
  }
  // Repeated targets merge, the last value of each attribute winning.
  s->doc->pis.push_back(std::move(pi));
}

/// Xerces's message for what expat found, as near as it can be told.
std::string sax_message(XML_Error code, const State& s) {
  switch (code) {
    case XML_ERROR_NO_ELEMENTS: return s.doc->events.empty() && s.bytes.empty() ? "Premature end of file." : "Premature end of file.";
    case XML_ERROR_SYNTAX:
    case XML_ERROR_INVALID_TOKEN:
      if (s.doc->events.empty() && s.open.empty()) return "Content is not allowed in prolog.";
      return "The markup in the document following the root element must be well-formed.";
    case XML_ERROR_UNCLOSED_TOKEN:
    case XML_ERROR_PARTIAL_CHAR:
    case XML_ERROR_UNCLOSED_CDATA_SECTION: return "XML document structures must start and end within the same entity.";
    case XML_ERROR_TAG_MISMATCH: {
      const std::string open = s.open.empty() ? std::string() : s.open.back();
      return "The element type \"" + open + "\" must be terminated by the matching end-tag \"</" + open + ">\".";
    }
    case XML_ERROR_JUNK_AFTER_DOC_ELEMENT: return "The markup in the document following the root element must be well-formed.";
    case XML_ERROR_MISPLACED_XML_PI: return "The processing instruction target matching \"[xX][mM][lL]\" is not allowed.";
    case XML_ERROR_INCORRECT_ENCODING: return "Invalid byte 1 of 1-byte UTF-8 sequence.";
    default: return XML_ErrorString(code);
  }
}

}  // namespace

std::shared_ptr<const Document> parse(std::span<const std::byte> bytes) {
  State s;
  s.bytes = bytes;
  s.parser = XML_ParserCreate(nullptr);
  if (s.parser == nullptr) throw std::bad_alloc();
  XML_SetUserData(s.parser, &s);
  XML_SetElementDeclHandler(s.parser, on_element_decl);
  XML_SetElementHandler(s.parser, on_start, on_end);
  XML_SetCharacterDataHandler(s.parser, on_characters);
  XML_SetProcessingInstructionHandler(s.parser, on_pi);
  // External entities and the external subset are never read (FEATURE_SECURE_PROCESSING).
  XML_SetParamEntityParsing(s.parser, XML_PARAM_ENTITY_PARSING_UNLESS_STANDALONE);
  const auto* data = reinterpret_cast<const char*>(bytes.data());
  const XML_Status status = XML_Parse(s.parser, bytes.empty() ? "" : data, static_cast<int>(bytes.size()), XML_TRUE);
  if (status != XML_STATUS_OK && !s.failed) {
    const XML_Error code = XML_GetErrorCode(s.parser);
    const auto line = static_cast<long>(XML_GetCurrentLineNumber(s.parser));
    const auto column = static_cast<long>(XML_GetCurrentColumnNumber(s.parser)) + 1;
    s.doc->failure = JavaError("org.xml.sax.SAXParseException",
                               "lineNumber: " + std::to_string(line) + "; columnNumber: " + std::to_string(column) + "; " + sax_message(code, s));
  }
  XML_ParserFree(s.parser);
  return s.doc;
}

std::string collapse(std::initializer_list<std::string_view> names) {
  std::string out = "[ ";
  bool first = true;
  for (const std::string_view n : names) {
    if (!first) out += ", ";
    out += n;
    first = false;
  }
  return out + " ]";
}

void PullParser::check() const {
  // check(): once the producer has failed (it has, once the consumer is within the queue's
  // capacity of the failure), every call throws RuntimeException(cause).
  if (doc_->failure && dequeued_ + 1000 >= doc_->events.size()) {
    const JavaError& f = *doc_->failure;
    // SAXParseException.toString joins its parts with "; ".
    const std::string cause = f.type == "org.xml.sax.SAXParseException" ? f.type + "; " + f.what() : f.to_string();
    throw JavaError("java.lang.RuntimeException", cause);
  }
  if (disposed_) throw JavaError("java.lang.RuntimeException", "Xml Parser was disposed!");
}

const Event* PullParser::slot() {
  check();
  if (pos_ >= doc_->events.size()) {
    // The END token: taken from the queue once.
    dequeued_ = std::max(dequeued_, doc_->events.size() + 1);
    check();
    return nullptr;
  }
  dequeued_ = std::max(dequeued_, pos_ + 1);
  check();
  return &doc_->events[pos_];
}

bool PullParser::has_next() { return slot() != nullptr; }

const Event* PullParser::peek() { return slot(); }

const Event* PullParser::next() {
  const Event* e = slot();
  if (e != nullptr) ++pos_;
  return e;
}

const Event& PullParser::start(std::initializer_list<std::string_view> names) {
  if (!has_next()) throw JavaError("ghidra.xml.XmlException", "at EOF but expected start element " + collapse(names));
  const Event& n = *next();
  if (!n.start) throw JavaError("ghidra.xml.XmlException", "got endelement but expected start element " + collapse(names));
  if (names.size() != 0 && std::ranges::find(names, std::string_view(n.name)) == names.end()) {
    throw JavaError("ghidra.xml.XmlException", "got element " + n.name + " but expected start element " + collapse(names));
  }
  return n;
}

const Event& PullParser::end() {
  if (!has_next()) throw JavaError("ghidra.xml.XmlException", "at EOF but expected end element");
  const Event& n = *next();
  if (n.start) throw JavaError("ghidra.xml.XmlException", "got startelement but expected end element");
  return n;
}

const Event& PullParser::end(const Event& of) {
  if (!has_next()) throw JavaError("ghidra.xml.XmlException", "at EOF but expected end element " + of.name);
  const Event& n = *next();
  if (n.name != of.name) throw JavaError("ghidra.xml.XmlException", "got element " + n.name + " but expected end element " + of.name);
  if (n.start) throw JavaError("ghidra.xml.XmlException", "got startelement but expected end element " + of.name);
  return n;
}

const Event* PullParser::soft_start(std::initializer_list<std::string_view> names) {
  if (!has_next()) throw JavaError("ghidra.xml.XmlException", "at EOF but expected soft start element " + collapse(names));
  const Event* p = peek();
  if (!p->start) return nullptr;
  if (names.size() != 0 && std::ranges::find(names, std::string_view(p->name)) == names.end()) return nullptr;
  return next();
}

int PullParser::discard_subtree() {
  const Event* p = peek();
  return p == nullptr ? 0 : discard_subtree(*p);
}

int PullParser::discard_subtree(const Event& e) {
  const Event* p = peek();
  const auto until_end = [&]() {
    int count = 0;
    for (;;) {
      const Event* n = next();
      if (n == nullptr) {
        throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.isEnd()\" because \"next\" is null");
      }
      ++count;
      if (!n->start && n->level == e.level && n->name == e.name) return count;
    }
  };
  if (p == &e) {
    if (!e.start) {
      (void)next();
      return 1;
    }
    (void)next();
    return 1 + until_end();
  }
  if (p == nullptr) return 0;
  if (p->level < e.level) return 0;
  if (p->level == e.level) {
    if (e.start && !p->start && p->name == e.name) {
      (void)next();
      return 1;
    }
    return 0;
  }
  return until_end();
}

int PullParser::discard_subtree(std::string_view name) {
  const Event& s = start({name});
  return discard_subtree(s) + 1;
}

int PullParser::line_number() {
  const Event* p = peek();
  return p == nullptr ? -1 : p->line;
}

int PullParser::column_number() {
  const Event* p = peek();
  return p == nullptr ? -1 : p->column;
}

JavaError sax_exception(std::string message, int line, int column) {
  JavaError e("org.xml.sax.SAXParseException", message);
  e.shown = e.type + (line != -1 ? "; lineNumber: " + std::to_string(line) : "") + (column != -1 ? "; columnNumber: " + std::to_string(column) : "") + "; " +
            message;
  return e;
}

int PullParser::current_level() {
  const Event* p = peek();
  return p == nullptr ? -1 : p->level;
}

std::optional<std::string> PullParser::processing_instruction(std::string_view target, std::string_view attribute) {
  (void)has_next();  // waits for the first event, and can throw
  // The producer has handled what lies before the event 1000 on from the consumer's.
  const std::size_t seen = dequeued_ + 1000;
  std::optional<std::string> value;
  const std::string t = upper(std::string(target)), a = upper(std::string(attribute));
  for (const Document::Pi& pi : doc_->pis) {
    if (pi.before > seen || pi.target != t) continue;
    if (const auto it = pi.values.find(a); it != pi.values.end()) value = it->second;
  }
  return value;
}

}  // namespace geryon::loaders::xml
