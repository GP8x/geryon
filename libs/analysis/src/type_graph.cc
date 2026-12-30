#include "geryon/analysis/type_graph.hh"

#include <deque>
#include <optional>
#include <unordered_map>
#include <utility>
#include <vector>

#include "geryon/analysis/program_graphs.hh"
#include "geryon/base/java_char.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using graph::EdgeId;
using graph::Vertex;
using program::DataTypeManager;
using program::DataTypeRecord;
using program::TypeKind;

namespace {

// --- Ghidra's HTML (HTMLUtilities, StringUtilities, HTMLDataTypeRepresentation) ----------------

constexpr std::string_view kHtmlSpace = "&nbsp;";
constexpr std::string_view kBr = "<BR>";
constexpr std::string_view kTab = "&nbsp;&nbsp;&nbsp;&nbsp;";
constexpr std::string_view kTrOpen = "<TR>";
constexpr std::string_view kTrClose = "</TR>";
constexpr std::string_view kTdOpen = "<TD ALIGN=LEFT VALIGN=TOP>";
constexpr std::string_view kTdClose = "</TD>";
constexpr std::string_view kTtOpen = "<TT>";
constexpr std::string_view kTtClose = "</TT>";
constexpr std::string_view kMiddleComment = "&nbsp;*&nbsp;";
constexpr int kMaxCharacterLength = 80;  // HTMLDataTypeRepresentation.MAX_CHARACTER_LENGTH
constexpr int kLineLength = 80;          // ToolTipUtils.LINE_LENGTH
constexpr int kMaxLineCount = 15;        // CompositeDataTypeHTMLRepresentation.MAX_LINE_COUNT
constexpr int kMaxComponentCount = 1000;
/// Palette.GRAY and Messages.ERROR as GColor.toString gives them in Ghidra's default theme
/// ("gray" and "red", as hex: WebColors.toString without names).
constexpr std::string_view kGray = "#808080";   // lint:allow(raw-color): Ghidra's HTML, which the oracle compares
constexpr std::string_view kError = "#ff0000";  // lint:allow(raw-color): Ghidra's HTML, which the oracle compares

std::string ascii(std::u16string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const char16_t c : s) out += static_cast<char>(c);
  return out;
}

std::string upper_hex(std::uint32_t v) {
  static constexpr char kDigits[] = "0123456789ABCDEF";
  std::string out;
  do {
    out.insert(out.begin(), kDigits[v & 0xf]);
    v >>= 4;
  } while (v != 0);
  return out;
}

std::string lower_hex(std::uint64_t v) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  do {
    out.insert(out.begin(), kDigits[v & 0xf]);
    v >>= 4;
  } while (v != 0);
  return out;
}

/// HTMLUtilities.friendlyEncodeHTML over Java chars: spaces as &nbsp;, tabs to the next stop of
/// four, carriage returns and other controls dropped, anything past ASCII as a numeric entity.
std::string friendly(std::u16string_view text, bool skip_leading_whitespace) {
  std::string out;
  std::size_t i = 0;
  int col = 0;
  if (skip_leading_whitespace) {
    while (i < text.size() && java_char::is_whitespace(text[i])) ++i;
  }
  for (; i < text.size(); ++i) {
    const char16_t c = text[i];
    if (c == u'\r') {
      col = 0;
      continue;
    }
    if (c == u'\n') {
      out += '\n';
      col = 0;
      continue;
    }
    if (c == u'\t') {
      const int count = 4 - (col % 4);
      for (int k = 0; k < count; ++k) out += kHtmlSpace;
      col = 0;
      continue;
    }
    if (c == u' ') {
      out += kHtmlSpace;
    } else if (c < u' ') {
      continue;
    } else if (c > 0x7f) {
      out += "&#x" + upper_hex(c) + ";";
    } else if (c == u'&') {
      out += "&amp;";
    } else if (c == u'<') {
      out += "&lt;";
    } else if (c == u'>') {
      out += "&gt;";
    } else if (c == 0x7f) {
      // dropped, though it counts a column
    } else {
      out += static_cast<char>(c);
    }
    ++col;
  }
  return out;
}

/// truncateAsNecessary: cut to `length` chars and "...".
std::u16string truncate_as_necessary(std::u16string s, std::size_t length = kMaxCharacterLength) {
  if (s.size() > length) return s.substr(0, length) + u"...";
  return s;
}

/// StringUtilities.trimMiddle.
std::u16string trim_middle(std::u16string s, std::size_t max) {
  const std::size_t len = s.size();
  if (len <= max) return s;
  const std::size_t to_remove = len - max + 3;
  const std::size_t to_keep = len - to_remove;
  const std::size_t lhs = to_keep / 2;
  const std::size_t rhs = to_keep % 2 != 0 ? lhs + 1 : lhs;
  return s.substr(0, lhs) + u"..." + s.substr(len - rhs);
}

/// StringTokenizer(line, " ", true)'s tokens: runs of other chars, and each space alone.
std::vector<std::u16string> tokens(std::u16string_view line) {
  std::vector<std::u16string> out;
  std::size_t i = 0;
  while (i < line.size()) {
    if (line[i] == u' ') {
      out.emplace_back(u" ");
      ++i;
      continue;
    }
    std::size_t j = i;
    while (j < line.size() && line[j] != u' ') ++j;
    out.emplace_back(line.substr(i, j - i));
    i = j;
  }
  return out;
}

/// HTMLDataTypeRepresentation.breakLongLineAtWordBoundaries.
std::vector<std::u16string> break_long_line(std::u16string_view line, std::size_t max) {
  std::vector<std::u16string> result;
  std::u16string buffer;
  for (std::u16string token : tokens(line)) {
    while (!token.empty()) {
      std::size_t avail = max - buffer.size();
      if (avail < token.size() && token.size() < max) {
        result.push_back(buffer);
        buffer.clear();
        avail = max;
      }
      const std::size_t part = std::min(avail, token.size());
      buffer += token.substr(0, part);
      token = token.substr(part);
      if (buffer.size() >= max) {
        result.push_back(buffer);
        buffer.clear();
      }
    }
  }
  if (!buffer.empty()) result.push_back(buffer);
  return result;
}

/// Java's String.split("\n"): trailing empty pieces dropped.
std::vector<std::u16string> split_lines(std::u16string_view s) {
  std::vector<std::u16string> out;
  std::size_t start = 0;
  while (true) {
    const std::size_t at = s.find(u'\n', start);
    if (at == std::u16string_view::npos) {
      out.emplace_back(s.substr(start));
      break;
    }
    out.emplace_back(s.substr(start, at - start));
    start = at + 1;
  }
  if (s.find(u'\n') == std::u16string_view::npos) return out;
  while (!out.empty() && out.back().empty()) out.pop_back();
  return out;
}

/// createCommentLines(comment, 4): the comment between "/*" and "*/", each line wrapped at word
/// boundaries, at most four lines ("N lines ommitted..." for the rest).
std::vector<std::string> comment_lines(const std::string& escaped) {
  if (escaped.empty()) return {};
  std::vector<std::string> lines;
  const std::size_t max = static_cast<std::size_t>(kMaxCharacterLength) - kMiddleComment.size();
  for (const std::u16string& native : split_lines(java_char::utf16(escaped))) {
    for (const std::u16string& wrapped : break_long_line(native, max)) lines.push_back(std::string(kMiddleComment) + ascii(wrapped) + std::string(kBr));
  }
  constexpr std::size_t kMaxLines = 4;
  if (lines.size() > kMaxLines) {
    const std::size_t original = lines.size();
    lines.resize(kMaxLines - 1);
    lines.push_back(std::string(kMiddleComment) + "<i>" + std::to_string(original - kMaxLines + 1) + " lines ommitted...</i>" + std::string(kBr));
  }
  std::vector<std::string> out{"&#47;*" + std::string(kBr)};
  out.insert(out.end(), lines.begin(), lines.end());
  out.push_back(std::string(kHtmlSpace) + "*&#47;" + std::string(kBr));
  out.emplace_back(kBr);  // "pad the end of the header for visual separation"
  return out;
}

// --- What Ghidra's types are, over Geryon's records ----------------------------------------------

const DataTypeRecord* record(const DataTypeManager& types, std::int64_t id) { return types.find(id); }

bool is_kind(const DataTypeManager& types, std::int64_t id, TypeKind kind) {
  const DataTypeRecord* t = record(types, id);
  return t != nullptr && t->kind == kind;
}

bool is_composite(const DataTypeManager& types, std::int64_t id) { return is_kind(types, id, TypeKind::Composite); }
bool is_pointer(const DataTypeManager& types, std::int64_t id) { return is_kind(types, id, TypeKind::Pointer); }
bool is_typedef(const DataTypeManager& types, std::int64_t id) { return is_kind(types, id, TypeKind::Typedef); }

/// Pointer.getDataType: none for a pointer to nothing ("pointer").
std::optional<std::int64_t> pointee(const DataTypeManager& types, std::int64_t id) {
  const DataTypeRecord* t = record(types, id);
  if (t == nullptr || t->kind != TypeKind::Pointer || t->target < 0) return std::nullopt;
  return t->target;
}

/// HTMLDataTypeRepresentation.canLinkDataType: a type that has a universal id the manager finds
/// it by (a composite, enum, typedef or function definition); not a built-in, pointer or array.
bool linkable(const DataTypeManager& types, std::int64_t id) {
  const DataTypeRecord* t = record(types, id);
  if (t == nullptr) return false;
  return t->kind == TypeKind::Composite || t->kind == TypeKind::Enum || t->kind == TypeKind::Typedef || t->kind == TypeKind::FunctionDef;
}

/// DataTypeUtils.getNamedBaseDataType: through pointers (to the pointer to nothing) and arrays.
std::int64_t named_base(const DataTypeManager& types, std::int64_t id) {
  for (int guard = 0; guard < 64; ++guard) {
    const DataTypeRecord* t = record(types, id);
    if (t == nullptr) return id;
    if (t->kind == TypeKind::Pointer) {
      if (t->target < 0) return id;
      id = t->target;
    } else if (t->kind == TypeKind::Array) {
      id = t->target;
    } else {
      return id;
    }
  }
  return id;
}

/// HTMLDataTypeRepresentation.splitPointerArray: a pointer's or array's name split before its
/// trailing " *", "[n]" and the like; none where there's nothing before them.
std::optional<std::pair<std::u16string, std::u16string>> split_pointer_array(const DataTypeManager& types, std::int64_t id) {
  if (!is_pointer(types, id) && !is_kind(types, id, TypeKind::Array)) return std::nullopt;
  const std::u16string name = java_char::utf16(types.name(id));
  long last = -1;
  long index = static_cast<long>(name.size()) - 1;
  while (true) {
    if (index <= 0) {
      last = -1;
      break;
    }
    const char16_t c = name[static_cast<std::size_t>(index)];
    if (c == u'*' || c == u'[') {
      last = index;
    } else if (c != u' ' && c != u']' && !(c >= u'0' && c <= u'9')) {
      break;
    }
    --index;
  }
  if (last <= 0) return std::nullopt;
  if (name[static_cast<std::size_t>(last - 1)] == u' ') --last;
  std::u16string head = name.substr(0, static_cast<std::size_t>(last));
  while (!head.empty() && head.back() <= u' ') head.pop_back();
  std::size_t lead = 0;
  while (lead < head.size() && head[lead] <= u' ') ++lead;
  return std::pair{head.substr(lead), name.substr(static_cast<std::size_t>(last))};
}

/// HTMLDataTypeRepresentation.generateTypeName with no color: the type's name, a link to it
/// where it can be linked (a pointer's or array's to its named base, the rest after the link).
std::string type_name_html(const DataTypeManager& types, std::int64_t id, bool trim) {
  auto split = split_pointer_array(types, id);
  if (split) {
    const std::int64_t base = named_base(types, id);
    if (linkable(types, base)) {
      id = base;
    } else {
      split.reset();
    }
  }
  std::u16string name = java_char::utf16(types.name(id));
  if (trim) name = truncate_as_necessary(std::move(name));
  std::string type = friendly(name, true);
  if (!split && !linkable(types, id)) return type;
  const DataTypeRecord* t = record(types, id);
  const std::string uid = t != nullptr && t->universal_id != 0 ? std::to_string(t->universal_id) : std::string("0");
  const std::string url = "datatype:/" + std::to_string(types.universal_id()) + "?uid=" + uid + "&name=" + types.name(id);
  std::string wrapped = "<!-- LINK CONTENT=\"" + url + "\" -->" + type + "<!-- /LINK -->";
  if (split) wrapped += friendly(split->second, false);
  return wrapped;
}

/// CompositeInternal.getMinAlignmentString and getPackingString.
std::string min_alignment_text(const DataTypeManager& types, const DataTypeRecord& t) {
  if (t.min_alignment == 0) return {};
  if (t.min_alignment < 0) return "aligned(machine:" + std::to_string(types.organization().machine_alignment) + ")";
  return "aligned(" + std::to_string(t.min_alignment) + ")";
}

std::string packing_text(const DataTypeRecord& t) {
  if (t.packing < 0) return "pack(disabled)";
  if (t.packing > 0) return "pack(" + std::to_string(t.packing) + ")";
  return "pack()";
}

}  // namespace

std::string friendly_encode_html(std::string_view text, bool skip_leading_whitespace) { return friendly(java_char::utf16(text), skip_leading_whitespace); }

std::string escape_html(std::string_view text) {
  // HTMLUtilities.escapeHTML, by code point.
  std::string out;
  const std::u16string s = java_char::utf16(text);
  for (std::size_t i = 0; i < s.size(); ++i) {
    std::uint32_t cp = s[i];
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < s.size() && s[i + 1] >= 0xdc00 && s[i + 1] <= 0xdfff) {
      cp = 0x10000 + ((cp - 0xd800) << 10) + (s[i + 1] - 0xdc00);
      ++i;
    }
    if (cp == '&') {
      out += "&amp;";
    } else if (cp == '<') {
      out += "&lt;";
    } else if (cp == '>') {
      out += "&gt;";
    } else if (cp == '\n' || cp == '\t' || (cp >= ' ' && cp < 0x7f)) {
      out += static_cast<char>(cp);
    } else {
      out += "&#x" + upper_hex(cp) + ";";
    }
  }
  return out;
}

std::string composite_tooltip_html(const DataTypeManager& types, std::int64_t id) {
  const DataTypeRecord* t = record(types, id);
  if (t == nullptr || t->kind != TypeKind::Composite) return {};
  const bool zero = types.zero_length(id);
  const bool structure = !t->is_union;
  // What the HTML is made of, as the constructor gathers it.
  std::vector<std::string> warnings;
  if (zero) warnings.push_back(structure ? "WARNING! Empty Structure" : "WARNING! Empty Union");
  const std::vector<std::string> header = comment_lines(t->description ? escape_html(*t->description) : std::string());
  struct Line {
    bool text = false;  ///< a TextLine (padding): `text`; else a DataTypeLine
    std::string padding;
    std::optional<std::int64_t> type;
    std::string field, comment, type_text;
  };
  std::vector<Line> body;
  const bool show_padding = structure && t->packing < 0;
  int next_pad = 0;
  const int length = zero ? 0 : types.length(id);
  const auto pad = [&](int from, int count) {
    Line l;
    l.text = true;
    l.padding = "-- " + std::to_string(count) + " undefined bytes at offset 0x" + lower_hex(static_cast<std::uint32_t>(from)) + " --";
    body.push_back(std::move(l));
  };
  int count = 0;
  for (const program::TypeComponent& c : t->components) {
    if (show_padding && c.offset > next_pad) pad(next_pad, c.offset - next_pad);
    next_pad = (c.length == 0 ? c.offset : c.offset + c.length - 1) + 1;
    Line l;
    // getFieldName: the stored name unless it's blank, none for a zero-length bit-field.
    const auto bits = types.bitfield(c.type);
    const bool zero_bits = bits && bits->bit_size == 0;
    if (c.name && !java_char::is_blank(*c.name) && !zero_bits) l.field = *c.name;
    l.comment = c.comment.value_or(std::string());
    l.type = c.type;
    body.push_back(std::move(l));
    if (count++ >= kMaxComponentCount) {
      Line warn;
      warn.type_text = "Warning: Too many components to display...";
      body.push_back(std::move(warn));
      break;
    }
  }
  if (show_padding && length > next_pad) pad(next_pad, length - next_pad);
  std::string footer;
  if (types.length(id) < 0) {
    footer = " <i>Unsized</i>";
  } else if (zero) {
    footer = "0";
  } else {
    footer = std::to_string(length) + " (0x" + lower_hex(static_cast<std::uint32_t>(length)) + ")";
  }
  std::vector<std::string> alignment;
  if (std::string a = min_alignment_text(types, *t); !a.empty()) alignment.push_back(std::move(a));
  alignment.push_back(packing_text(*t));

  // buildHTMLText(true): the truncated text, its lines past the fifteenth left out.
  std::string html;
  int line_count = 0;
  const auto append = [&](const std::string& s) {
    if (line_count <= kMaxLineCount) html += s;
    ++line_count;
  };
  for (const std::string& w : warnings) append("<font color=\"" + std::string(kError) + "\">" + w + "</font>" + std::string(kBr));
  for (const std::string& h : header) append(ascii(truncate_as_necessary(java_char::utf16(h))));
  const std::string kind = t->is_union ? "union " : "struct ";
  const std::u16string display = trim_middle(java_char::utf16(kind + types.display_name(id) + " "), kLineLength);
  append(std::string(kTtOpen) + friendly(display, true) + std::string(kTtClose) + std::string(kBr));
  append("<DIV STYLE='margin-left: 10px;'>Length: " + footer + std::string(kHtmlSpace) + std::string(kHtmlSpace) + "Alignment: " + std::to_string(types.alignment(id)) +
         "</DIV>");
  append("{" + std::string(kBr));
  html += "<TABLE BORDER=0 CELLSPACING=5 CELLPADDING=0>";
  const std::size_t field_length = kLineLength / 2;
  for (const Line& l : body) {
    if (l.text) {
      append(std::string(kTrOpen) + "<TD COLSPAN=3><FONT COLOR=\"" + std::string(kGray) + "\">" + std::string(kTab) + std::string(kTab) + l.padding + "</FONT>" +
             std::string(kTdClose) + std::string(kTrClose));
      continue;
    }
    const std::string type = l.type ? type_name_html(types, *l.type, true) : friendly(truncate_as_necessary(java_char::utf16(l.type_text)), true);
    const std::string field = friendly(trim_middle(java_char::utf16(l.field), field_length), true);
    const std::string comment = friendly(truncate_as_necessary(java_char::utf16(l.comment), field_length), true);
    append(std::string(kTrOpen) + std::string(kTdOpen) + std::string(kTtOpen) + std::string(kTab) + type + std::string(kTtClose) + std::string(kTdClose) +
           std::string(kTdOpen) + std::string(kHtmlSpace) + field + std::string(kTdClose) + std::string(kTdOpen) + std::string(kHtmlSpace) + comment +
           std::string(kHtmlSpace) + std::string(kTdClose) + std::string(kTrClose));
  }
  if (line_count >= kMaxLineCount) html += std::string(kTab) + "..." + std::string(kBr);
  std::string aligned;
  for (const std::string& a : alignment) aligned += std::string(kHtmlSpace) + a;
  html += "</TABLE>}" + std::string(kTtOpen) + aligned + std::string(kTtClose) + std::string(kBr);
  return "<html>" + html + "</html>";
}

TypeGraphOptions TypeGraphOptions::ghidra() {
  TypeGraphOptions o;
  o.by_category = false;
  o.arrays = false;
  o.typedefs = false;
  o.function_pointers = false;
  o.field_names = false;
  o.class_hierarchy = false;
  o.max_depth = 0;
  return o;
}

bool type_graph_offered(const DataTypeManager& types, std::int64_t id, const TypeGraphOptions& options) {
  const std::int64_t t = types.typedef_base(id);
  if (is_composite(types, t) || is_pointer(types, t)) return true;
  if (options.function_pointers && is_kind(types, t, TypeKind::FunctionDef)) return true;
  // An array of something graphed.
  if (!options.arrays || !is_kind(types, t, TypeKind::Array)) return false;
  const std::int64_t element = types.typedef_base(named_base(types, t));
  return is_composite(types, element) || (options.function_pointers && is_kind(types, element, TypeKind::FunctionDef));
}

namespace {

/// The graph as Ghidra's AttributedGraph builds it: a vertex per id, an edge per pair (another
/// between them counting up its "Weight"), edges numbered from "1".
class Builder {
 public:
  explicit Builder(std::string title) {
    g_.name = std::move(title);
    g_.type = std::string(kTypeGraphType);
  }
  [[nodiscard]] std::optional<Vertex> find(const std::string& id) const {
    const auto it = ids_.find(id);
    return it != ids_.end() ? std::optional(it->second) : std::nullopt;
  }
  Vertex add(const std::string& id, std::string name) {
    const Vertex v = g_.add_vertex(id);
    g_.vertices[v].set("Name", std::move(name));
    ids_.emplace(id, v);
    return v;
  }
  std::pair<EdgeId, bool> edge(Vertex from, Vertex to) {
    const std::uint64_t key = (std::uint64_t{from} << 32) | to;
    if (const auto it = pairs_.find(key); it != pairs_.end()) {
      graph::AttributedGraph::Item& e = g_.edges[it->second];
      const auto weight = e.get("Weight");
      e.set("Weight", std::to_string(weight ? std::stoi(std::string(*weight)) + 1 : 2));
      return {it->second, false};
    }
    const EdgeId e = g_.add_edge(from, to, std::to_string(g_.edges.size() + 1));
    pairs_.emplace(key, e);
    return {e, true};
  }
  graph::AttributedGraph::Item& vertex(Vertex v) { return g_.vertices[v]; }
  graph::AttributedGraph::Item& edge_item(EdgeId e) { return g_.edges[e]; }
  graph::AttributedGraph finish() {
    for (auto& v : g_.vertices) java_hash_order(v.attributes);
    for (auto& e : g_.edges) java_hash_order(e.attributes);
    return std::move(g_);
  }

 private:
  graph::AttributedGraph g_;
  std::unordered_map<std::string, Vertex> ids_;
  std::unordered_map<std::uint64_t, EdgeId> pairs_;
};

/// TypeGraphTask.run's recursion, a stack of frames in place of Java's calls: each composite's
/// components in order, a composite reached by an edge that's there already not walked again.
class GhidraGraph {
 public:
  GhidraGraph(const DataTypeManager& types, std::string title) : types_(types), b_(std::move(title)) {}

  graph::AttributedGraph build(std::int64_t id) {
    const std::int64_t t = types_.typedef_base(id);
    if (is_pointer(types_, t)) follow_pointer(t, std::nullopt);
    if (is_composite(types_, t)) composite(t, std::nullopt, {});
    run();
    return b_.finish();
  }

 private:
  struct Frame {
    std::int64_t type;
    Vertex vertex;
    std::size_t next = 0;
  };

  /// recurseComposite up to its loop: the vertex, the edge from `last`, and whether to walk it.
  void composite(std::int64_t type, std::optional<Vertex> last, std::string_view edge_type) {
    const std::string id = types_.name(type);
    std::optional<Vertex> v = b_.find(id);
    if (!v) {
      v = b_.add(id, id);
      b_.vertex(*v).set("Description", composite_tooltip_html(types_, type));
    }
    if (last) {
      const auto [e, added] = b_.edge(*last, *v);
      b_.edge_item(e).set("EdgeType", std::string(edge_type));
      if (!added) return;
    }
    stack_.push_back({type, *v});
  }

  /// recursePointer: through pointers and typedefs to a composite.
  void follow_pointer(std::int64_t pointer, std::optional<Vertex> last) {
    for (int guard = 0; guard < 64; ++guard) {
      std::optional<std::int64_t> to = pointee(types_, pointer);
      if (!to) return;
      const std::int64_t t = types_.typedef_base(*to);
      if (is_pointer(types_, t)) {
        pointer = t;
        continue;
      }
      if (is_composite(types_, t)) composite(t, last, "Reference");
      return;
    }
  }

  void run() {
    while (!stack_.empty()) {
      Frame& f = stack_.back();
      const DataTypeRecord* t = record(types_, f.type);
      if (t == nullptr || f.next >= t->components.size()) {
        stack_.pop_back();
        continue;
      }
      const std::int64_t member = types_.typedef_base(t->components[f.next++].type);
      const Vertex from = f.vertex;
      // `f` may move as frames are pushed.
      if (is_pointer(types_, member)) {
        follow_pointer(member, from);
      } else if (is_composite(types_, member)) {
        composite(member, from, "Composite");
      }
    }
  }

  const DataTypeManager& types_;
  Builder b_;
  std::vector<Frame> stack_;
};

/// The additions' graph: each type a vertex once, breadth first from the type, so far as the
/// depth allows.
class Graph {
 public:
  Graph(const DataTypeManager& types, const TypeGraphOptions& options, const listing::ListingModel* listing, std::string title)
      : types_(types), o_(options), listing_(listing), b_(std::move(title)) {}

  graph::AttributedGraph build(std::int64_t id) {
    std::int64_t t = types_.typedef_base(id);
    // A pointer graphs what it leads to; an array its element.
    for (int guard = 0; guard < 64; ++guard) {
      if (is_pointer(types_, t)) {
        const auto to = pointee(types_, t);
        if (!to) break;
        t = types_.typedef_base(*to);
      } else if (o_.arrays && is_kind(types_, t, TypeKind::Array)) {
        t = types_.typedef_base(record(types_, t)->target);
      } else {
        break;
      }
    }
    if (graphed(t)) {
      queue_.push_back({t, vertex_of(t), 0});
      while (!queue_.empty()) {
        const Item item = queue_.front();
        queue_.pop_front();
        expand(item);
      }
    }
    for (auto& [e, fields] : fields_) {
      if (o_.field_names && !fields.empty()) {
        std::string joined;
        for (const std::string& f : fields) joined += (joined.empty() ? "" : ", ") + f;
        b_.edge_item(e).set("Field", joined);
      }
    }
    return b_.finish();
  }

 private:
  struct Item {
    std::int64_t type;
    Vertex vertex;
    int depth;
  };

  [[nodiscard]] bool graphed(std::int64_t t) const {
    return is_composite(types_, t) || (o_.function_pointers && is_kind(types_, t, TypeKind::FunctionDef)) || (o_.typedefs && is_typedef(types_, t));
  }

  std::string key(std::int64_t t) const { return o_.by_category ? types_.path(t) : types_.name(t); }

  Vertex vertex_of(std::int64_t t) {
    const std::string id = key(t);
    if (const auto v = b_.find(id)) return *v;
    const Vertex v = b_.add(id, types_.name(t));
    graph::AttributedGraph::Item& item = b_.vertex(v);
    const DataTypeRecord* r = record(types_, t);
    if (is_composite(types_, t)) {
      item.set("VertexType", r->is_union ? "Union" : "Structure");
      item.set("Description", composite_tooltip_html(types_, t));
    } else if (is_kind(types_, t, TypeKind::FunctionDef)) {
      item.set("VertexType", "Function");
      item.set("Description", types_.prototype(*r));
    } else if (is_typedef(types_, t)) {
      item.set("VertexType", "Typedef");
      item.set("Description", "typedef " + types_.name(r->target) + " " + types_.name(t));
    }
    item.set("Path", types_.path(t));
    return v;
  }

  void edge(Vertex from, Vertex to, std::string_view type, const std::string& field) {
    const auto [e, added] = b_.edge(from, to);
    if (added) b_.edge_item(e).set("EdgeType", std::string(type));
    if (!field.empty()) fields_[e].push_back(field);
  }

  /// A vertex for a type reached from `from`, and the edge to it; walked in its turn if new.
  void reach(std::int64_t t, const Item& from, std::string_view edge_type, const std::string& field) {
    const bool known = b_.find(key(t)).has_value();
    const Vertex v = vertex_of(t);
    edge(from.vertex, v, edge_type, field);
    if (!known && (o_.max_depth <= 0 || from.depth + 1 < o_.max_depth)) queue_.push_back({t, v, from.depth + 1});
  }

  /// A member of `from` of type `m`: through typedefs, pointers and arrays to what's graphed.
  void member(std::int64_t m, const Item& from, const std::string& field, bool base_class) {
    std::string_view kind = base_class ? "Inherits" : "Composite";
    for (int guard = 0; guard < 64; ++guard) {
      if (is_typedef(types_, m)) {
        if (o_.typedefs && leads_somewhere(m)) {
          reach(m, from, kind, field);
          return;
        }
        m = types_.typedef_base(m);
        continue;
      }
      if (is_pointer(types_, m)) {
        const auto to = pointee(types_, m);
        if (!to) return;
        kind = "Reference";
        m = *to;
        continue;
      }
      if (is_kind(types_, m, TypeKind::Array)) {
        if (!o_.arrays) return;
        if (kind == "Composite") kind = "Array";
        m = record(types_, m)->target;
        continue;
      }
      if (is_composite(types_, m)) {
        reach(m, from, kind, field);
      } else if (o_.function_pointers && kind == "Reference" && is_kind(types_, m, TypeKind::FunctionDef)) {
        reach(m, from, kind, field);
      }
      return;
    }
  }

  /// Whether a typedef's base leads to anything graphed.
  [[nodiscard]] bool leads_somewhere(std::int64_t m) const {
    bool pointer = false;
    for (int guard = 0; guard < 64; ++guard) {
      m = types_.typedef_base(m);
      if (is_pointer(types_, m)) {
        const auto to = pointee(types_, m);
        if (!to) return false;
        pointer = true;
        m = *to;
      } else if (is_kind(types_, m, TypeKind::Array)) {
        if (!o_.arrays) return false;
        m = record(types_, m)->target;
      } else {
        return is_composite(types_, m) || (pointer && o_.function_pointers && is_kind(types_, m, TypeKind::FunctionDef));
      }
    }
    return false;
  }

  void expand(const Item& item) {
    const DataTypeRecord* t = record(types_, item.type);
    if (t == nullptr) return;
    if (t->kind == TypeKind::Typedef) {
      // A typedef's vertex leads to its base, through what's between.
      std::int64_t m = t->target;
      std::string_view kind = "Typedef";
      for (int guard = 0; guard < 64; ++guard) {
        m = types_.typedef_base(m);
        if (const auto to = is_pointer(types_, m) ? pointee(types_, m) : std::nullopt) {
          m = *to;
        } else if (o_.arrays && is_kind(types_, m, TypeKind::Array)) {
          m = record(types_, m)->target;
        } else {
          break;
        }
      }
      if (is_composite(types_, m) || is_kind(types_, m, TypeKind::FunctionDef)) reach(m, item, kind, {});
      return;
    }
    if (t->kind == TypeKind::FunctionDef) {
      if (t->target >= 0) member(t->target, item, "return", false);
      for (const program::TypeParameter& p : t->params) member(p.type, item, p.name.value_or("param_" + std::to_string(p.ordinal + 1)), false);
      return;
    }
    for (const program::TypeComponent& c : t->components) {
      const std::string field = c.name.value_or(t->is_union ? "field" + std::to_string(c.ordinal) : "field" + std::to_string(c.ordinal) + "_0x" + lower_hex(static_cast<std::uint32_t>(c.offset)));
      const bool base_class = o_.class_hierarchy && field.starts_with("super_");
      if (o_.class_hierarchy && (field.starts_with("_vptr") || field == "{vfptr}" || field == "vfptr")) {
        vtable(item, field);
        continue;
      }
      member(c.type, item, field, base_class);
    }
  }

  /// A class's vtable: a vertex of its own, with the address of the class namespace's vtable
  /// (vftable) label where the listing has one.
  void vtable(const Item& item, const std::string& field) {
    const std::string name = types_.name(item.type);
    const std::string id = (o_.by_category ? types_.path(item.type) : name) + "::vtable";
    std::optional<Vertex> v = b_.find(id);
    if (!v) {
      v = b_.add(id, name + "::vtable");
      b_.vertex(*v).set("VertexType", "Vtable");
      if (listing_ != nullptr) {
        for (const auto& [at, list] : listing_->symbols_by_address()) {
          for (const program::Symbol* s : list) {
            const std::string label = listing_->symbols().name(*s);
            if (label != "vtable" && label != "vftable") continue;
            const std::string full = listing_->symbols().path(*s);
            const std::string cls = std::string(program::without_conflict(name)) + "::" + label;
            if (full == cls || full.ends_with("::" + cls)) b_.vertex(*v).set("Address", program::ghidra_address_string(at));
          }
        }
      }
    }
    edge(item.vertex, *v, "Vtable", field);
  }

  const DataTypeManager& types_;
  const TypeGraphOptions& o_;
  const listing::ListingModel* listing_;
  Builder b_;
  std::deque<Item> queue_;
  std::map<EdgeId, std::vector<std::string>> fields_;
};

bool is_ghidra(const TypeGraphOptions& o) {
  return !o.by_category && !o.arrays && !o.typedefs && !o.function_pointers && !o.field_names && !o.class_hierarchy && o.max_depth <= 0;
}

}  // namespace

graph::AttributedGraph type_graph(const DataTypeManager& types, std::int64_t id, const TypeGraphOptions& options, const listing::ListingModel* listing) {
  std::string title = "Graph of Type: " + types.name(id);
  if (is_ghidra(options)) return GhidraGraph(types, std::move(title)).build(id);
  return Graph(types, options, listing, std::move(title)).build(id);
}

}  // namespace geryon::analysis
