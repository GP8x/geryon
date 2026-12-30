#include "geryon/ai/template.hh"

#include <algorithm>
#include <cstddef>
#include <format>
#include <set>

namespace geryon::ai {

namespace {

using Node = Template::Node;
using Kind = Template::Node::Kind;

bool blank(std::string_view s) {
  return std::ranges::all_of(s, [](char c) { return c == ' ' || c == '\t' || c == '\r'; });
}

std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\n' || s.front() == '\r')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\n' || s.back() == '\r')) s.remove_suffix(1);
  return s;
}

int lines_in(std::string_view s) { return static_cast<int>(std::ranges::count(s, '\n')); }

/// A role's line, `[[system]]` and the like: the role, or nothing.
std::string_view role_of(std::string_view line) {
  if (line.ends_with('\r')) line.remove_suffix(1);
  for (const std::string_view role : {"system", "user", "assistant"}) {
    if (line.size() == role.size() + 4 && line.starts_with("[[") && line.ends_with("]]") && line.substr(2, role.size()) == role) return role;
  }
  return {};
}

struct Open {
  std::vector<Node>* into;
  std::string name;
  int line;
};

// A section being shown: its value, and where it is in a list, if it's one of a list's items.
struct Frame {
  const nlohmann::json* value;
  std::size_t index = 0;
  std::size_t count = 0;  ///< 0: not a list's item
};

// What's been rendered: a message's worth for each role line the template has.
struct Segment {
  std::string role;
  std::string text;
  bool marked = false;  ///< begun by a role line, not the start
};
using Segments = std::vector<Segment>;

constexpr int kMaxDepth = 16;

class Renderer {
 public:
  Renderer(const std::string& name, const Template::Partials& partials) : name_(name), partials_(partials) {}

  Result<void> nodes(const std::vector<Node>& list, std::vector<Frame>& frames, Segments& out, int depth) {
    for (const Node& n : list) {
      if (auto r = node(n, frames, out, depth); !r) return r;
    }
    return {};
  }

 private:
  Result<void> node(const Node& n, std::vector<Frame>& frames, Segments& out, int depth) {
    switch (n.kind) {
      case Kind::Text:
        out.back().text += n.text;
        return {};
      case Kind::Role:
        out.push_back({n.text, {}, true});
        return {};
      case Kind::Value:
        out.back().text += text_of(lookup(n.text, frames));
        return {};
      case Kind::Section: {
        const nlohmann::json v = lookup(n.text, frames);
        if (!truthy(v)) return {};
        if (v.is_array()) {
          for (std::size_t i = 0; i < v.size(); ++i) {
            frames.push_back({&v[i], i, v.size()});
            auto r = nodes(n.children, frames, out, depth);
            frames.pop_back();
            if (!r) return r;
          }
          return {};
        }
        frames.push_back({&v});
        auto r = nodes(n.children, frames, out, depth);
        frames.pop_back();
        return r;
      }
      case Kind::Inverted:
        if (truthy(lookup(n.text, frames))) return {};
        return nodes(n.children, frames, out, depth);
      case Kind::Partial: {
        if (depth >= kMaxDepth) return fail(Errc::InvalidArgument, std::format("{}: partials more than {} deep, at {{{{> {}}}}} on line {}", name_, kMaxDepth, n.text, n.line));
        const Template* other = partials_ ? partials_(n.text) : nullptr;
        if (other == nullptr) return fail(Errc::NotFound, std::format("{}: there's no template {} for the partial on line {}", name_, n.text, n.line));
        Segments inner{{out.back().role, {}, false}};
        Renderer within(other->name(), partials_);
        if (auto r = within.nodes(other->nodes(), frames, inner, depth + 1); !r) return r;
        for (std::size_t i = 0; i < inner.size(); ++i) {
          if (i > 0) out.push_back({inner[i].role, {}, true});
          out.back().text += indented(inner[i].text, n.indent);
        }
        return {};
      }
    }
    return {};
  }

  static std::string indented(const std::string& text, const std::string& indent) {
    if (indent.empty()) return text;
    std::string out;
    bool at_start = true;
    for (const char c : text) {
      if (at_start) out += indent;
      out += c;
      at_start = c == '\n';
    }
    return out;
  }

  static nlohmann::json lookup(std::string_view name, const std::vector<Frame>& frames) {
    if (frames.empty()) return nullptr;
    if (name == ".") return *frames.back().value;
    if (name.starts_with('@')) {
      for (auto it = frames.rbegin(); it != frames.rend(); ++it) {
        if (it->count == 0) continue;
        if (name == "@index") return it->index;
        if (name == "@first") return it->index == 0;
        if (name == "@last") return it->index + 1 == it->count;
        return nullptr;
      }
      return nullptr;
    }
    const std::size_t dot = name.find('.');
    const std::string first(name.substr(0, dot));
    const nlohmann::json* found = nullptr;
    for (auto it = frames.rbegin(); it != frames.rend() && found == nullptr; ++it) {
      if (it->value->is_object()) {
        const auto at = it->value->find(first);
        if (at != it->value->end()) found = &*at;
      }
    }
    if (found == nullptr) return nullptr;
    std::string_view rest = dot == std::string_view::npos ? std::string_view() : name.substr(dot + 1);
    while (!rest.empty()) {
      const std::size_t next = rest.find('.');
      const std::string part(rest.substr(0, next));
      rest = next == std::string_view::npos ? std::string_view() : rest.substr(next + 1);
      if (found->is_object()) {
        const auto at = found->find(part);
        if (at == found->end()) return nullptr;
        found = &*at;
      } else if (found->is_array() && !part.empty() && part.size() < 10 && std::ranges::all_of(part, [](char c) { return c >= '0' && c <= '9'; })) {
        const std::size_t i = std::stoul(part);
        if (i >= found->size()) return nullptr;
        found = &(*found)[i];
      } else {
        return nullptr;
      }
    }
    return *found;
  }

  static bool truthy(const nlohmann::json& v) {
    if (v.is_null()) return false;
    if (v.is_boolean()) return v.get<bool>();
    if (v.is_string()) return !v.get_ref<const std::string&>().empty();
    if (v.is_array()) return !v.empty();
    return true;
  }

  static std::string text_of(const nlohmann::json& v) {
    if (v.is_null()) return {};
    if (v.is_string()) return v.get<std::string>();
    if (v.is_boolean()) return v.get<bool>() ? "true" : "false";
    return v.dump();
  }

  const std::string& name_;
  const Template::Partials& partials_;
};

void collect(const std::vector<Node>& list, std::vector<std::string>& out, std::set<std::string>& seen) {
  for (const Node& n : list) {
    if (n.kind == Kind::Text || n.kind == Kind::Role) continue;
    const std::string key = n.kind == Kind::Partial ? ">" + n.text : n.text;
    if (seen.insert(key).second) out.push_back(key);
    collect(n.children, out, seen);
  }
}

/// A message's text without the blank lines at its ends (a message may start indented).
std::string trimmed_lines(const std::string& text) {
  std::size_t first = 0;
  while (first < text.size()) {
    const std::size_t eol = text.find('\n', first);
    const std::size_t end = eol == std::string::npos ? text.size() : eol;
    if (!blank(std::string_view(text).substr(first, end - first))) break;
    if (eol == std::string::npos) return {};
    first = eol + 1;
  }
  std::size_t last = text.size();
  while (last > first && (text[last - 1] == '\n' || text[last - 1] == '\r' || text[last - 1] == ' ' || text[last - 1] == '\t')) --last;
  return text.substr(first, last - first);
}

}  // namespace

Result<Template> Template::parse(std::string_view text, std::string name) {
  Template t;
  t.name_ = std::move(name);
  const std::string& label = t.name_.empty() ? std::string("template") : t.name_;
  std::vector<Open> open;
  std::vector<Node>* into = &t.nodes_;
  std::size_t pos = 0;
  int line = 1;
  // Literal text, with any role line in it (a whole line of the template's own) made a node.
  const auto add_text = [&](std::size_t from, std::size_t to) {
    std::size_t at = from;
    int at_line = line;
    while (at < to) {
      std::size_t eol = text.find('\n', at);
      const bool whole = at == 0 || text[at - 1] == '\n';
      const std::size_t line_end = eol == std::string_view::npos ? text.size() : eol;
      const bool ends = (eol != std::string_view::npos && eol < to) || (eol == std::string_view::npos && to == text.size());
      const std::string_view role = whole && ends ? role_of(text.substr(at, line_end - at)) : std::string_view();
      const std::size_t next = eol == std::string_view::npos || eol >= to ? to : eol + 1;
      if (!role.empty()) {
        into->push_back({Kind::Role, std::string(role), {}, at_line, {}});
      } else if (!into->empty() && into->back().kind == Kind::Text) {
        into->back().text += text.substr(at, next - at);
      } else {
        into->push_back({Kind::Text, std::string(text.substr(at, next - at)), {}, at_line, {}});
      }
      at_line += eol != std::string_view::npos && eol < to ? 1 : 0;
      at = next;
    }
  };
  while (pos < text.size()) {
    const std::size_t start = text.find("{{", pos);
    if (start == std::string_view::npos) {
      add_text(pos, text.size());
      break;
    }
    const int tag_line = line + lines_in(text.substr(pos, start - pos));
    std::size_t end = 0;
    char type = 0;
    std::string_view content;
    if (start + 2 < text.size() && text[start + 2] == '{') {
      const std::size_t close = text.find("}}}", start + 3);
      if (close == std::string_view::npos) return fail(Errc::Parse, std::format("{}: line {}: a {{{{{{ that isn't closed", label, tag_line));
      content = text.substr(start + 3, close - start - 3);
      end = close + 3;
      type = '&';
    } else {
      const std::size_t close = text.find("}}", start + 2);
      if (close == std::string_view::npos) return fail(Errc::Parse, std::format("{}: line {}: a {{{{ that isn't closed", label, tag_line));
      content = text.substr(start + 2, close - start - 2);
      end = close + 2;
      const std::string_view stripped = trim(content);
      if (!stripped.empty() && std::string_view("#^/!>&=").find(stripped.front()) != std::string_view::npos) {
        type = stripped.front();
        content = stripped.substr(1);
      }
    }
    if (type == '=') return fail(Errc::Unsupported, std::format("{}: line {}: changing the delimiters isn't supported", label, tag_line));
    const std::string tag_name(trim(content));
    if (tag_name.empty() && type != '!') return fail(Errc::Parse, std::format("{}: line {}: an empty tag", label, tag_line));

    // A section's tag, a comment or a partial alone on its line takes the line with it.
    std::size_t resume = end;
    std::string indent;
    std::size_t keep_until = start;
    if (type == '#' || type == '^' || type == '/' || type == '!' || type == '>') {
      const std::size_t before_nl = start == 0 ? std::string_view::npos : text.rfind('\n', start - 1);
      const std::size_t line_start = before_nl == std::string_view::npos ? 0 : before_nl + 1;
      const std::size_t line_end = text.find('\n', end);
      const std::string_view before = text.substr(line_start, start - line_start);
      const std::string_view after = text.substr(end, (line_end == std::string_view::npos ? text.size() : line_end) - end);
      // Only where nothing of this line has been taken already (an earlier tag on it).
      if (line_start >= pos && blank(before) && blank(after)) {
        keep_until = line_start;
        indent = std::string(before);
        resume = line_end == std::string_view::npos ? text.size() : line_end + 1;
      }
    }
    add_text(pos, keep_until);
    line = tag_line + lines_in(text.substr(start, resume - start));
    pos = resume;

    switch (type) {
      case '!':
        break;
      case '#':
      case '^':
        into->push_back({type == '#' ? Kind::Section : Kind::Inverted, tag_name, {}, tag_line, {}});
        open.push_back({into, tag_name, tag_line});
        into = &into->back().children;
        break;
      case '/':
        if (open.empty()) return fail(Errc::Parse, std::format("{}: line {}: {{{{/{}}}}} closes no section", label, tag_line, tag_name));
        if (open.back().name != tag_name) {
          return fail(Errc::Parse, std::format("{}: line {}: {{{{/{}}}}} closes the section {} opened on line {}", label, tag_line, tag_name, open.back().name, open.back().line));
        }
        into = open.back().into;
        open.pop_back();
        break;
      case '>':
        into->push_back({Kind::Partial, tag_name, indent, tag_line, {}});
        break;
      default:
        into->push_back({Kind::Value, tag_name, {}, tag_line, {}});
        break;
    }
  }
  if (!open.empty()) return fail(Errc::Parse, std::format("{}: line {}: the section {} isn't closed", label, open.back().line, open.back().name));
  return t;
}

namespace {

Result<Segments> render_segments(const Template& t, const nlohmann::json& context, const Template::Partials& partials) {
  Segments out{{"system", {}, false}};
  std::vector<Frame> frames{{&context}};
  const std::string label = t.name().empty() ? std::string("template") : t.name();
  Renderer r(label, partials);
  if (auto done = r.nodes(t.nodes(), frames, out, 0); !done) return std::unexpected(done.error());
  return out;
}

}  // namespace

Result<std::string> Template::render(const nlohmann::json& context, const Partials& partials) const {
  auto segments = render_segments(*this, context, partials);
  if (!segments) return std::unexpected(segments.error());
  std::string out;
  for (const Segment& s : *segments) {
    if (s.marked) out += "[[" + s.role + "]]\n";
    out += s.text;
  }
  return out;
}

Result<nlohmann::json> Template::render_messages(const nlohmann::json& context, const Partials& partials) const {
  auto segments = render_segments(*this, context, partials);
  if (!segments) return std::unexpected(segments.error());
  nlohmann::json out = nlohmann::json::array();
  for (const Segment& s : *segments) {
    std::string body = trimmed_lines(s.text);
    if (!body.empty()) out.push_back({{"role", s.role}, {"content", std::move(body)}});
  }
  if (out.empty()) return fail(Errc::InvalidArgument, std::format("{}: the prompt says nothing", name_.empty() ? std::string("template") : name_));
  return out;
}

std::vector<std::string> Template::names() const {
  std::vector<std::string> out;
  std::set<std::string> seen;
  collect(nodes_, out, seen);
  return out;
}

}  // namespace geryon::ai
