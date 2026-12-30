#include "geryon/decomp/markup.hh"

#include <algorithm>

namespace geryon::decomp {

namespace {


struct Walker {
  const Ids& ids;
  Decoder& in;
  std::vector<CLine>& lines;
  CLine* line = nullptr;
  bool started = false;
  std::uint64_t declaring = 0;  ///< the <vardecl> we're in
  int a_color = ids.attribute("color"), a_opref = ids.attribute("opref"), a_varref = ids.attribute("varref");
  int a_open = ids.attribute("open"), a_close = ids.attribute("close"), a_id = ids.attribute("id");
  int a_name = ids.attribute("name"), a_off = ids.attribute("off"), a_space = ids.attribute("space");

  void add_line(int indent) {
    lines.push_back({indent, {}});
    line = &lines.back();
  }

  Result<void> token(CToken::Kind kind) {
    CToken t;
    t.kind = kind;
    t.symbol = declaring;
    const auto number = [&]() -> std::int64_t {
      auto v = in.read_signed("");
      return v ? *v : -1;
    };
    const program::AddressSpace* space = nullptr;
    std::optional<std::uint64_t> at;
    for (int id = in.next_attribute(); id != 0; id = in.next_attribute()) {
      if (id == a_color) {
        t.color = static_cast<int>(number());
      } else if (id == a_opref) {
        t.op = static_cast<int>(number());
      } else if (id == a_varref) {
        t.varnode = static_cast<int>(number());
      } else if (id == a_open) {
        t.open = static_cast<int>(number());
      } else if (id == a_close) {
        t.close = static_cast<int>(number());
      } else if (id == a_id) {
        auto v = in.read_unsigned("");
        if (v) t.type = *v;
      } else if (id == a_name) {
        auto v = in.read_string("");
        if (v) t.type_name = std::move(*v);
      } else if (id == a_off) {
        auto v = in.read_unsigned("");
        if (v) {
          t.offset = static_cast<std::int64_t>(*v);
          at = *v;
        }
      } else if (id == a_space) {
        auto v = in.read_space("");
        if (v) space = *v;
      }
    }
    if (space != nullptr && at) t.address = program::Address{space, *at};
    auto text = in.read_string("XMLcontent");
    if (!text) return std::unexpected(text.error());
    t.text = std::move(*text);
    if (!started) {  // the first token isn't a break: a line of no indent
      add_line(0);
      started = true;
    }
    line->tokens.push_back(std::move(t));
    return {};
  }

  Result<void> group() {
    for (;;) {
      const int element = in.open();
      if (element == 0) return {};
      const auto is = [&](std::string_view name) { return element == ids.element(name); };
      Result<void> r;
      if (is("vardecl")) {
        const std::uint64_t outer = declaring;
        if (in.has("symref")) {
          auto symbol = in.read_unsigned("symref");
          if (symbol) declaring = *symbol;
        }
        r = group();
        declaring = outer;
      } else if (is("return_type") || is("statement") || is("funcproto") || is("block")) {
        r = group();
      } else if (is("break")) {
        auto indent = in.read_signed("indent");
        if (!indent) return std::unexpected(indent.error());
        add_line(static_cast<int>(*indent));
        started = true;
      } else if (is("variable")) {
        r = token(CToken::Kind::Variable);
      } else if (is("op")) {
        r = token(CToken::Kind::Op);
      } else if (is("syntax")) {
        r = token(CToken::Kind::Syntax);
      } else if (is("funcname")) {
        r = token(CToken::Kind::FunctionName);
      } else if (is("type")) {
        r = token(CToken::Kind::Type);
      } else if (is("comment")) {
        r = token(CToken::Kind::Comment);
      } else if (is("label")) {
        r = token(CToken::Kind::Label);
      } else if (is("field")) {
        r = token(CToken::Kind::Field);
      } else if (is("bitfield")) {
        r = token(CToken::Kind::BitField);
      } else if (is("value")) {
        r = token(CToken::Kind::Case);
      } else {
        return fail(Errc::Parse, "unknown element in the decompiler's C markup");
      }
      if (!r) return r;
      in.close();
    }
  }
};

// IllegalCharCppTransformer's table.
constexpr int kAfterFirst = 1, kTemplate = 2, kOperator = 4, kFirst = 8;

constexpr int legal(char c) {
  if (c >= '0' && c <= '9') return kAfterFirst | kTemplate | kOperator;
  switch (c) {
    case '_': return kAfterFirst | kTemplate | kOperator | kFirst;
    case '*': case '(': case ')': case '[': case ']': case '&': return kTemplate | kOperator;
    case ':': case ',': return kTemplate;
    case '+': case '-': case '|': case '=': case '!': case '/': case '%': case '^': return kOperator;
    case '~': return kTemplate | kOperator | kFirst;
    default: return 0;
  }
}

/// IllegalCharCppTransformer: a C++ name, with what can't be in one read as an underscore. All
/// but ASCII counts as a letter: names from a binary rarely are anything else.
std::string clean(std::string_view input) {
  std::string out(input);
  int depth = 0;
  for (std::size_t i = 0; i < input.size(); ++i) {
    const char c = input[i];
    const auto u = static_cast<unsigned char>(c);
    if (u >= 0x80 || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) continue;
    if (c == '<') {
      ++depth;
      continue;
    }
    if (c == '>') {
      depth = std::max(depth - 1, 0);
      continue;
    }
    const int val = legal(c);
    if ((val & kAfterFirst) != 0 && i > 0) continue;
    if ((val & kFirst) != 0 && i == 0) continue;
    if ((val & kTemplate) != 0 && depth > 0) continue;
    if ((val & kOperator) != 0 && i >= 8 && i <= 10 && input.starts_with("operator")) continue;
    out[i] = '_';
  }
  return out;
}

}  // namespace

Result<std::vector<JumpTable>> decode_jump_tables(const Ids& ids, const program::AddressFactory& spaces, std::string_view output) {
  std::vector<JumpTable> out;
  if (output.empty()) return out;
  Decoder in(ids, &spaces, output);
  if (auto r = in.open("doc"); !r) return std::unexpected(r.error());
  const int e_function = ids.element("function"), e_list = ids.element("jumptablelist"), e_table = ids.element("jumptable");
  const int e_dest = ids.element("dest"), e_load = ids.element("loadtable");
  for (int element = in.peek(); element != 0; element = in.peek()) {
    (void)in.open();
    if (element == e_function) {
      for (int part = in.peek(); part != 0; part = in.peek()) {
        (void)in.open();
        if (part != e_list) {
          in.close();
          continue;
        }
        for (int entry = in.peek(); entry == e_table; entry = in.peek()) {
          (void)in.open();
          if (in.peek() == 0) {  // nothing recovered
            in.close();
            continue;
          }
          JumpTable table;
          auto branch = in.read_address();
          if (!branch) return std::unexpected(branch.error());
          table.branch = *branch;
          for (int item = in.peek(); item != 0; item = in.peek()) {
            (void)in.open();
            if (item == e_dest) {
              auto to = in.read_address_attributes();
              if (!to) return std::unexpected(to.error());
              table.cases.push_back(*to);
              if (in.has("label")) {
                auto label = in.read_unsigned("label");
                if (!label) return std::unexpected(label.error());
                table.labels.push_back(static_cast<std::int32_t>(static_cast<std::uint32_t>(*label)));
              }
            } else if (item == e_load) {
              JumpTable::Load load;
              auto size = in.read_signed("size");
              auto count = in.read_signed("num");
              if (!size || !count) return std::unexpected(size ? count.error() : size.error());
              auto at = in.read_address();
              if (!at) return std::unexpected(at.error());
              load.at = *at;
              load.size = static_cast<int>(*size);
              load.count = static_cast<int>(*count);
              table.loads.push_back(load);
            }
            in.close();
          }
          out.push_back(std::move(table));
          in.close();
        }
        in.close();
      }
    }
    in.close();
  }
  return out;
}

Result<DecodedFunction> decode_function(const Ids& ids, const program::AddressFactory& spaces, std::string_view output, bool lines) {
  DecodedFunction out;
  if (lines) out.lines.reserve(256);
  if (output.empty()) return out;
  Decoder in(ids, &spaces, output);
  if (auto r = in.open("doc"); !r) return std::unexpected(r.error());
  // The high function, with its tree if it was asked for, then the same element holding the tokens.
  bool high_seen = false;
  const int e_function = ids.element("function"), e_ast = ids.element("ast"), e_highlist = ids.element("highlist");
  const int e_localdb = ids.element("localdb"), e_prototype = ids.element("prototype");
  for (;;) {
    const int element = in.peek();
    if (element == 0) break;
    (void)in.open();
    if (element == e_function && high_seen) {
      if (lines) {
        Walker walker{ids, in, out.lines};
        if (auto r = walker.group(); !r) return std::unexpected(r.error());
      }
    } else if (element == e_function) {
      high_seen = true;
      for (int part = in.peek(); part != 0; part = in.peek()) {
        if (part == e_ast || part == e_highlist) {
          if (!out.tree) out.tree.emplace();
          if (auto r = decode_tree(ids, spaces, in, *out.tree); !r) return std::unexpected(r.error());
        } else if (part == e_localdb) {
          if (auto r = decode_locals(ids, spaces, in, out.locals); !r) return std::unexpected(r.error());
        } else if (part == e_prototype) {
          if (auto r = decode_prototype(ids, spaces, in, out.locals); !r) return std::unexpected(r.error());
        } else {
          (void)in.open();
          in.close();
        }
      }
    }
    in.close();
  }
  return out;
}

std::string c_name(std::string_view name) { return clean(name); }

std::string c_text(const std::vector<CLine>& lines) {
  std::string out;
  for (const CLine& line : lines) {
    out.append(static_cast<std::size_t>(line.indent), ' ');
    for (const CToken& t : line.tokens) {
      const bool name = t.kind == CToken::Kind::FunctionName || t.kind == CToken::Kind::Variable || t.kind == CToken::Kind::Type || t.kind == CToken::Kind::Field || t.kind == CToken::Kind::Label;
      if (name && t.color != syntax::kConstant) {
        out += clean(t.text);
      } else {
        out += t.text;
      }
    }
    out += '\n';
  }
  return out;
}

}  // namespace geryon::decomp
