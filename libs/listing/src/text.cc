#include "geryon/listing/text.hh"

#include <algorithm>
#include <cmath>
#include <map>

namespace geryon::listing {

namespace {

/// A field placed in character cells: its column, its width and its lines.
struct Placed {
  int col = 0, width = 0, top = 0;
  std::vector<TextLine> lines;
};

int width_of(const TextLine& line) {
  int w = 0;
  for (const TextPiece& p : line) w += text_width(p.text);
  return w;
}

TextLine line_of(const Element& e) {
  TextLine line;
  for (const Run& r : e.runs) {
    if (r.symbol || r.text.empty()) continue;
    line.push_back({r.text, r.style, r.link});
  }
  return line;
}

/// The first `n` characters of UTF-8 text.
std::string first_chars(const std::string& s, int n) {
  std::size_t i = 0;
  for (int k = 0; i < s.size(); ++i) {
    if ((static_cast<unsigned char>(s[i]) & 0xc0) == 0x80) continue;
    if (k++ == n) break;
  }
  return s.substr(0, i);
}

/// A plate's row: "* text *" to the field's width, the text elided or padded (centered for a
/// default plate), as the window draws it.
TextLine plate_row(const Element& e, int width) {
  const int n = std::max(4, width);
  std::string text = e.text();
  const int room = n - 4;
  if (text_width(text) > room) text = first_chars(text, std::max(0, room - 1)) + "…";
  const int pad = std::max(0, room - text_width(text));
  const int before = e.role == Element::Role::PlateRowCentered ? pad / 2 : 0;
  const Style style = e.runs.empty() ? Style::CommentPlate : e.runs.front().style;
  return {{"* " + std::string(static_cast<std::size_t>(before), ' ') + text + std::string(static_cast<std::size_t>(pad - before), ' ') + " *", style, {}}};
}

}  // namespace

int text_width(std::string_view utf8) {
  int n = 0;
  for (const char c : utf8) n += (static_cast<unsigned char>(c) & 0xc0) != 0x80 ? 1 : 0;
  return n;
}

std::string line_string(const TextLine& line) {
  std::string out;
  for (const TextPiece& p : line) out += p.text;
  return out;
}

std::vector<TextLine> text_lines(const Layout& layout) {
  // RowPainter::place in character cells.
  std::vector<Placed> placed;
  std::map<int, int> row_lines, row_shift;
  for (const Field& f : layout.fields) {
    Placed p;
    int& shift = row_shift[f.row];
    p.col = static_cast<int>(std::lround(f.x / kGhidraCharWidth)) + shift;
    p.width = std::max(0, static_cast<int>(std::lround(f.width / kGhidraCharWidth)));
    if (f.widget != Field::Widget::None) {
      // A control, which isn't text; a nested component's indent shifts the rest of its row.
      const int indent = f.widget == Field::Widget::OpenClose || f.widget == Field::Widget::Indent ? static_cast<int>(std::lround(f.indent * 1.2)) : 0;
      p.width += indent;
      shift += indent;
      p.lines.emplace_back();
    } else if (f.flow == Field::Flow::Single) {
      TextLine line;
      for (const Element& e : f.elements) {
        for (TextPiece& piece : line_of(e)) line.push_back(std::move(piece));
      }
      p.lines.push_back(std::move(line));
    } else if (f.flow == Field::Flow::Packed) {
      // As many elements a line as fit (at least one).
      TextLine line;
      int w = 0;
      for (const Element& e : f.elements) {
        TextLine more = line_of(e);
        const int ew = width_of(more);
        if (!line.empty() && w + ew > p.width) {
          p.lines.push_back(std::move(line));
          line = {};
          w = 0;
        }
        for (TextPiece& piece : more) line.push_back(std::move(piece));
        w += ew;
      }
      if (!line.empty()) p.lines.push_back(std::move(line));
    } else {
      for (const Element& e : f.elements) {
        switch (e.role) {
          case Element::Role::PlateBorder: p.lines.push_back({{std::string(static_cast<std::size_t>(p.width), '*'), Style::CommentPlate, {}}}); break;
          case Element::Role::PlateRow:
          case Element::Role::PlateRowCentered: p.lines.push_back(plate_row(e, p.width)); break;
          case Element::Role::Text: p.lines.push_back(line_of(e)); break;
        }
      }
    }
    if (f.max_lines > 0 && static_cast<int>(p.lines.size()) > f.max_lines) p.lines.resize(static_cast<std::size_t>(f.max_lines));
    if (p.lines.empty()) p.lines.emplace_back();
    // An address is right-justified, keeping a character's room from the next field.
    if (f.name == "Address" && p.lines.size() == 1) {
      const int w = width_of(p.lines.front());
      if (w <= p.width) p.col += std::max(0, p.width - w - 1);
    }
    int& rl = row_lines[f.row];
    rl = std::max(rl, static_cast<int>(p.lines.size()));
    p.top = f.row;  // the row for now; its first line below
    placed.push_back(std::move(p));
  }
  std::map<int, int> row_top;
  int total = 0;
  for (const auto& [row, lines] : row_lines) {
    row_top[row] = total;
    total += lines;
  }
  for (Placed& p : placed) p.top = row_top[p.top];
  // Each line: its fields' text at their columns, in column order.
  std::vector<TextLine> out(static_cast<std::size_t>(total));
  for (int n = 0; n < total; ++n) {
    std::vector<const Placed*> here;
    for (const Placed& p : placed) {
      if (n >= p.top && n < p.top + static_cast<int>(p.lines.size())) here.push_back(&p);
    }
    std::ranges::stable_sort(here, {}, [](const Placed* p) { return p->col; });
    TextLine& line = out[static_cast<std::size_t>(n)];
    int len = 0;
    for (const Placed* p : here) {
      const TextLine& part = p->lines[static_cast<std::size_t>(n - p->top)];
      const int w = width_of(part);
      if (w == 0) continue;
      if (len < p->col) {
        line.push_back({std::string(static_cast<std::size_t>(p->col - len), ' '), Style::Default, {}});
        len = p->col;
      } else if (len > 0) {
        line.push_back({" ", Style::Default, {}});
        ++len;
      }
      line.insert(line.end(), part.begin(), part.end());
      len += w;
    }
    // No trailing spaces.
    while (!line.empty()) {
      std::string& last = line.back().text;
      while (!last.empty() && last.back() == ' ') last.pop_back();
      if (!last.empty()) break;
      line.pop_back();
    }
  }
  return out;
}

}  // namespace geryon::listing
