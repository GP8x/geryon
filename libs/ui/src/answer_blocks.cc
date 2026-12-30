#include "geryon/ui/answer_blocks.hh"

#include <cstdint>

#include <QRegularExpression>
#include <QTextBlock>
#include <QTextDocument>
#include <QTextFrame>
#include <QTextList>
#include <QTextTable>

#include <algorithm>
#include <optional>

namespace geryon::ui::answer {

namespace {

/// A block's words as runs, neighbours of one style joined. A heading's weight is the
/// heading's, not a run's.
std::vector<Run> runs_of(const QTextBlock& block, bool heading) {
  std::vector<Run> out;
  for (auto it = block.begin(); !it.atEnd(); ++it) {
    const QTextFragment fragment = it.fragment();
    if (!fragment.isValid()) continue;
    const QTextCharFormat f = fragment.charFormat();
    Run run;
    run.text = fragment.text();
    run.text.replace(QChar::LineSeparator, QLatin1Char('\n'));
    run.strong = !heading && f.fontWeight() >= QFont::Bold;
    run.emphasis = f.fontItalic();
    run.struck = f.fontStrikeOut();
    run.code = f.fontFixedPitch();
    if (f.isAnchor()) run.link = f.anchorHref();
    if (!out.empty()) {
      Run& last = out.back();
      if (last.strong == run.strong && last.emphasis == run.emphasis && last.struck == run.struck && last.code == run.code && last.link == run.link) {
        last.text += run.text;
        continue;
      }
    }
    out.push_back(std::move(run));
  }
  return out;
}

bool blank(const std::vector<Run>& runs) {
  return std::ranges::all_of(runs, [](const Run& r) { return r.text.trimmed().isEmpty(); });
}

/// A call-out's tag at the start of a quote ("[!WARNING]"): its tone, the tag taken off the runs.
Tone take_tag(std::vector<Run>& runs) {
  if (runs.empty()) return Tone::None;
  static const QRegularExpression tag(QStringLiteral("^\\s*\\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\\]\\s*"), QRegularExpression::CaseInsensitiveOption);
  const QRegularExpressionMatch m = tag.match(runs.front().text);
  if (!m.hasMatch()) return Tone::None;
  const QString word = m.captured(1).toUpper();
  runs.front().text.remove(0, m.capturedLength());
  if (runs.front().text.isEmpty()) runs.erase(runs.begin());
  return word == QLatin1String("CAUTION")                                          ? Tone::Caution
         : word == QLatin1String("WARNING") || word == QLatin1String("IMPORTANT") ? Tone::Warning
                                                                                    : Tone::Note;
}

/// A paragraph of its own between two quotes with a blank line between them, which Qt's reader
/// runs together.
constexpr QChar kApart(0xE000);

QString quotes_apart(const QString& markdown) {
  static const QRegularExpression quote(QStringLiteral("^( {0,3})>")), fence(QStringLiteral("^ {0,3}(?:```|~~~)"));
  if (!markdown.contains(QLatin1Char('>'))) return markdown;
  QStringList out;
  bool fenced = false, quoted = false, blank = false;
  for (const QString& line : markdown.split(QLatin1Char('\n'))) {
    if (fence.match(line).hasMatch()) fenced = !fenced;
    if (!fenced && line.trimmed().isEmpty()) {
      blank = true;
    } else {
      const QRegularExpressionMatch m = quote.match(line);
      const bool begins = !fenced && m.hasMatch();
      if (begins && quoted && blank) out << m.captured(1) + kApart << QString();
      quoted = begins || (quoted && !blank);  // a quote's paragraph may go on without its mark
      blank = false;
    }
    out << line;
  }
  return out.join(QLatin1Char('\n'));
}

/// A cell of a number column: a count, a size, a share, a time (not an address: "00101190").
bool numeric(const std::vector<Run>& cell) {
  static const QRegularExpression number(QStringLiteral(R"(^(?!0\d)[-+~\x{2248}\x{2212}]?\d[\d,. ]*\s*(?:%|x|\x{00D7}|bytes?|bits?|[kKMGT]i?B|B|[num\x{00B5}\x{03BC}]?s|min|h)?$)"));
  QString text;
  for (const Run& r : cell) text += r.text;
  return number.match(text.trimmed()).hasMatch();
}

/// Numbers stand at the right, where the Markdown doesn't center them.
void align_numbers(Block& table) {
  for (std::size_t c = 0; c < table.aligned.size(); ++c) {
    if (table.aligned[c] != Align::Left) continue;
    bool any = false, all = true;
    for (std::size_t r = 1; r < table.cells.size() && all; ++r) {
      if (c >= table.cells[r].size() || blank(table.cells[r][c])) continue;
      all = numeric(table.cells[r][c]);
      any = true;
    }
    if (any && all) table.aligned[c] = Align::Right;
  }
}

bool ordered(QTextListFormat::Style style) { return style != QTextListFormat::ListDisc && style != QTextListFormat::ListCircle && style != QTextListFormat::ListSquare; }

}  // namespace

std::vector<Block> parse(const QString& markdown) {
  QTextDocument document;
  document.setMarkdown(quotes_apart(markdown), QTextDocument::MarkdownDialectGitHub);
  std::vector<Block> out;
  bool after_code = false;  // the last block read was a line of a code block
  bool apart = false;       // the last was the end of a quote, before another
  for (auto it = document.rootFrame()->begin(); !it.atEnd(); ++it) {
    if (QTextFrame* frame = it.currentFrame()) {
      after_code = false;
      auto* table = qobject_cast<QTextTable*>(frame);
      if (table == nullptr) continue;
      Block b;
      b.kind = Block::Kind::Table;
      for (int r = 0; r < table->rows(); ++r) {
        std::vector<std::vector<Run>> row;
        for (int c = 0; c < table->columns(); ++c) {
          const QTextTableCell cell = table->cellAt(r, c);
          std::vector<Run> runs;
          if (r == 0) {
            const Qt::Alignment set = cell.firstCursorPosition().blockFormat().alignment();
            b.aligned.push_back(set & Qt::AlignRight ? Align::Right : set & Qt::AlignHCenter ? Align::Center : Align::Left);
          }
          for (auto ci = cell.begin(); !ci.atEnd(); ++ci) {
            const QTextBlock block = ci.currentBlock();
            if (!block.isValid()) continue;
            if (!runs.empty()) runs.push_back({.text = QStringLiteral("\n")});
            for (Run& run : runs_of(block, r == 0)) runs.push_back(std::move(run));
          }
          row.push_back(std::move(runs));
        }
        b.cells.push_back(std::move(row));
      }
      align_numbers(b);
      out.push_back(std::move(b));
      continue;
    }
    const QTextBlock block = it.currentBlock();
    if (block.text() == kApart) {
      apart = true;
      continue;
    }
    const QTextBlockFormat f = block.blockFormat();
    // A fenced block comes a line at a time.
    if (f.hasProperty(QTextFormat::BlockCodeFence)) {
      const QString language = f.stringProperty(QTextFormat::BlockCodeLanguage);
      if (after_code && !out.empty() && out.back().kind == Block::Kind::Code && out.back().language == language) {
        out.back().runs.front().text += QLatin1Char('\n') + block.text();
      } else {
        Block b;
        b.kind = Block::Kind::Code;
        b.language = language;
        b.runs.push_back({.text = block.text(), .code = true});
        out.push_back(std::move(b));
      }
      after_code = true;
      continue;
    }
    after_code = false;
    if (f.hasProperty(QTextFormat::BlockTrailingHorizontalRulerWidth)) {
      out.push_back({.kind = Block::Kind::Rule});
      continue;
    }
    Block b;
    b.runs = runs_of(block, f.headingLevel() > 0);
    if (f.headingLevel() > 0) {
      b.kind = Block::Kind::Heading;
      b.level = f.headingLevel();
    } else if (QTextList* list = block.textList()) {
      b.kind = Block::Kind::Item;
      b.level = std::max(1, list->format().indent());
      if (ordered(list->format().style())) b.marker = list->itemText(block);
      // Qt's reader leaves the marker on blocks after a task list: only an item's is one.
      if (f.marker() == QTextBlockFormat::MarkerType::Checked) b.task = 1;
      if (f.marker() == QTextBlockFormat::MarkerType::Unchecked) b.task = 0;
    } else if (f.intProperty(QTextFormat::BlockQuoteLevel) > 0) {
      b.kind = Block::Kind::Quote;
      b.tone = take_tag(b.runs);
      const bool carries_on = !apart && !out.empty() && out.back().kind == Block::Kind::Quote;
      apart = false;
      b.opens = !carries_on || b.tone != Tone::None;
      if (carries_on && b.tone == Tone::None) b.tone = out.back().tone;
    }
    if (blank(b.runs)) continue;
    out.push_back(std::move(b));
  }
  return out;
}

namespace {

/// The quoted text of words in quotes ("…", “…”); none for others.
std::optional<QString> unquoted(const QString& words) {
  if (words.size() < 3) return std::nullopt;
  const QChar a = words.front(), b = words.back();
  if ((a == QLatin1Char('"') && b == QLatin1Char('"')) || (a == QChar(0x201C) && b == QChar(0x201D))) return words.mid(1, words.size() - 2);
  return std::nullopt;
}

/// "0x00101190", "00101190" and "ram:00101190" as the same address's digits.
QString digits(QString text) {
  text = text.trimmed().toLower();
  if (const qsizetype colon = text.lastIndexOf(QLatin1Char(':')); colon >= 0) text = text.mid(colon + 1);
  if (text.startsWith(QLatin1String("0x"))) text = text.mid(2);
  while (text.size() > 1 && text.front() == QLatin1Char('0')) text.remove(0, 1);
  return text;
}

void chips_in(std::vector<Run>& runs, const Resolve& resolve) {
  static const QRegularExpression quoted(QStringLiteral(R"(["\x{201C}]([^"\x{201C}\x{201D}\n]{1,200})["\x{201D}])"));
  std::vector<Run> out;
  for (Run& run : runs) {
    if (run.entity != Entity::None) {
      out.push_back(std::move(run));
      continue;
    }
    // A citation: its number, and the lines it rests on.
    if (run.link.startsWith(QLatin1String("geryon-cite:"))) {
      run.entity = Entity::Citation;
      out.push_back(std::move(run));
      continue;
    }
    // A link to an address that says it.
    if (!run.link.isEmpty()) {
      if (run.link.startsWith(QLatin1String("geryon:")) && digits(run.text) == digits(run.link.mid(7))) run.entity = Entity::Address;
      out.push_back(std::move(run));
      continue;
    }
    // Inline code: whatever it names.
    if (run.code) {
      const QString words = run.text.trimmed();
      const std::optional<QString> inside = unquoted(words);
      const Named n = resolve(inside.value_or(words), inside.has_value());
      if (n.entity != Entity::None) {
        run.entity = n.entity;
        run.link = n.target;
      }
      out.push_back(std::move(run));
      continue;
    }
    // Words: the program's strings, in quotes.
    qsizetype from = 0;
    for (auto it = quoted.globalMatch(run.text); it.hasNext();) {
      const QRegularExpressionMatch m = it.next();
      const Named n = resolve(m.captured(1), true);
      if (n.entity != Entity::String) continue;
      Run before = run, chip = run;
      before.text = run.text.mid(from, m.capturedStart() - from);
      if (!before.text.isEmpty()) out.push_back(std::move(before));
      chip.text = m.captured(0);
      chip.code = true;
      chip.entity = Entity::String;
      chip.link = n.target;
      out.push_back(std::move(chip));
      from = m.capturedEnd();
    }
    if (from == 0) {
      out.push_back(std::move(run));
    } else if (from < run.text.size()) {
      Run after = run;
      after.text = run.text.mid(from);
      out.push_back(std::move(after));
    }
  }
  runs = std::move(out);
}

}  // namespace

std::optional<std::vector<int>> lines_in(const QString& code, const QStringList& sent) {
  const auto bare = [](const QString& line) { return line.simplified(); };
  std::vector<int> out;
  int at = 0;  // where the next line is looked for
  bool any = false;
  for (const QString& line : code.split(QLatin1Char('\n'))) {
    const QString want = bare(line);
    if (want.isEmpty()) {
      out.push_back(0);
      continue;
    }
    int found = -1;
    for (int i = at; i < sent.size(); ++i) {
      if (bare(sent[i]) == want) {
        found = i;
        break;
      }
    }
    if (found < 0) return std::nullopt;
    out.push_back(found + 1);
    at = found + 1;
    any = true;
  }
  if (!any) return std::nullopt;
  return out;
}

QString with_citations(const QString& markdown, const std::map<int, QStringList>& cited) {
  static const QRegularExpression mark(QStringLiteral(R"(\[(\d{1,3})\](?!\())"));
  QString out;
  qsizetype from = 0;
  for (auto it = mark.globalMatch(markdown); it.hasNext();) {
    const QRegularExpressionMatch m = it.next();
    const auto c = cited.find(m.captured(1).toInt());
    if (c == cited.end() || c->second.isEmpty()) continue;
    out += markdown.mid(from, m.capturedStart() - from);
    out += QStringLiteral("[%1](geryon-cite:%2)").arg(m.captured(1), c->second.join(QLatin1Char(',')));
    from = m.capturedEnd();
  }
  return out + markdown.mid(from);
}

std::pair<QString, QStringList> take_follow_ups(const QString& answer) {
  static const QRegularExpression next(QStringLiteral(R"(^\s*[*_]*next[*_]*\s*:[*_]*\s*(.+?)\s*$)"), QRegularExpression::CaseInsensitiveOption);
  QStringList lines = answer.split(QLatin1Char('\n'));
  while (!lines.isEmpty() && lines.back().trimmed().isEmpty()) lines.removeLast();
  if (lines.isEmpty()) return {answer, {}};
  const QRegularExpressionMatch m = next.match(lines.back());
  if (!m.hasMatch()) return {answer, {}};
  QStringList asked;
  for (const QString& q : m.captured(1).split(QLatin1Char('|'))) {
    const QString said = q.trimmed();
    if (!said.isEmpty() && asked.size() < 3) asked << said;
  }
  lines.removeLast();
  while (!lines.isEmpty() && lines.back().trimmed().isEmpty()) lines.removeLast();
  return {lines.join(QLatin1Char('\n')), asked};
}

Start start_of(const QString& answer, int lines, int across) {
  // Its pieces: a fence whole, else a line.
  const QStringList all = answer.trimmed().split(QLatin1Char('\n'));
  Start out;
  QStringList kept;
  int used = 0;
  for (qsizetype i = 0; i < all.size();) {
    qsizetype end = i + 1;
    int takes = 0;
    if (all[i].trimmed().startsWith(QStringLiteral("```"))) {
      while (end < all.size() && !all[end].trimmed().startsWith(QStringLiteral("```"))) ++end;
      end = std::min(end + 1, all.size());
      takes = static_cast<int>(end - i) - 1;
    } else if (!all[i].trimmed().isEmpty()) {
      takes = static_cast<int>((all[i].size() + across - 1) / across);
    }
    if (used + takes > lines) {
      // Nothing yet, and it's words: as many as fit.
      if (used == 0 && end == i + 1) kept << all[i].left(static_cast<qsizetype>(lines) * across).section(QLatin1Char(' '), 0, -2) + QChar(0x2026);
      out.more = true;
      break;
    }
    used += takes;
    kept << all.mid(i, end - i);
    i = end;
  }
  // A heading with nothing of its own under it says nothing.
  if (out.more) {
    while (kept.size() > 1 && (kept.back().trimmed().isEmpty() || kept.back().startsWith(QLatin1Char('#')))) kept.removeLast();
  }
  out.markdown = kept.join(QLatin1Char('\n'));
  return out;
}

QString lines_listed(const QString& answer) {
  static const QRegularExpression told(QStringLiteral(R"(^\s*`?(?:0x)?[0-9A-Fa-f]{6,16}`?\s*:\s+\S)"));
  QStringList lines = answer.split(QLatin1Char('\n'));
  bool fenced = false;
  for (QString& line : lines) {
    if (line.trimmed().startsWith(QStringLiteral("```"))) fenced = !fenced;
    if (!fenced && told.match(line).hasMatch()) line = QStringLiteral("- ") + line.trimmed();
  }
  return lines.join(QLatin1Char('\n'));
}

QString settled_part(const QString& answer) {
  QString text = answer;
  // "Next: …", or the start of it, after a line break.
  const qsizetype line = text.lastIndexOf(QLatin1Char('\n'));
  if (line >= 0) {
    QString last = text.mid(line + 1);
    last.remove(QRegularExpression(QStringLiteral(R"([*_\s])")));
    const QString next = QStringLiteral("next:");
    if (!last.isEmpty() && (last.startsWith(next, Qt::CaseInsensitive) || next.startsWith(last, Qt::CaseInsensitive))) text.truncate(line);
  }
  // A table's head, with no whole line of dashes under it yet.
  const QStringList lines = text.split(QLatin1Char('\n'));
  qsizetype first = lines.size();
  while (first > 0 && lines[first - 1].trimmed().startsWith(QLatin1Char('|'))) --first;
  const qsizetype rows = lines.size() - first;
  static const QRegularExpression dashes(QStringLiteral(R"(^\s*\|(\s*:?-+:?\s*\|)+\s*$)"));
  const bool table = rows >= 2 && dashes.match(lines[first + 1]).hasMatch() && lines[first + 1].count(QLatin1Char('|')) >= lines[first].count(QLatin1Char('|'));
  if (rows > 0 && !table) text = lines.mid(0, first).join(QLatin1Char('\n'));
  return text;
}

std::vector<int> column_widths(const std::vector<int>& narrowest, const std::vector<int>& unwrapped, int available, int spacing) {
  const std::size_t n = std::min(narrowest.size(), unwrapped.size());
  std::vector<int> out(n);
  if (n == 0) return out;
  int least = 0, most = 0;
  for (std::size_t i = 0; i < n; ++i) {
    out[i] = std::max(narrowest[i], unwrapped[i]);
    least += narrowest[i];
    most += out[i];
  }
  const int room = std::max(0, available - spacing * static_cast<int>(n - 1));
  if (most <= room) {
    *std::ranges::max_element(out) += room - most;
    return out;
  }
  if (least >= room) return narrowest;
  const int spare = room - least;
  const std::int64_t wanted = most - least;
  int given = 0;
  std::size_t widest = 0;
  for (std::size_t i = 0; i < n; ++i) {
    if (out[i] - narrowest[i] > out[widest] - narrowest[widest]) widest = i;
  }
  for (std::size_t i = 0; i < n; ++i) {
    const int more = static_cast<int>(static_cast<std::int64_t>(out[i] - narrowest[i]) * spare / wanted);
    out[i] = narrowest[i] + more;
    given += more;
  }
  out[widest] += spare - given;  // what rounding left
  return out;
}

void find_chips(std::vector<Block>& blocks, const Resolve& resolve) {
  if (!resolve) return;
  for (Block& b : blocks) {
    if (b.kind == Block::Kind::Code) continue;
    chips_in(b.runs, resolve);
    for (auto& row : b.cells) {
      for (auto& cell : row) chips_in(cell, resolve);
    }
  }
}

QString plain(const Block& block) {
  const auto join = [](const std::vector<Run>& runs) {
    QString s;
    for (const Run& r : runs) s += r.text;
    return s;
  };
  if (block.kind != Block::Kind::Table) return join(block.runs);
  QStringList rows;
  for (const auto& row : block.cells) {
    QStringList cells;
    for (const auto& cell : row) cells << join(cell);
    rows << cells.join(QLatin1Char('\t'));
  }
  return rows.join(QLatin1Char('\n'));
}

QString first_sentence(const QString& markdown) {
  QString paragraph;
  bool fenced = false;  // in a code block: not words
  for (const QString& raw : markdown.split(QLatin1Char('\n'))) {
    const QString line = raw.trimmed();
    if (line.startsWith(QLatin1String("```"))) {
      fenced = !fenced;
      if (!paragraph.isEmpty()) break;
      continue;
    }
    if (fenced) continue;
    if (line.isEmpty()) {
      if (!paragraph.isEmpty()) break;
      continue;
    }
    if (line.startsWith(QLatin1Char('#'))) {
      if (!paragraph.isEmpty()) break;
      continue;
    }
    paragraph += (paragraph.isEmpty() ? QString() : QStringLiteral(" ")) + line;
  }
  // Its marks off: emphasis, code, links' brackets, a list's bullet.
  static const QRegularExpression bullet(QStringLiteral(R"(^(?:[-*+]|\d+\.)\s+)"));
  paragraph.remove(bullet);
  static const QRegularExpression link(QStringLiteral(R"(\[([^\]]*)\]\([^)]*\))"));
  paragraph.replace(link, QStringLiteral("\\1"));
  paragraph.remove(QStringLiteral("**")).remove(QLatin1Char('`')).remove(QStringLiteral("__"));
  paragraph = paragraph.simplified();
  // Up to its first full stop that ends a sentence.
  static const QRegularExpression stop(QStringLiteral(R"([.!?](?=\s|$))"));
  if (const QRegularExpressionMatch m = stop.match(paragraph); m.hasMatch()) paragraph = paragraph.left(m.capturedEnd());
  if (paragraph.size() > 240) paragraph = paragraph.left(239) + QChar(0x2026);
  return paragraph;
}

}  // namespace geryon::ui::answer
