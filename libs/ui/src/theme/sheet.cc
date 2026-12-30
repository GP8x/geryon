#include "theme/sheet.hh"

#include <QRegularExpression>
#include <QStringList>

#include <algorithm>
#include <map>
#include <vector>

namespace geryon::ui {

namespace {

/// `text` parted at its commas, not those inside brackets.
QStringList parts_of(QStringView text) {
  QStringList out;
  int depth = 0;
  qsizetype from = 0;
  for (qsizetype i = 0; i <= text.size(); ++i) {
    const QChar c = i < text.size() ? text[i] : QLatin1Char(',');
    if (c == QLatin1Char('(') || c == QLatin1Char('[')) ++depth;
    if (c == QLatin1Char(')') || c == QLatin1Char(']')) --depth;
    if (c != QLatin1Char(',') || (depth > 0 && i < text.size())) continue;
    if (const QString part = text.sliced(from, i - from).toString().simplified(); !part.isEmpty()) out << part;
    from = i + 1;
  }
  return out;
}

/// A selector for each of the alternatives its `:is(a, b)` names.
QStringList spelled_out(const QString& selector) {
  const qsizetype at = selector.indexOf(QLatin1String(":is("));
  const qsizetype end = at < 0 ? -1 : selector.indexOf(QLatin1Char(')'), at);
  if (end < 0) return {selector};
  QStringList out;
  for (const QString& one : parts_of(QStringView(selector).sliced(at + 4, end - at - 4))) out << spelled_out(selector.left(at) + one + selector.mid(end + 1));
  return out;
}

}  // namespace

int selector_weight(QStringView s) {
  int weight = 0;
  const auto word = [&s](qsizetype i) {
    while (i < s.size() && (s[i].isLetterOrNumber() || s[i] == QLatin1Char('-') || s[i] == QLatin1Char('_'))) ++i;
    return i;
  };
  for (qsizetype i = 0; i < s.size();) {
    if (s[i] == QLatin1Char('[')) {
      weight += 0x10;
      const qsizetype end = s.indexOf(QLatin1Char(']'), i);
      i = end < 0 ? s.size() : end + 1;
    } else if (s[i] == QLatin1Char('#')) {
      weight += 0x100;
      i = word(i + 1);
    } else if (s[i] == QLatin1Char(':')) {
      weight += 0x10;
      while (i < s.size() && (s[i] == QLatin1Char(':') || s[i] == QLatin1Char('!'))) ++i;
      i = word(i);
    } else if (const qsizetype end = word(i); end > i) {
      weight += 1;
      i = end;
    } else {
      ++i;  // what joins two parts
    }
  }
  return weight;
}

QString sheet_in_order(const QString& css) {
  static const QRegularExpression comment(QStringLiteral(R"(/\*.*?\*/)"), QRegularExpression::DotMatchesEverythingOption);
  QString text = css;
  text.remove(comment);
  struct Rule {
    int weight;
    QString selectors, body;
  };
  std::vector<Rule> rules;
  for (qsizetype from = 0;;) {
    const qsizetype open = text.indexOf(QLatin1Char('{'), from);
    const qsizetype close = open < 0 ? -1 : text.indexOf(QLatin1Char('}'), open);
    if (close < 0) break;
    const QString body = text.mid(open + 1, close - open - 1).trimmed();
    std::map<int, QStringList> by_weight;  // selectors that share a body don't share a weight
    for (const QString& written : parts_of(QStringView(text).sliced(from, open - from))) {
      for (const QString& selector : spelled_out(written)) by_weight[selector_weight(selector)] << selector;
    }
    for (const auto& [weight, selectors] : by_weight) rules.push_back({weight, selectors.join(QLatin1String(", ")), body});
    from = close + 1;
  }
  std::ranges::stable_sort(rules, {}, &Rule::weight);
  QString out;
  for (const Rule& r : rules) out += r.selectors + QLatin1String(" { ") + r.body + QLatin1String(" }\n");
  return out;
}

}  // namespace geryon::ui
