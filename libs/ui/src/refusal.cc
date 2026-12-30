#include "refusal.hh"

#include <QLocale>
#include <QObject>
#include <QRegularExpression>
#include <QStringList>

#include "geryon/compat/compat.hh"

namespace geryon::ui {

namespace {

/// SymbolUtilities.MAX_SYMBOL_NAME_LENGTH, which Editor::check_name holds names to.
constexpr qsizetype kMaxNameLength = 2000;

/// A character as a refusal names it: itself in bold, or its code where it can't be seen.
QString shown_char(QChar c) {
  if (c == QLatin1Char(' ')) return QObject::tr("spaces");
  if (!c.isPrint()) return QStringLiteral("U+%1").arg(static_cast<uint>(c.unicode()), 4, 16, QLatin1Char('0')).toUpper();
  return QStringLiteral("<b>%1</b>").arg(QString(c).toHtmlEscaped());
}

QString unknown_type(const QString& name) { return QObject::tr("“%1” isn't a type this program knows").arg(name); }

}  // namespace

QString refusal_text(const Error& error) {
  QString text = QString::fromStdString(error.message).trimmed();
  // Which of a change set's items it was, and the operation, twice over.
  static const QRegularExpression item(QStringLiteral(R"(^item \S+ \([a-z0-9_]+\): (?:[a-z0-9_]+: )?)"));
  text.remove(item);
  static const QRegularExpression thrown(QStringLiteral(R"(^java\.[\w.]+: )"));
  text.remove(thrown);
  // The library's words are Ghidra's own, which name what's wrong after a colon or not at all.
  static const QRegularExpression type(QStringLiteral(R"(^(?:Can't resolve (?:datatype|return type): |no (?:data )?type (?:called )?)(?!\d+$)(.+)$)"));
  if (const QRegularExpressionMatch m = type.match(text); m.hasMatch()) return unknown_type(m.captured(1));
  static const QRegularExpression unrecognized(QStringLiteral(R"re(^Unrecognized data type of "(.+)"(?: entered\.)?$)re"));
  if (const QRegularExpressionMatch m = unrecognized.match(text); m.hasMatch()) return unknown_type(m.captured(1));
  static const QRegularExpression memory(QStringLiteral(R"(^Insufficent memory at address (\S+) \(length: (\d+) bytes?\))"));
  if (const QRegularExpressionMatch m = memory.match(text); m.hasMatch()) {
    return QObject::tr("%1 bytes don't fit at %2").arg(QLocale().toString(m.captured(2).toLongLong()), m.captured(1));
  }
  static const QRegularExpression letters(QStringLiteral(R"(^Symbol name contains invalid characters: (.+)$)"));
  if (const QRegularExpressionMatch m = letters.match(text); m.hasMatch()) return QObject::tr("“%1” has characters that a name can't").arg(m.captured(1));
  static const QRegularExpression none(QStringLiteral(R"(^no (.+)$)"));
  if (const QRegularExpressionMatch m = none.match(text); m.hasMatch()) return QObject::tr("There's no %1").arg(m.captured(1));
  // A sentence's capital, unless it starts with a name.
  static const QRegularExpression words(QStringLiteral(R"(^(?:an?|the|that|there|only|not|another|one|index|length|body|byte|file bytes|invalid|unsupported|expanding|deleting|new entry)\b)"));
  if (words.match(text).hasMatch()) text[0] = text[0].toUpper();
  if (text.endsWith(QLatin1Char('.')) && text.count(QLatin1Char('.')) == 1) text.chop(1);
  return text;
}

QString refusal_text(const Result<void>& result) { return result ? QString() : refusal_text(result.error()); }

QString type_refusal(const QString& text, const Error& error) { return error.code == Errc::NotFound ? unknown_type(text) : refusal_text(error); }

QString no_such_place(const QString& text) {
  return text.isEmpty() ? QObject::tr("Type an address or a label") : QObject::tr("There's no address or label “%1”").arg(text);
}

QString name_problem(const compat::Profile& profile, const QString& name) {
  if (name.isEmpty()) return QObject::tr("A name can't be empty");
  if (name.size() > kMaxNameLength) return QObject::tr("A name can't be longer than %1 characters").arg(kMaxNameLength);
  for (const QChar c : name) {
    if (!c.isSurrogate() && profile.invalid_symbol_code_point(c.unicode())) return QObject::tr("A name can't contain %1").arg(shown_char(c));
  }
  return {};
}

QString identifier_problem(const QString& name) {
  if (name.isEmpty()) return QObject::tr("A name can't be empty");
  if (name.front().isDigit()) return QObject::tr("A name can't start with a digit");
  for (const QChar c : name) {
    if (!c.isLetterOrNumber() && c != QLatin1Char('_')) return QObject::tr("A name in C can't contain %1").arg(shown_char(c));
  }
  if (name.size() > kMaxNameLength) return QObject::tr("A name can't be longer than %1 characters").arg(kMaxNameLength);
  return {};
}

}  // namespace geryon::ui
