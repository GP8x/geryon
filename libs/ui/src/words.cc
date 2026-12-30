#include "geryon/ui/words.hh"

#include <QFontMetricsF>
#include <QLocale>
#include <QObject>
#include <QStringList>

#include <algorithm>
#include <cmath>

#include "geryon/ui/messages.hh"
#include "geryon/ui_core/plurals.hh"
#include "refusal.hh"

namespace geryon::ui {

namespace {

/// `why` without its full stop.
QString unstopped(QString why) {
  why = why.trimmed();
  if (why.endsWith(QLatin1Char('.')) && !why.endsWith(QLatin1String(".."))) why.chop(1);
  return why;
}

/// `why` to follow a colon: a capital that only began its sentence goes ("That name is taken"), a
/// name's stays ("Ghidra has it open").
QString continued(const QString& why) {
  static const QStringList starts = {QStringLiteral("A"),    QStringLiteral("An"),   QStringLiteral("The"),   QStringLiteral("It"),    QStringLiteral("Its"),
                                     QStringLiteral("It's"), QStringLiteral("That"), QStringLiteral("There"), QStringLiteral("This"),  QStringLiteral("These"),
                                     QStringLiteral("You"),  QStringLiteral("Your"), QStringLiteral("No"),    QStringLiteral("Not"),   QStringLiteral("Nothing"),
                                     QStringLiteral("Too"),  QStringLiteral("Only"), QStringLiteral("Another")};
  const qsizetype space = why.indexOf(QLatin1Char(' '));
  if (space < 0 || !starts.contains(why.left(space))) return why;
  return why.at(0).toLower() + why.mid(1);
}

}  // namespace

QString number_text(std::int64_t n) { return QLocale().toString(static_cast<qlonglong>(n)); }

QString count_text(std::int64_t n, const char* noun) {
  const std::string counted = std::string("%n ") + noun;
  const std::string said = english_plurals(counted, n == 1 || n == -1 ? 1 : 2).value_or(counted);
  return number_text(n) + QString::fromStdString(said.substr(2));
}

QString size_text(std::int64_t bytes) {
  if (bytes < 1000) return count_text(bytes, "byte(s)");
  return QLocale().formattedDataSize(bytes, 1, QLocale::DataSizeTraditionalFormat);
}

QString percent_text(double fraction) {
  // A hair over, for a share that a double can't hold (0.29 × 100 is 28.999…).
  return QStringLiteral("%1%").arg(static_cast<int>(std::floor(std::clamp(fraction, 0.0, 1.0) * 100 + 1e-9)));
}

int words_width(const QString& text, const QFont& font) { return static_cast<int>(std::ceil(QFontMetricsF(font).horizontalAdvance(text))) + 1; }

QString date_text(const QDateTime& when) { return when.isValid() ? QLocale().toString(when.toLocalTime(), QLocale::ShortFormat) : QString(); }

QString date_text(const std::string& stored) {
  const QString text = QString::fromStdString(stored);
  const QDateTime when = QDateTime::fromString(text, Qt::ISODateWithMs);
  return when.isValid() ? date_text(when) : text;
}

QString day_text(const QDate& day) { return day.isValid() ? QLocale().toString(day, QLocale::ShortFormat) : QString(); }

QString ago_text(std::int64_t seconds) {
  if (seconds < 60) return QObject::tr("just now");
  if (seconds < 3600) return QObject::tr("%1 min ago").arg(seconds / 60);
  return QObject::tr("%1 h ago").arg(seconds / 3600);
}

QString ago_text(const QDateTime& when) {
  if (!when.isValid()) return {};
  const qint64 s = when.secsTo(QDateTime::currentDateTime());
  if (s < 86400) return ago_text(static_cast<std::int64_t>(s));
  if (s >= 7 * 86400) return day_text(when.toLocalTime().date());
  return s < 2 * 86400 ? QObject::tr("yesterday") : QObject::tr("%1 days ago").arg(s / 86400);
}

QString reason_text(const Error& error) {
  const QString why = plain_cause(error);
  return unstopped(why.isEmpty() ? refusal_text(error) : why);
}

QString reason_text(const QString& raw) {
  const QString why = plain_cause(raw);
  return unstopped(why.isEmpty() ? raw : why);
}

QString refusal_text(const QString& what, const Error& error) {
  const QString why = continued(reason_text(error));
  return why.isEmpty() ? QObject::tr("Couldn't %1").arg(what) : QObject::tr("Couldn't %1: %2").arg(what, why);
}

QString refusal_text(const QString& what, const QString& why) {
  const QString reason = continued(reason_text(why));
  return reason.isEmpty() ? QObject::tr("Couldn't %1").arg(what) : QObject::tr("Couldn't %1: %2").arg(what, reason);
}

}  // namespace geryon::ui
