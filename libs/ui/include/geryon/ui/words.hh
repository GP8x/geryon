// How the window writes a number, a size, a time and a refusal: one function for each, so that one
// thing reads the same wherever it's said.
#pragma once

#include <QDate>
#include <QDateTime>
#include <QFont>
#include <QString>

#include <cstdint>
#include <string>

#include "geryon/base/error.hh"

namespace geryon::ui {

/// "1,234".
[[nodiscard]] QString number_text(std::int64_t n);
/// A count and its noun, whose plural is marked as in tr("%n …"): count_text(n, "match(es)") says
/// "1 match" or "1,234 matches". In a longer sentence, tr("%n match(es) in %1", nullptr, n) does.
[[nodiscard]] QString count_text(std::int64_t n, const char* noun);
/// A size in bytes: "1 byte", "614 bytes", "11.4 MB".
[[nodiscard]] QString size_text(std::int64_t bytes);
/// How much of something is done, from 0 to 1: "12%". Cut, not rounded, so 100% means all of it.
[[nodiscard]] QString percent_text(double fraction);

/// The room `text` takes in `font`, rounded up: a size counted from it holds the words whole where
/// they're drawn elided to it.
[[nodiscard]] int words_width(const QString& text, const QFont& font);

/// A day and time, short, in local time: "12/21/26, 8:23 PM". Empty for none.
[[nodiscard]] QString date_text(const QDateTime& when);
/// The same for a time as it's stored (ISO 8601); as it is where it isn't one.
[[nodiscard]] QString date_text(const std::string& stored);
/// A day, short: "12/21/26".
[[nodiscard]] QString day_text(const QDate& day);

/// How long ago: "just now", "4 min ago", "2 h ago", "yesterday", "3 days ago", else the day.
[[nodiscard]] QString ago_text(const QDateTime& when);
/// The same for a stretch of time that has passed, up to a day.
[[nodiscard]] QString ago_text(std::int64_t seconds);

/// Why something was refused or failed: its plain cause (plain_cause()) where there is one, else
/// the message as it is; without a full stop, to go into a sentence.
[[nodiscard]] QString reason_text(const Error& error);
[[nodiscard]] QString reason_text(const QString& raw);
/// What couldn't be done and why, as every refusal says it: refusal_text(tr("rename %1").arg(name),
/// error) is "Couldn't rename main: that name is taken".
[[nodiscard]] QString refusal_text(const QString& what, const Error& error);
[[nodiscard]] QString refusal_text(const QString& what, const QString& why);

}  // namespace geryon::ui
