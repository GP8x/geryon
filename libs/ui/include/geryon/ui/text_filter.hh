#pragma once

#include <QList>
#include <QPoint>
#include <QString>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace geryon::ui {

/// How a filter matches (panels.filter.mode): contains, starts_with, exact, regex or fuzzy.
class TextFilter {
 public:
  TextFilter(const QString& pattern, const std::string& mode, bool case_sensitive);
  [[nodiscard]] bool empty() const { return empty_; }
  [[nodiscard]] bool matches(const QString& text) const;
  /// Where it matches in a text, as (start, length) spans: what the row design marks.
  [[nodiscard]] QList<QPoint> spans(const QString& text) const;
  /// Whether it can match a text case-folded (contains, starts with or is, ignoring case): then
  /// matches_folded() over a column's kept folded texts does what matches() does.
  [[nodiscard]] bool by_folded() const { return !empty_ && cs_ == Qt::CaseInsensitive && (mode_ == Mode::Contains || mode_ == Mode::StartsWith || mode_ == Mode::Exact); }
  [[nodiscard]] bool matches_folded(std::string_view folded) const;
  /// A text as matches_folded() and the sorts compare it: case-folded, in UTF-8.
  [[nodiscard]] static std::string fold(const QString& text);
  /// The same of a text in UTF-8.
  [[nodiscard]] static std::string fold_utf8(std::string text);

 private:
  enum class Mode { Contains, StartsWith, Exact, Regex, Fuzzy } mode_ = Mode::Contains;
  bool empty_ = true;
  Qt::CaseSensitivity cs_ = Qt::CaseInsensitive;
  QString pattern_;
  std::string utf8_;
  std::string folded_;  ///< the pattern, fold()ed
  struct Regex;
  std::shared_ptr<Regex> regex_;
};

}  // namespace geryon::ui
