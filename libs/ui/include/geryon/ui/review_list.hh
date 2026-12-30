#pragma once

#include <QString>
#include <QTreeWidget>

#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "geryon/ui/ai_work.hh"

namespace geryon::ui {

class ReviewRows;
class Workspace;

/// What a proposal is about, as Review's chips sort them.
enum class ReviewKind : std::uint8_t { All, Name, Type, Comment, Other };
[[nodiscard]] ReviewKind review_kind(const std::string& kind);

/// Which of the waiting proposals a list shows, and so what its buttons act on.
struct ReviewFilter {
  QString run = {};      ///< a run's alone
  QString program = {};  ///< a program's alone,
  QString entry = {};    ///< or a function's in it, by its entry ("ram:101190")
  ReviewKind kind = ReviewKind::All;
  int sure = -1;  ///< those the model is at least this sure of, in percent; -1 for any
  bool operator==(const ReviewFilter&) const = default;
  [[nodiscard]] bool empty() const { return *this == ReviewFilter(); }
  [[nodiscard]] bool shows(const ReviewRun& run, const ReviewRun::Item& item) const;
};

/// What a filter shows, in words ("Name corpus_main", "checksum · Types"); none for everything.
/// `run` is its run's title, which outlasts the run.
[[nodiscard]] QString filter_words(const ReviewFilter& filter, const QString& run, const Workspace& workspace);

/// Fills a proposal's row, in any list of them: its words in the columns (what it is, where, now,
/// proposed, how sure, why), and what ReviewRows draws it with.
void fill_review_row(QTreeWidgetItem* row, const ai::Proposal& p);
/// The word in the chip of one that replaces what someone gave: whose it was.
[[nodiscard]] QString flag_word(const ai::Proposal& p);
/// What of a run arrived unticked, and why, in a line; none where all of it was ticked.
[[nodiscard]] QString unticked_words(const ReviewRun& run, int sure_from);

/// The proposals that wait, as a list: a group for each function (a type's, or a run's that's
/// about neither), a row for each proposal, as ReviewRows draws them. A tick is the queue's.
/// Filled again it keeps what was folded, where it was scrolled to and the row in front, or what
/// took that row's place.
class ReviewList : public QTreeWidget {
  Q_OBJECT

 public:
  ReviewList(AiWork& work, Workspace& workspace, QWidget* parent = nullptr);
  void set_filter(const ReviewFilter& filter);
  [[nodiscard]] const ReviewFilter& filter() const { return filter_; }
  [[nodiscard]] ReviewRows* look() const { return look_; }
  /// The run a row is of, and its place in it; none and -1 for a group.
  [[nodiscard]] static QString run_of(const QTreeWidgetItem* row);
  [[nodiscard]] static int item_of(const QTreeWidgetItem* row);
  /// Its proposal, while it waits.
  [[nodiscard]] std::pair<const ReviewRun*, const ReviewRun::Item*> of(const QTreeWidgetItem* row) const;
  /// The rows, from the top, those folded away among them.
  [[nodiscard]] std::vector<QTreeWidgetItem*> rows() const;
  /// How many it shows, and of those the ticked, by run: what Accept and Reject act on.
  [[nodiscard]] int shown() const;
  [[nodiscard]] std::map<QString, std::vector<int>> ticked() const;
  /// Whether the click under way ticked this row's box: it's the box's, not the row's.
  [[nodiscard]] bool take_box_click(const QTreeWidgetItem* row);
  void refresh();

 Q_SIGNALS:
  /// Its rows or their ticks changed.
  void refreshed();

 private:
  AiWork& work_;
  Workspace& workspace_;
  ReviewRows* look_ = nullptr;
  ReviewFilter filter_;
  bool filling_ = false;
  bool ticking_ = false;                         ///< a box is being ticked: filled again after
  const QTreeWidgetItem* just_ticked_ = nullptr;  ///< by the click under way
  std::vector<std::pair<QString, int>> listed_;  ///< the rows as last made: their run and place in it
  QString listed_words_;                         ///< and what they say, without their ticks
};

}  // namespace geryon::ui
