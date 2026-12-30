#pragma once

#include <QElapsedTimer>
#include <QObject>
#include <QSortFilterProxyModel>

#include <functional>
#include <utility>

#include "geryon/settings/store.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/text_filter.hh"

class QAbstractItemView;
class QAction;
class QLineEdit;
class QTimer;

namespace geryon::ui {

class EmptyState;

/// What a view says when its filter lets nothing by, over its rows, with the way out.
class NothingMatches : public QObject {
 public:
  /// `view` may be null: only clear_action() is wanted then.
  NothingMatches(QAbstractItemView* view, QLineEdit* field);
  /// Says it, or goes.
  void say(bool nothing);
  /// Clears the field.
  [[nodiscard]] QAction* clear_action() const { return clear_; }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  QAbstractItemView* view_;
  QLineEdit* field_;
  QAction* clear_;
  EmptyState* words_ = nullptr;
};

/// The filter of a panel whose rows aren't a TablePanel's: a tree, a list. It matches as
/// panels.filter.* says, as the tables do, and again when those settings change; it's applied as
/// it's typed, or once typing stops where that has been slow. Over a view left with no rows it
/// says that nothing matches, with the way out.
class RowsFilter : public QObject {
 public:
  /// Shows what the filter lets by, and returns how many rows that is.
  using Apply = std::function<int(const TextFilter&)>;

  /// `view` may be null: the panel then says itself that nothing matches (clear_action()).
  RowsFilter(settings::Store& store, QLineEdit* field, QAbstractItemView* view, Apply apply);

  /// Applied here and now: the rows were made again, or a command set the text.
  void run();
  /// What's typed, as the settings match it.
  [[nodiscard]] TextFilter filter() const;
  /// Clears the field, for a panel's own words that nothing matches.
  [[nodiscard]] QAction* clear_action() const { return nothing_->clear_action(); }

 private:
  settings::Store& store_;
  QLineEdit* field_;
  QAbstractItemView* view_;
  Apply apply_;
  NothingMatches* nothing_;
  QTimer* typing_;
  qint64 took_ = 0;  ///< ms, the last time
  settings::Store::Subscription subscription_;
};

/// Keeps the rows whose text in one column a TextFilter matches, and those they're under; where it
/// matches is marked in them.
class TextFilterProxy : public QSortFilterProxyModel {
 public:
  /// `folder_role`: true of the rows that show only for what's in them.
  TextFilterProxy(int column, QObject* parent, int folder_role = -1) : QSortFilterProxyModel(parent), column_(column), folder_role_(folder_role) {
    setRecursiveFilteringEnabled(true);
  }
  void set(TextFilter f) {
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
    beginFilterChange();
    filter_ = std::move(f);
    endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
    filter_ = std::move(f);
    invalidateRowsFilter();
#endif
  }
  [[nodiscard]] QVariant data(const QModelIndex& index, int role) const override {
    if (role != MatchRole) return QSortFilterProxyModel::data(index, role);
    if (filter_.empty() || index.column() != column_ || folder(index)) return {};
    return QVariant::fromValue(filter_.spans(index.data().toString()));
  }

 protected:
  bool filterAcceptsRow(int row, const QModelIndex& parent) const override {
    if (filter_.empty()) return true;
    const QModelIndex i = sourceModel()->index(row, column_, parent);
    return !folder(i) && filter_.matches(i.data().toString());
  }

 private:
  [[nodiscard]] bool folder(const QModelIndex& i) const { return folder_role_ >= 0 && i.data(folder_role_).toBool(); }

  int column_;
  int folder_role_;
  TextFilter filter_{QString(), "contains", false};
};

}  // namespace geryon::ui
