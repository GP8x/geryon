#pragma once

#include <QScrollBar>
#include <QStringList>
#include <QTreeView>

#include <functional>
#include <optional>
#include <utility>
#include <vector>

namespace geryon::ui {

/// What's open in a tree, its current row and how far it's scrolled, taken before its rows are
/// made again and put back after. `key` says what a row is (a symbol, a function), so a row renamed
/// is found again. Opening a row may make its children: they're found as it goes down.
class TreePlace {
 public:
  using Key = std::function<QString(const QModelIndex&)>;

  TreePlace(QTreeView* view, Key key) : view_(view), key_(std::move(key)), down_(view->verticalScrollBar()->value()), across_(view->horizontalScrollBar()->value()) {
    QStringList path;
    note({}, path);
    for (QModelIndex at = view->currentIndex().siblingAtColumn(0); at.isValid(); at = at.parent()) current_.prepend(key_(at));
  }

  void restore() const {
    for (const QStringList& path : open_) {
      if (const QModelIndex at = find(path); at.isValid()) view_->setExpanded(at, true);
    }
    if (const QModelIndex at = current_.isEmpty() ? QModelIndex() : find(current_); at.isValid()) {
      view_->selectionModel()->setCurrentIndex(at, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    }
    view_->doItemsLayout();
    view_->verticalScrollBar()->setValue(down_);
    view_->horizontalScrollBar()->setValue(across_);
  }

 private:
  void note(const QModelIndex& parent, QStringList& path) {
    const QAbstractItemModel* model = view_->model();
    for (int row = 0; row < model->rowCount(parent); ++row) {
      const QModelIndex at = model->index(row, 0, parent);
      if (!view_->isExpanded(at)) continue;
      path.push_back(key_(at));
      open_.push_back(path);  // a parent before its children
      note(at, path);
      path.pop_back();
    }
  }
  [[nodiscard]] QModelIndex find(const QStringList& path) const {
    const QAbstractItemModel* model = view_->model();
    QModelIndex at;
    for (const QString& name : path) {
      QModelIndex next;
      for (int row = 0; row < model->rowCount(at) && !next.isValid(); ++row) {
        if (const QModelIndex child = model->index(row, 0, at); key_(child) == name) next = child;
      }
      if (!next.isValid()) return {};
      at = next;
    }
    return at;
  }

  QTreeView* view_;
  Key key_;
  std::vector<QStringList> open_;
  QStringList current_;
  int down_ = 0, across_ = 0;
};

/// What was open in a tree before a filter opened what matches: open again once it's cleared.
class FilterPlace : public QObject {
 public:
  FilterPlace(QTreeView* view, TreePlace::Key key) : QObject(view), view_(view), key_(std::move(key)) {}
  /// Around a filter's change, `on` while there's text in it.
  void before(bool on) {
    if (on && !was_) was_.emplace(view_, key_);
  }
  void after(bool on) {
    if (on || !was_) return;
    view_->collapseAll();
    was_->restore();
    was_.reset();
  }

 private:
  QTreeView* view_;
  TreePlace::Key key_;
  std::optional<TreePlace> was_;
};

}  // namespace geryon::ui
