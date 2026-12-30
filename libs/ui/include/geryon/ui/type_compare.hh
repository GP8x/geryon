#pragma once

// Two data types side by side: Ghidra's DataTypeComparePanel, each side as the preview
// pane shows it, the lines only one side has marked, the two scrolled together. The sync
// dialog's compare pane and the Compare tab use it.

#include <QFont>
#include <QJsonObject>
#include <QPointer>
#include <QString>
#include <QWidget>

#include <cstdint>

#include "geryon/ui/editor_tab.hh"

class QLabel;
class QTextBrowser;

namespace geryon::program {
class DataTypeManager;
}

namespace geryon::ui {

class ArchiveDocument;
class ProgramDocument;

class TypeCompareView : public QWidget {
  Q_OBJECT

 public:
  explicit TypeCompareView(const QFont& code_font, QWidget* parent = nullptr);

  /// One side: a type of a manager, or none, `missing` then saying why.
  struct Side {
    QString manager;  ///< its manager's name
    const program::DataTypeManager* types = nullptr;
    std::int64_t id = 0;
    QString missing;
  };
  void set_types(const Side& left, const Side& right);
  /// Nothing shown, each side headed by its manager's name alone.
  void clear(const QString& left_manager, const QString& right_manager);
  /// The lines only one side has, both sides counted.
  [[nodiscard]] int differences() const { return differences_; }
  /// A side's text as shown (0 left, 1 right), for tests.
  [[nodiscard]] QString text(int side) const;
  [[nodiscard]] QString heading(int side) const;

 Q_SIGNALS:
  /// A type's name was clicked on a side (0 left, 1 right).
  void type_clicked(int side, qint64 id);

 private:
  QLabel* heads_[2] = {};
  QLabel* names_[2] = {};
  QTextBrowser* panes_[2] = {};
  int differences_ = 0;
  bool syncing_ = false;
};

/// The Compare tab: two types side by side beside the editors, read again as either
/// side's program or archive changes.
class TypeCompareTab : public EditorTab {
  Q_OBJECT

 public:
  /// A type of an open program or archive.
  struct Ref {
    QPointer<ProgramDocument> program;
    QPointer<ArchiveDocument> archive;
    std::int64_t id = 0;
  };
  TypeCompareTab(Ref left, Ref right, const QFont& code_font, QWidget* parent = nullptr);

  [[nodiscard]] QString title() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Other; }
  [[nodiscard]] std::string_view glyph() const override { return "git-compare"; }
  [[nodiscard]] QString tip() const override;
  /// Not brought back in a session.
  [[nodiscard]] QJsonObject save() const override { return {}; }
  [[nodiscard]] TypeCompareView* view() const { return view_; }
  [[nodiscard]] bool shows(const Ref& left, const Ref& right) const;
  void refresh();

 private:
  [[nodiscard]] TypeCompareView::Side side(const Ref& r) const;

  Ref sides_[2];
  TypeCompareView* view_ = nullptr;
};

}  // namespace geryon::ui
