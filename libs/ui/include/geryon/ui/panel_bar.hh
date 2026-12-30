#pragma once

#include <QVariant>
#include <QWidget>

#include <string_view>
#include <vector>

#include "geryon/settings/store.hh"
#include "geryon/ui/components.hh"

class QAction;
class QToolButton;

namespace geryon::ui {

// A panel's bar has the same parts in the same order whatever the panel: what the panel is about
// (PanelAbout), its filter (panel_filter()), chips for what's on or off (bar_chip()) or one of a
// few (ChoiceChip), icons for what can be done (bar_icon()), and at most one outlined button, for
// the panel's main act. They go into bar_layout()'s row in any order: the window puts them in
// theirs, and what there's no room for under the ··· menu.

/// A filter's width in every bar, and the least it gives way to.
inline constexpr int kFilterWidth = 240;
inline constexpr int kLeastFilterWidth = 160;

/// An icon on a panel's bar: its name, for its tooltip and a screen reader, and what it does.
[[nodiscard]] QToolButton* bar_icon(std::string_view icon_name, const QString& name, const QString& does, QWidget* parent);
/// A chip on a panel's bar: something shown or not, or a way of showing it.
[[nodiscard]] ChipButton* bar_chip(const QString& text, const QString& tip, bool on, QWidget* parent);

/// What a panel is about, said beside its tabs: "to 00101f10", "main", "strlen 16 bytes". The words
/// are quiet, a name or an address is in the code font, and the pin that keeps it there is beside
/// it. Short of room the words give way first, then the name.
class PanelAbout final : public QWidget {
  Q_OBJECT
 public:
  PanelAbout(const settings::Store& store, QWidget* parent);
  /// Words, a name or an address after them, and more words after that; with none, it's empty.
  void set(const QString& before, const QString& code = {}, const QString& after = {});
  /// All of it, as it reads.
  [[nodiscard]] QString text() const;
  /// The panel's pin: made here, checkable.
  QToolButton* add_pin(const QString& tip);
  QToolButton* add_pin(QAction* action);
  [[nodiscard]] QToolButton* pin() const { return pin_; }
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;
  void changeEvent(QEvent* event) override;

 private:
  /// The width of each of the three parts in `room`, cut short where it's less than they need.
  struct Widths {
    int before = 0, code = 0, after = 0;
    [[nodiscard]] int sum() const;
  };
  [[nodiscard]] Widths whole() const;
  [[nodiscard]] Widths in(int room) const;
  [[nodiscard]] int pin_room() const;
  QToolButton* keep(QToolButton* pin);
  void place();

  const settings::Store& store_;
  QFont code_font_;
  QString before_, code_, after_;
  QToolButton* pin_ = nullptr;
};

/// One of a few on a panel's bar: a chip that says which, and opens the list of them.
class ChoiceChip final : public ChipButton {
  Q_OBJECT
 public:
  explicit ChoiceChip(const QString& tip, QWidget* parent);
  /// `shown`: what the chip says for it, where the list's words are too many for a bar.
  void add(const QString& text, const QVariant& data = {}, const QString& shown = {});
  void clear();
  [[nodiscard]] int count() const { return static_cast<int>(choices_.size()); }
  [[nodiscard]] int current() const { return current_; }
  [[nodiscard]] QString current_text() const { return text_of(current_); }
  [[nodiscard]] QVariant current_data() const { return data_of(current_); }
  [[nodiscard]] QString text_of(int index) const;
  [[nodiscard]] QVariant data_of(int index) const;
  /// The choice with this data, or this text; -1 for none.
  [[nodiscard]] int find(const QVariant& data) const;
  [[nodiscard]] int find_text(const QString& text) const;
  void set_current(int index);
  /// The choice that leaves nothing out ("All kinds"): with another the chip is lit, as one that's on.
  void set_plain(int index);
  /// The list, as it opens.
  [[nodiscard]] QMenu* list() const { return list_; }

 Q_SIGNALS:
  /// Another is chosen, by the user or not.
  void current_changed(int index);
  /// The user chose one, the same again too.
  void picked(int index);

 protected:
  void keyPressEvent(QKeyEvent* event) override;

 private:
  struct Choice {
    QString text;
    QVariant data;
    QString shown;
  };
  void show_current();
  std::vector<Choice> choices_;
  int current_ = -1;
  int plain_ = -1;
  QMenu* list_ = nullptr;
};

}  // namespace geryon::ui
