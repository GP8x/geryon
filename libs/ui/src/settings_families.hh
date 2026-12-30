#pragma once

#include <QFont>
#include <QString>
#include <QWidget>

class QAbstractButton;

#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "settings_rows.hh"

class QFrame;
class QLabel;
class QLineEdit;
class QPushButton;
class QToolButton;
class QVBoxLayout;

namespace geryon::ui::settings_window {

/// A page's own drawing of a family of settings that is really a table, a matrix or a list. It
/// reads and writes through the host as rows do, and the window tells it when values change.
class SettingsCard;

class FamilyView : public QWidget {
 public:
  FamilyView(RowHost& host, QWidget* parent);

  /// Reads its values again: `keys` changed, or (empty) anything did.
  virtual void refresh(const std::vector<std::string>& keys) = 0;
  /// The settings it shows: the page's rows leave them out.
  [[nodiscard]] virtual const std::vector<std::string>& keys() const = 0;
  /// Where a key of its own is, made visible (filters cleared, its part opened) and lit; none
  /// when it isn't one of its own.
  virtual QWidget* show_key(std::string_view key) = 0;
  [[nodiscard]] bool owns(std::string_view key) const;
  /// Whether it goes under the page's cards rather than above them.
  [[nodiscard]] virtual bool below_rows() const { return false; }
  /// The card it goes at the top of, if one: its Reset takes this family's settings out too.
  [[nodiscard]] virtual QString in_card() const { return {}; }
  /// Whether the scope being edited sets `key`.
  [[nodiscard]] bool set_here(std::string_view key) const;
  /// The keys the scope being edited sets.
  [[nodiscard]] std::vector<std::string> keys_set_here() const;

 protected:
  /// The value that applies where the window reads.
  [[nodiscard]] settings::Value value(std::string_view key) const;
  [[nodiscard]] bool changed(std::string_view key) const;
  /// Sets it where edits go; its default there takes the value out instead. A refusal says why.
  void put(std::string_view key, const settings::Value& value);
  /// Turns `control` off, with why on hover, while `key` can't be changed where edits go; on again
  /// with `tip` when it can.
  void hold(QWidget* control, std::string_view key, const QString& tip = {}) const;
  /// A row lit for a moment (property "lit"), as a row the window goes to.
  static void light(QWidget* row);

  RowHost& host_;
};

/// Expert ▸ Decompiler rules and Action groups: one row each, filterable by words and group,
/// with Default / On / Off.
class RulesTable final : public FamilyView {
  Q_OBJECT

 public:
  /// `prefix` "decompiler.expert.rule." (rules) or "decompiler.expert.group." (action groups).
  RulesTable(RowHost& host, std::string prefix, const QFont& code, QWidget* parent);

  void refresh(const std::vector<std::string>& keys) override;
  [[nodiscard]] const std::vector<std::string>& keys() const override { return keys_; }
  QWidget* show_key(std::string_view key) override;

  void set_filter(const QString& words);
  /// One group's rules; empty for all.
  void set_group(const QString& group);
  void set_changed_only(bool on);
  /// How many rows show.
  [[nodiscard]] int shown() const;
  /// Without the Group column, which only shows where there's room for it: the chips over the table
  /// and a rule's tip say the group too.
  [[nodiscard]] QSize minimumSizeHint() const override;

 protected:
  void resizeEvent(QResizeEvent* event) override;

 private:
  struct Rule {
    std::string key;
    QString name;
    QString group;
    QString what;  ///< what it does, or (an action group) what it has
    QWidget* row = nullptr;
    QWidget* bar = nullptr;
    std::vector<QWidget*> states;  ///< Default, On, Off
  };
  void apply_filter();
  void update_counts();

  std::string prefix_;
  bool groups_;  ///< action groups, not rules
  std::vector<Rule> rules_;
  std::vector<std::string> keys_;
  QLineEdit* filter_ = nullptr;
  QWidget* chips_ = nullptr;
  std::map<QString, QPushButton*> group_chips_;
  QPushButton* more_ = nullptr;
  QPushButton* changed_ = nullptr;
  QPushButton* reset_ = nullptr;
  QLabel* none_ = nullptr;
  std::vector<QWidget*> group_cells_;  ///< the Group column: its heading and each rule's
  int group_room_ = 0;                 ///< how wide that is, with the gap after it
  QString words_;
  QString group_;
  bool changed_only_ = false;
};

/// Code views ▸ Listing fields' list down the left: each field with how many settings it has and a
/// mark when one is changed; the chosen one's card alone shows.
class FieldList final : public QWidget {
  Q_OBJECT

 public:
  explicit FieldList(QWidget* parent);

  void add(SettingsCard* card);
  /// Shows its card, the others hidden.
  void select(const QString& name);
  [[nodiscard]] QString selected() const { return selected_; }
  /// The changed marks, read again from the cards' rows.
  void refresh();

 Q_SIGNALS:
  void chosen(const QString& name);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  struct Entry {
    QString name;
    SettingsCard* card = nullptr;
    QPushButton* button = nullptr;
    QWidget* mark = nullptr;
  };
  std::vector<Entry> entries_;
  QVBoxLayout* v_ = nullptr;
  QString selected_;
};

/// Ghidra's names for a card's settings, its "… Field" ones first: "Plate Comments Field, Format Code".
[[nodiscard]] QString ghidra_groups(const SettingsCard& card);

/// Appearance ▸ Indicators as a matrix: a row for each place a mark shows, a column for each kind
/// (AI · unreviewed, AI · reviewed, a guess), each cell its setting's own control; the head a name
/// drawn as that column marks it.
class IndicatorMatrix final : public FamilyView {
  Q_OBJECT

 public:
  IndicatorMatrix(RowHost& host, const QFont& code, QWidget* parent);

  void refresh(const std::vector<std::string>& keys) override;
  [[nodiscard]] const std::vector<std::string>& keys() const override { return keys_; }
  QWidget* show_key(std::string_view key) override;
  [[nodiscard]] bool below_rows() const override { return true; }

  /// The control of a cell.
  [[nodiscard]] QWidget* cell(std::string_view key) const;

 private:
  struct Cell {
    std::string key;
    QWidget* box = nullptr;
    QWidget* control = nullptr;
    QWidget* mark = nullptr;  ///< shown while it's changed: a dot, and its reset
  };
  std::vector<Cell> cells_;
  std::vector<QWidget*> samples_;
  std::vector<std::string> keys_;
};

/// Analysis ▸ Analysis' overwrite policy as a grid: a row for each writer that runs unwatched
/// (analysis, debug information, the AI applying without review, then analyzers with rules of
/// their own), a column for what's there, a tick where it may be replaced. The cell pointed at
/// is read as a sentence.
class OverwriteGrid final : public FamilyView {
  Q_OBJECT

 public:
  OverwriteGrid(RowHost& host, QWidget* parent);

  void refresh(const std::vector<std::string>& keys) override;
  [[nodiscard]] const std::vector<std::string>& keys() const override { return keys_; }
  QWidget* show_key(std::string_view key) override;
  [[nodiscard]] QString in_card() const override;

  /// The tick of a writer's row ("analysis", "debug_info", "ai", or an analyzer's name) for a
  /// state ("default", "analysis" … "human").
  [[nodiscard]] QAbstractButton* tick(const QString& writer, std::string_view state) const;
  /// What the cell says, as the grid reads it.
  [[nodiscard]] QString sentence(const QString& writer, std::string_view state) const;
  [[nodiscard]] QString said() const;
  /// An analyzer gets a row of its own, ticked as Analysis is; removed, it goes by Analysis again.
  void add_analyzer(const QString& name);
  void remove_analyzer(const QString& name);
  [[nodiscard]] QStringList analyzers() const;

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void build();
  void write(const QString& writer, std::string_view state, bool on);
  /// Asks for an analyzer without a row, and gives it one.
  void ask_analyzer();
  /// Reads the tick the pointer or the keyboard is on; on none, says how to read one.
  void read_tick(const QWidget* tick);

  std::vector<std::string> keys_;
  QString go_to_;  ///< the writer whose row the keyboard goes to once the table is made again
  QWidget* grid_box_ = nullptr;
  QLabel* said_ = nullptr;
  std::map<QString, std::vector<QAbstractButton*>> ticks_;  ///< a writer's six
  std::map<QString, QWidget*> row_heads_;
};

/// Appearance ▸ Overlays' layers, topmost first: each its swatch, name and Show, moved by its grip
/// or Alt+Up and Alt+Down, its own settings behind a gear. A move writes the moved layer's order
/// alone, between its new neighbors', all of them only when there's no room between.
class OverlayList final : public FamilyView {
  Q_OBJECT

 public:
  OverlayList(RowHost& host, QWidget* parent);

  void refresh(const std::vector<std::string>& keys) override;
  [[nodiscard]] const std::vector<std::string>& keys() const override { return keys_; }
  QWidget* show_key(std::string_view key) override;
  [[nodiscard]] bool below_rows() const override { return true; }

  /// The layers' ids, topmost first.
  [[nodiscard]] std::vector<std::string> order() const;
  /// Moves a layer to `to` in the list, 0 the top.
  void move_to(std::string_view id, int to);
  /// A layer's own settings shown or hidden.
  void open_options(std::string_view id, bool open);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  struct Layer {
    std::string id;
    std::string show;
    std::string order;
    int at = 0;  ///< where it is among the built-in ones: equal orders draw in that order
    QWidget* item = nullptr;
    QWidget* row = nullptr;
    QAbstractButton* on = nullptr;
    QToolButton* gear = nullptr;
    QToolButton* reset = nullptr;
    QWidget* options = nullptr;
    std::vector<SettingRow*> rows;
    std::vector<std::string> own;  ///< what its reset takes out
  };
  [[nodiscard]] std::vector<Layer*> ordered();
  [[nodiscard]] int order_of(const Layer& l) const;
  void lay_out();
  [[nodiscard]] int drop_index(int y) const;

  std::vector<Layer> layers_;
  std::vector<std::string> keys_;
  QWidget* list_ = nullptr;
  QVBoxLayout* items_ = nullptr;
  QFrame* drop_line_ = nullptr;
};

}  // namespace geryon::ui::settings_window
