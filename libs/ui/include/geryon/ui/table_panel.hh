#pragma once

#include <QIcon>
#include <QJsonObject>
#include <QList>
#include <QPoint>
#include <QWidget>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/text_filter.hh"

class QAction;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class QStackedWidget;
class QTimer;
class QToolButton;
class QTreeView;

namespace geryon::ui {

class PanelAbout;
class RowDelegate;
class RowsModel;
class TableFooter;
struct TablePass;

/// One column of a table panel: its text for a row and, optionally, how rows sort by it
/// (addresses and numbers); without `less` rows sort by the text.
struct TableColumn {
  TableColumn(std::string i, QString t, std::function<QString(int row)> make, std::function<bool(int a, int b)> order = {},
              bool is_numeric = false, bool is_code = false)
      : id(std::move(i)), title(std::move(t)), text(std::move(make)), less(std::move(order)), numeric(is_numeric), code(is_code) {}

  std::string id;  ///< as `panels.<panel>.columns` names it
  QString title;
  QString tip;  ///< the header's tooltip: what a short title stands for
  std::function<QString(int row)> text;
  std::function<bool(int a, int b)> less;
  bool numeric = false;  ///< right-aligned
  bool code = false;     ///< in the code font (addresses, bytes, code)
  bool whole = false;    ///< never cut short, as a number isn't: a date
  /// An extension's, "ext:<its id>": shown unless scripting.columns.hidden has it, and its
  /// cells come later (cells_changed()).
  bool extension = false;
  /// An overlay's, "layer:<its id>": shown while its layer is on, unless
  /// overlays.columns.hidden has it.
  bool layer = false;
  /// What a sort compares, where `less` reads something slow to reach (a count looked up, an
  /// address behind a pointer): each row's number, or address, read once and kept with the rows.
  std::function<std::int64_t(int row)> sort_number;
  std::function<program::Address(int row)> sort_address;
  /// The same text as `text` in UTF-8, where the column has it so: what a filter or sort folds and
  /// keeps, without a QString made of it and undone again.
  std::function<std::string(int row)> utf8;
  /// How its cells are drawn: as text, or as what they hold (an address, a string, a size with its
  /// bar …). A Bar's share is its number (sort_number) over the rows' 95th percentile.
  CellLook look = CellLook::Text;
  /// A Tags cell's chips, and a Chip cell's tone.
  std::function<QStringList(int row)> items;
  std::function<Tone(int row)> tone;
  /// A cell's icon before its text (a bookmark's, in its color), and its tooltip where that says
  /// more than the text.
  std::function<QIcon(int row)> mark;
  std::function<QString(int row)> hint;
};

/// A table's rows: how many, their columns, and where each goes in the listing.
struct TableRows {
  int count = 0;
  std::vector<TableColumn> columns;
  std::function<std::optional<program::Address>(int row)> address;
  std::string stretch;  ///< the column that takes the room left over; "a|b", the first of them shown
  /// What a row is, its mark before its name in the `named` column (panels.symbol_colors): a
  /// function, a thunk, an import, a label … faint for a name nobody gave (FUN_…).
  std::function<std::optional<RowKind>(int row)> kind;
  std::string named;
  /// A status's color in the `tinted` column, as a theme token; empty for the usual.
  std::function<std::string_view(int row)> tint;
  std::string tinted;
  /// What the rows are, for the footer ("214 functions"), and what's worth counting among them
  /// ("31 unnamed", "12 imports").
  QString noun, noun_one;  ///< "functions", "function"
  std::function<QStringList()> summary;
  QString summary_tip;  ///< the footer's tooltip: what the summary's words stand for
  /// What tells a row apart from others at its address, where some are (a symbol's full name).
  std::function<QString(int row)> identity;
  /// What activating (or picking) a row with no address does: a found data type selected in the
  /// Data Types panel.
  std::function<void(int row)> activate;
  /// Rows of another kind than the panel's own (Find Uses, the Data Types panel's finds in the
  /// Search panel): every column shows, in order, whatever panels.<id>.columns says.
  bool all_columns = false;
  /// Its columns' texts and sort keys only read, so a filter or sort may make them on several
  /// threads at once (a table of a million symbols).
  bool parallel = false;
};

/// A program panel's table: the rows filtered as you type (panels.filter.*), sorted
/// by any column, with the columns `panels.<id>.columns` names (the header's menu shows and
/// hides them). Activating a row goes to its address.
class TablePanel : public QWidget {
  Q_OBJECT

 public:
  /// `id` is the panel's (functions, strings …); `placeholder` shows while there are no rows
  /// to show, e.g. with no program open.
  TablePanel(settings::Store& store, std::string id, QString placeholder, QWidget* parent = nullptr);
  ~TablePanel() override;

  /// `same`: the same table after an edit. The rows chosen, the one at the keyboard, the widths
  /// and how far it's scrolled stay.
  void set_rows(TableRows rows, bool same = false);
  /// No program: its words (set_empty, else the placeholder), or `text` as the reason, instead
  /// of the table.
  void clear(const QString& text = {});
  /// What the panel says when it has nothing to show: a title, a sentence and the actions that
  /// would give it rows.
  struct Empty {
    QString title;
    QString text;
    QList<QAction*> actions;
  };
  /// Its words with no program (or none read yet) and with no rows.
  void set_empty(Empty none, Empty no_rows, EmptyPicture picture = EmptyPicture::Table);
  /// With no rows at all, only what it says then shows: no filter, header or footer.
  void set_bare_when_empty(bool on);
  /// The filter in the footer, beside how many rows there are: for a table whose panel has a bar of
  /// its own over it, with a field that isn't a filter.
  void set_filter_in_footer();
  /// Work under way instead of the table: the program being read, or the panel's own.
  void show_working(const QString& title, const QString& text = {});
  /// Rows on their way: placeholder rows, and how far it's got in the footer.
  void show_loading(const QString& status = {});
  [[nodiscard]] bool loading() const;
  /// What stands in for the rows: the page instead of the table, or over its empty rows.
  [[nodiscard]] EmptyState* empty_page() const { return empty_; }
  [[nodiscard]] EmptyState* empty_rows() const { return no_rows_; }
  /// Where extra controls go: chips, icons and the like (panel_bar.hh), in any order.
  [[nodiscard]] QHBoxLayout* bar() const { return bar_; }
  /// What the panel is about, said on its bar: made the first time it's asked for.
  [[nodiscard]] PanelAbout* about();
  /// Rows under the bar for filter chips, made the first time they're asked for: add them to its
  /// layout, which wraps. The bar stays one row, riding beside the panel's tab.
  [[nodiscard]] QWidget* chip_row();
  [[nodiscard]] QTreeView* view() const { return view_; }
  [[nodiscard]] QLineEdit* filter_box() const { return filter_; }
  [[nodiscard]] const std::string& id() const { return id_; }
  /// The rows shown, after the filter (for tests).
  [[nodiscard]] int shown_rows() const;
  void set_filter(const QString& text);
  /// A filter or a sort of many rows still on its way: the window goes on meanwhile, and the table
  /// shows its rows as they were.
  [[nodiscard]] bool filtering() const { return pass_ != nullptr; }
  /// What the rows are of has changed and they'll be set again: a filter under way stops reading
  /// them.
  void rows_outdated() { drop_pass(); }
  /// What the user arranged, for the session: the column it's sorted by, the widths dragged.
  [[nodiscard]] QJsonObject arrangement() const;
  void arrange(const QJsonObject& from);
  /// Keeps only the rows at these addresses (and those with none), its chip named `label`
  /// (a program tree's node, a tag's functions); none shows them all again.
  void set_scope(std::optional<program::AddressSet> scope, const QString& label = {});
  /// The same by a chip of the panel's own: it's lit, and no other says so.
  void set_own_scope(std::optional<program::AddressSet> scope);
  [[nodiscard]] bool scoped() const { return scope_.has_value(); }
  /// Cells of a column came (an extension's, by its id here; none for all of them): drawn again,
  /// and the rows sorted and filtered again if they are by them.
  void cells_changed(const std::string& column);
  /// The addresses of the rows selected in the table, and their text, tab-separated by
  /// column and a line each (for Copy).
  [[nodiscard]] std::vector<program::Address> selected_addresses() const;
  [[nodiscard]] QString selected_text() const;
  /// The selected rows (else the current one) by their index in the rows set, in order; and one
  /// made current and selected (tests, a panel's own commands).
  [[nodiscard]] std::vector<int> selected_rows() const;
  /// The row shown at a place in the table, by its index in the rows set; -1 for none.
  [[nodiscard]] int row_at(int shown) const;
  /// A command for the rows chosen, offered beside their count while there are two or more and the
  /// command can be used.
  void set_selection_action(QAction* action, const QString& words);
  void select_row(int row);
  /// A panel following the listing's cursor (panels.<id>.follow_cursor): the shown row at
  /// the address (else, with `containing`, the last shown row at or before it) made current and
  /// selected, and scrolled to. False if there's none.
  bool select_address(program::Address a, bool containing = false);
  /// The listing's cursor: the row at it (else, with `containing`, the last at or before it) has
  /// the accent bar. None takes it away.
  void set_cursor(std::optional<program::Address> a, bool containing = false);
  /// The row with the bar, by its index in the rows set; -1 for none.
  [[nodiscard]] int cursor_row() const;
  /// What the rows are, for the footer, where the rows don't say: "functions", "function".
  void set_noun(const QString& many, const QString& one) {
    noun_ = many;
    noun_one_ = one;
  }
  /// The footer's two texts: the rows, and the selection.
  [[nodiscard]] QString footer_text() const;
  [[nodiscard]] QString selection_text() const;
  [[nodiscard]] RowDelegate* delegate() const { return delegate_; }
  /// A row's identity (TableRows::identity), by its index in the rows set; empty with none.
  [[nodiscard]] QString identity_of(int row) const;
  /// The column the context menu was asked for over (the view's model's index), -1 for none:
  /// what Copy Column copies.
  [[nodiscard]] int menu_column() const { return menu_column_; }

 Q_SIGNALS:
  void activated(program::Address a);
  /// Other rows are selected, or the same of other rows.
  void chosen_changed();
  /// One click on a row, under panels.single_click: go there, leaving the keyboard here.
  void picked(program::Address a);
  /// The context menu is wanted at a screen point.
  void context_requested(QPoint global);
  /// The scope's chip was clicked: the scope is wanted gone (from every panel).
  void scope_cleared();

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void apply_columns(bool same = false);
  /// What a row is, to find it again once the rows are made anew: its address and identity, or
  /// its first column's text where it has neither.
  struct RowKey {
    std::optional<program::Address> at;
    QString identity;
    friend bool operator==(const RowKey&, const RowKey&) = default;
    friend bool operator<(const RowKey& a, const RowKey& b) {
      if (a.at != b.at) return a.at < b.at;
      return a.identity < b.identity;
    }
  };
  /// The rows chosen and the one at the keyboard: by their keys, to be found among other rows, or
  /// by their indexes (`rows`), while the rows are the same ones.
  struct Place {
    std::vector<RowKey> chosen;
    std::optional<RowKey> current;
    std::vector<int> rows;
    int current_row = -1;
    bool by_index = false;
    int column = 0, down = 0, across = 0;
  };
  [[nodiscard]] RowKey key_of(int row) const;
  [[nodiscard]] Place place(bool by_index = false) const;
  void put_back(const Place& was, bool scrolled);
  Place held_;
  /// The filter or sort under way, read in steps by pass_timer_; what's to be put back after it,
  /// for rows set anew; and the rows as they looked, over the view until then.
  std::shared_ptr<TablePass> pass_;
  QTimer* pass_timer_ = nullptr;
  std::optional<Place> after_pass_;
  QWidget* still_ = nullptr;
  void start_pass(std::shared_ptr<TablePass> pass);
  void step_pass();
  void end_pass();
  void drop_pass(bool keep_picture = false);
  std::set<std::string> hidden_here_;  ///< columns hidden in a table that shows them all
  bool bare_when_empty_ = false;
  bool taken_ = false;  ///< the click was a button's or a link's, not the row's
  bool holding_ = false;  ///< rows being set: their place is put back at the end, if at all
  std::optional<std::pair<std::string, Qt::SortOrder>> sorted_;  ///< by which column, however they're arranged
  std::vector<std::string> measured_;  ///< the columns fits_ is for
  /// The columns' widths for the room there is: as wide as they want while the stretching
  /// column has what its names need, else squeezed toward the least they show their cells in.
  void fit_columns();
  void refilter();
  void show_header_menu(const QPoint& at);
  void update_count();
  [[nodiscard]] int find_row(program::Address a, bool containing) const;

  settings::Store& store_;
  std::string id_;
  QString placeholder_;
  RowsModel* model_ = nullptr;
  QStackedWidget* stack_ = nullptr;
  EmptyState* empty_ = nullptr;    ///< instead of the table: no program, or work under way
  EmptyState* no_rows_ = nullptr;  ///< over the table's rows: none, or none the filter lets by
  QWidget* loading_ = nullptr;     ///< instead of the table: placeholder rows
  Empty none_, rows_none_;
  EmptyPicture picture_ = EmptyPicture::Table;
  QAction* clear_filter_ = nullptr;
  void update_empty();
  void update_bare();
  QTreeView* view_ = nullptr;
  QLineEdit* filter_ = nullptr;
  TableFooter* footer_ = nullptr;  ///< the rows at its left, the selection at its right
  QToolButton* selection_button_ = nullptr;
  QAction* selection_action_ = nullptr;
  void update_selection();
  RowDelegate* delegate_ = nullptr;
  /// By shown column: the width it starts at (its header and cells) and the least it's
  /// squeezed to (its cells, a bar shortened); the stretching column's is what it needs.
  struct Fit {
    int want = 0;
    int least = 0;
  };
  std::vector<Fit> fits_;
  int stretch_column_ = -1;
  std::vector<std::pair<std::string, int>> dragged_;  ///< columns the user sized, and to what: kept
  bool fitting_ = false;
  std::optional<std::pair<program::Address, bool>> cursor_;
  QString noun_, noun_one_;
  QHBoxLayout* bar_ = nullptr;
  PanelAbout* about_ = nullptr;
  QWidget* chip_row_ = nullptr;
  QTimer* debounce_ = nullptr;
  QTimer* resort_ = nullptr;  ///< cells came for what the rows are sorted or filtered by
  bool resort_after_ = false;  ///< they came while a pass was under way: again after it
  std::optional<program::AddressSet> scope_;
  int menu_column_ = -1;
  ChipButton* scope_chip_ = nullptr;
  settings::Store::Subscription subscription_;
};

}  // namespace geryon::ui
