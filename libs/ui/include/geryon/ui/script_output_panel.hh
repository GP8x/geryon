#pragma once

#include <QString>
#include <QWidget>

#include <map>
#include <optional>
#include <set>

#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"

class QTabWidget;
class QVBoxLayout;
class QTextBrowser;

class QLineEdit;
class QToolButton;
class QScrollArea;

namespace geryon::program {
class AddressFactory;
}

namespace geryon::ui {

class EmptyStack;
class MainWindow;
class ScriptHost;

/// What a link of a script's output says: "space:offset" (hex) as gy.ui gives one, or
/// "text:<token>" for what reads as an address in printed text, in the program's default space.
[[nodiscard]] std::optional<program::Address> address_of_link(const program::AddressFactory& spaces, const QString& link);

/// The Script Output panel: a tab for each script run, named for its script, holding what
/// the run prints and what it shows through gy.ui (tables that sort and filter, address lists,
/// Markdown) in the order it showed them. An address in its text or its tables is a link that
/// moves the listing to it, in the program that was in front when the run was asked for. Past
/// scripting.output.runs_kept tabs the oldest whose run has ended closes.
class ScriptOutputPanel : public QWidget {
  Q_OBJECT

 public:
  ScriptOutputPanel(settings::Store& store, ScriptHost& host, MainWindow& window, QWidget* parent = nullptr);

  /// The tab of a run, if it has one.
  [[nodiscard]] QWidget* run_page(int id) const;
  /// What a run's tab holds, as text: each block in order, a table as its rows.
  [[nodiscard]] QString run_text(int id) const;
  /// The links in a run's text: what reads as an address, and a traceback's file at its line.
  [[nodiscard]] QStringList run_links(int id) const;
  /// Follows a link of a run: "space:offset" in the run's program.
  void follow(int id, const QString& where);
  [[nodiscard]] QTabWidget* tabs() const { return tabs_; }
  /// Find: the next place the run in front's text has `text`, selected and scrolled to,
  /// from the last one found; on to the start again past its end. False where it has none.
  bool find_next(const QString& text);
  /// The find field, shown and given the keyboard.
  void focus_find();
  /// Scroll Lock: off, a run's tab scrolls to its end as it prints; on (as it starts), what's
  /// shown stays where it is.
  void set_scroll_lock(bool on);
  [[nodiscard]] bool scroll_lock() const { return scroll_lock_; }

 Q_SIGNALS:
  /// A link was followed to an address.
  void followed(program::Address address);

 private:
  struct Page {
    QWidget* page = nullptr;
    QVBoxLayout* blocks = nullptr;
    QTextBrowser* text = nullptr;  ///< the text block being printed to, if the last block is one
    QScrollArea* scroll = nullptr;
    bool error = false;            ///< it shows standard error, in its own block
    QString pending;               ///< what's printed and not yet shown: a line at a time
  };
  void changed(int id);
  void print(int id, const QString& text, bool error);
  void show(int id, const QString& kind, const QString& payload);
  Page* page(int id);
  void add_block(Page& page, QWidget* block);
  void trim();
  void retitle(int id);
  /// The runs' tabs while there are any, else the empty state with Run Script….
  void show_runs();

  settings::Store& store_;
  ScriptHost& host_;
  MainWindow& window_;
  QTabWidget* tabs_ = nullptr;
  EmptyStack* stack_ = nullptr;  ///< the tabs, or with none the empty state
  QLineEdit* find_ = nullptr;
  QToolButton* lock_ = nullptr;
  bool scroll_lock_ = true;
  void scroll_to_end(Page& p);
  std::map<int, Page> pages_;
  std::set<int> closed_;  ///< runs whose tab was closed: what they say after is not shown
};

}  // namespace geryon::ui
