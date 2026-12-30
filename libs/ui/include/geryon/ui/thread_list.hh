#pragma once

#include <QListWidget>
#include <QPointer>
#include <QString>
#include <QStringList>

#include <functional>
#include <memory>
#include <set>
#include <vector>

#include "geryon/ui/text_filter.hh"

class QKeyEvent;
class QLineEdit;
class QMouseEvent;
class QTimer;

namespace geryon::ui {

class ItemMenu;
class AiWork;
class EmptyStack;
class MainWindow;

/// The Assistant's threads, as History and the AI layout's Threads panel list them: the AI's work
/// running first (agent turns and batches, with how far each is), then the threads pinned, those
/// about the function in front, and the rest by the day they were last talked in. A thread, or a
/// running agent turn, opens in the conversation; a batch asks for Runs.
class ThreadList : public QListWidget {
  Q_OBJECT

 public:
  /// Whether the thread being opened was clicked on: the keyboard stays in the list then, to go
  /// on through it; Enter goes on to the conversation.
  [[nodiscard]] bool by_mouse() const { return by_mouse_; }
  ThreadList(AiWork& work, MainWindow& window, QWidget* parent = nullptr);

  /// Drawn again as the work goes while `watched` shows (itself by default; its panel's, where
  /// an empty state stands in for it).
  void set_watched(QWidget* watched) { watched_ = watched; }
  /// The function in front, whose threads come after the pinned ones (the composer's chip).
  void set_here(std::function<QString()> here) { here_ = std::move(here); }
  /// Only the threads whose title, program or functions hold `text` (the running work stays).
  void set_filter(TextFilter filter);
  /// Filled again, as the threads and the work are now.
  void refresh();
  /// The same once what's changing settles, if it's on show then.
  void refresh_soon();
  /// The threads listed, past the headings and the running work.
  [[nodiscard]] int thread_count() const;
  /// The row'th of them.
  [[nodiscard]] QListWidgetItem* thread_item(int row) const;
  /// What it lists, headings too ("Running", "Pinned", a title …), for tests.
  [[nodiscard]] QStringList rows() const;
  /// The running work's rows ("Agent: name the parser", its line under it), for tests.
  [[nodiscard]] QStringList running_rows() const;
  /// How many threads there are, before the filter.
  [[nodiscard]] int total() const { return total_; }
  /// A thread's right-click menu: Rename…, Pin (Unpin), Delete….
  void fill_menu(ItemMenu& menu, int row);
  /// Rename… (asking for the title), Pin or Unpin, Delete… (asking first): false if it didn't.
  bool rename(int row);
  bool pin(int row);
  bool remove(int row);
  /// Opens the row'th thread in the conversation.
  bool open(int row);

 Q_SIGNALS:
  /// A thread opened in the conversation.
  void thread_opened();
  /// A batch's row: its run, in Runs.
  void runs_asked();
  /// Filled: how many threads there are in all, and whether anything shows.
  void filled(int total, bool shown);

 protected:
  void mousePressEvent(QMouseEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  /// F2 renames the thread where its title is; Delete asks, and deletes it.
  void keyPressEvent(QKeyEvent* event) override;

 private:
  bool by_mouse_ = false;
  bool on_button_ = false;  ///< the press under way was on a row's pin or ⋯
  QPointer<QLineEdit> edit_;
  void activate(QListWidgetItem* item);
  /// The rows as they're to be: those there already take what changed; others take their place.
  void settle(std::vector<std::unique_ptr<QListWidgetItem>> made, const std::set<const QListWidgetItem*>& chosen);
  /// A thread's place among the threads; -1 for a heading or running work.
  [[nodiscard]] int thread_row(const QListWidgetItem* item) const;
  void open_menu(int row, QPoint global);
  void edit_title(int row);

  AiWork& work_;
  MainWindow& window_;
  TextFilter filter_{QString(), "contains", false};
  std::function<QString()> here_;
  int total_ = 0;
  QTimer* later_ = nullptr;  ///< a refresh, once the work's events settle
  QWidget* watched_ = nullptr;
};

/// The AI layout's left panel: the threads, with + for a new one.
class ThreadsPanel : public QWidget {
  Q_OBJECT

 public:
  ThreadsPanel(AiWork& work, MainWindow& window, QWidget* parent = nullptr);
  [[nodiscard]] ThreadList* list() const { return list_; }

 Q_SIGNALS:
  /// A thread opened or made: the conversation shows it.
  void thread_opened();
  void runs_asked();

 protected:
  void showEvent(QShowEvent* event) override;

 private:
  ThreadList* list_ = nullptr;
  EmptyStack* stack_ = nullptr;
  QLineEdit* filter_ = nullptr;
};

}  // namespace geryon::ui
