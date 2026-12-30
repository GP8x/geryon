#pragma once

#include <QDateTime>
#include <QStringList>
#include <QWidget>

#include <functional>
#include <vector>

#include "geryon/project/recent.hh"

class QGridLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QScrollArea;
class QVBoxLayout;

namespace geryon::ui {

class CommandRegistry;

/// Where the recent-projects list comes from and goes (apps/common: Geryon's list plus
/// Ghidra's). Kept as functions so libs/ui needn't find Ghidra itself.
struct RecentProjectsService {
  std::function<std::vector<project::RecentProject>()> list;
  std::function<void(const project::Locator&)> remember;
  std::function<void(const project::Locator&)> forget;
};

/// What the start page knows of a project, kept beside it (its .geryon folder, ui/start.json) as
/// it's used in Geryon: none of it for a project only Ghidra has opened.
struct ProjectFacts {
  QDateTime opened;            ///< last opened here
  int programs = -1;           ///< how many programs it holds; -1 not known
  QStringList architectures;   ///< of the programs opened here: "x86-64", "ARM"
  QStringList formats;         ///< "ELF", "PE"
  QStringList recent;          ///< the programs last opened, newest first: their names
  struct Place {
    QString program;  ///< its path in the project; empty: none
    QString name;     ///< the program's name
    QString where;    ///< "parse_record+0x30"
    QString address;  ///< to go to
    QDateTime at;
  } last;  ///< where work stopped: the program in front and its cursor
  bool settings_told = false;  ///< what the project sets has been pointed out, once
};
[[nodiscard]] ProjectFacts read_project_facts(const project::Locator& project);
void write_project_facts(const project::Locator& project, const ProjectFacts& facts);
/// A program's architecture as the cards name it: "x86-64", "ARM", "AARCH64" (from its language id).
[[nodiscard]] QString architecture_of(const QString& language_id);
/// Its format, short: "ELF" from "Executable and Linking Format (ELF)".
[[nodiscard]] QString format_of(const QString& executable_format);
/// When, in words: "today", "yesterday", "3 days ago", "last week", "2 weeks ago", "in March".
[[nodiscard]] QString when_words(const QDateTime& then, const QDateTime& now);

/// The start page, while no program is open: the wordmark and the ways to start at the left, with
/// a drop target; at the right, where work stopped last, the recent projects as cards, and the keys
/// worth knowing.
class WelcomePage : public QWidget {
  Q_OBJECT

 public:
  WelcomePage(CommandRegistry& commands, RecentProjectsService recent, QWidget* parent = nullptr);

  /// Reads the recent list and each project's facts again.
  void refresh();
  /// The keys worth knowing as the keymap binds them now; `keymap` names it.
  void refresh_keys(const QString& keymap);
  /// For tests: the cards shown, by project name.
  [[nodiscard]] QStringList cards() const;
  /// For tests: what the "pick up where you left off" card says; empty when it's hidden.
  [[nodiscard]] QString left_off() const;

 Q_SIGNALS:
  /// A recent project was chosen; `path` is its .gpr.
  void open_requested(const QString& path);
  /// Continue: the project, then the program at the address.
  void continue_requested(const QString& project, const QString& program, const QString& address);
  /// Files dropped on the page: projects, archives or binaries.
  void files_dropped(const QStringList& paths);

 protected:
  void dragEnterEvent(QDragEnterEvent* event) override;
  void dropEvent(QDropEvent* event) override;
  bool eventFilter(QObject* watched, QEvent* event) override;
  void showEvent(QShowEvent* event) override;

 private:
  void fill_cards();
  /// The keys worth knowing, as many in a row as show whole in the room there is.
  void place_keys();
  QWidget* card(const project::RecentProject& r, const ProjectFacts& facts);

  CommandRegistry& commands_;
  RecentProjectsService recent_;
  std::vector<std::pair<project::RecentProject, ProjectFacts>> projects_;
  QWidget* left_off_ = nullptr;
  QLabel* left_off_text_ = nullptr;
  QPushButton* continue_ = nullptr;
  ProjectFacts::Place left_off_place_;
  QString left_off_project_;
  QLineEdit* filter_ = nullptr;
  QGridLayout* cards_ = nullptr;
  QLabel* none_ = nullptr;
  QLabel* keys_title_ = nullptr;
  QWidget* keys_card_ = nullptr;
  QGridLayout* keys_ = nullptr;
  std::vector<std::pair<QWidget*, QWidget*>> worth_;  ///< each key's words and its caps
  std::size_t keys_a_row_ = 0;
  QWidget* drop_ = nullptr;
  QWidget* left_ = nullptr;
  QScrollArea* scroll_ = nullptr;
  int columns_ = 2;
  QString keymap_;
};

}  // namespace geryon::ui
