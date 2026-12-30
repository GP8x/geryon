#pragma once

// A type editor's evidence pane: under the table, the accesses the search
// found (each read, write or reference with its function, line and C), the fields the undefined
// bytes could have (or an enum's values not among its own), and the values of the type's
// instances. Its tab shows it what to show; it says what's chosen.

#include <QString>
#include <QStringList>
#include <QWidget>
#include <functional>
#include <set>
#include <utility>
#include <vector>

#include "geryon/edit/evidence.hh"

class QComboBox;
class QLabel;
class QPushButton;
class QSortFilterProxyModel;
class QStandardItemModel;
class QTableView;
class QTableWidget;
class QTabWidget;

namespace geryon::ui {

class EvidencePane : public QWidget {
  Q_OBJECT

 public:
  explicit EvidencePane(bool enum_mode, QWidget* parent = nullptr);

  /// What to show: the accesses (`origin` says whose), read against the staged type.
  struct Shown {
    std::vector<edit::TypeAccess> accesses;
    std::vector<int> origin;  ///< by access: 1 the search, 2 Auto Create's trace, 3 both
    edit::EvidenceReading reading;
    std::vector<QString> member;  ///< by access: the member it's in, or empty
    QString status;
    bool more = false;      ///< a More button: functions past the cap
    bool running = false;
    std::function<QString(program::Address)> function_name;
    std::function<QString(const edit::TypeSpec&)> type_name;
    std::function<QString(std::int64_t)> value_name;  ///< an enum's value's name, if it has one
    bool hex = true;
  };
  void show_evidence(Shown shown);
  /// Only accesses starting in these byte ranges (or of these union members): none is all.
  void set_filter(std::vector<std::pair<std::int64_t, std::int64_t>> ranges, std::set<int> members);

  /// The Values tab: a column an instance, a row a member.
  struct Values {
    QStringList instances;
    QStringList members;
    std::vector<std::vector<QString>> cells;  ///< [member][instance]
    QString note;  ///< why there's none
  };
  void show_values(Values values);
  [[nodiscard]] bool values_shown() const;

  /// The programs an archive's type is found in, to take the evidence from.
  void set_programs(const QStringList& names, int current);

  /// The access a row of the Accesses table is, or -1.
  [[nodiscard]] int current_access() const;
  /// Ask AI shown (the AI's on) or not.
  void set_ai_available(bool on);

 Q_SIGNALS:
  /// An access double-clicked: its function's decompiler at the line.
  void open_access(int index);
  void take_suggestion(int index);
  void take_all();
  void more_wanted();
  void program_chosen(int index);
  /// The Values tab shown: it reads the instances then.
  void values_wanted();
  void instances_wanted();
  /// Ask AI.
  void ask_ai();

 private:
  void fill_accesses();
  void fill_suggestions();

  bool enum_ = false;
  Shown shown_;
  std::vector<std::pair<std::int64_t, std::int64_t>> ranges_;
  std::set<int> members_;
  QLabel* status_ = nullptr;
  QComboBox* programs_ = nullptr;
  QPushButton* more_ = nullptr;
  QPushButton* take_all_ = nullptr;
  QPushButton* ask_ai_ = nullptr;
  QTabWidget* tabs_ = nullptr;
  QStandardItemModel* accesses_ = nullptr;
  QSortFilterProxyModel* sorted_ = nullptr;
  QTableView* access_view_ = nullptr;
  QTableWidget* suggestions_ = nullptr;
  QTableWidget* values_ = nullptr;
  QLabel* values_note_ = nullptr;
};

}  // namespace geryon::ui
