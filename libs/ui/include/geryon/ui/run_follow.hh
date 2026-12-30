#pragma once

#include <QMetaObject>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QStringList>

#include <optional>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/ui/ai_facts.hh"

class QTimer;

namespace geryon::ui {

class AiWork;
class ListingView;
class MainWindow;
struct AiChat;
struct AiChatEntry;

/// A finding an agent reported as it went (its report_finding call): a few words, what it found,
/// the function, and the addresses of the C lines it rests on.
struct RunFinding {
  QString title, text, function;
  QStringList addresses;
};
/// The finding a tool call reports, if it's one.
[[nodiscard]] std::optional<RunFinding> finding_of(const AiChatEntry& entry);
/// What a tool call is about, in words a program can find ("parse_record", "00101190"): the
/// function its result names, else its function, target or address argument; empty for none.
[[nodiscard]] QString subject_of(const AiChatEntry& entry);

/// The AI layout's code following the run: while the thread in front has an agent turn going, the
/// function it works on is shown in the window's listing (and so in its decompiler and graph), and
/// the lines of its latest finding are lit in the decompiler. Going to another function yourself
/// stops it; the strips' chip (and toggle()) goes back and follows again. A new run follows.
class RunFollower : public QObject {
  Q_OBJECT

 public:
  RunFollower(AiWork& work, MainWindow& window);
  /// Only in the AI layout.
  void set_active(bool on);
  [[nodiscard]] RunFollow state() const;
  /// Following, or stopped; resumed, it goes back to the run's function.
  void toggle();
  /// Whether there's a run to follow.
  [[nodiscard]] bool has_run() const { return !run_.isEmpty(); }
  /// The run's function, as last found (its entry).
  [[nodiscard]] std::optional<program::Address> function() const { return function_; }

 private:
  void update();
  /// The front listing's cursor, watched for going elsewhere.
  void watch();
  void show_state();

  AiWork& work_;
  MainWindow& window_;
  bool active_ = false;
  bool following_ = true;
  bool moving_ = false;  ///< the listing moved by this, not by you
  QString run_;          ///< the run followed
  QString program_;      ///< its program's path
  std::optional<program::Address> function_;
  std::vector<program::Address> cited_;
  QPointer<ListingView> watched_;
  QMetaObject::Connection cursor_;
  QTimer* later_ = nullptr;
};

}  // namespace geryon::ui
