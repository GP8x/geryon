#pragma once

#include <QFont>
#include <QFrame>
#include <QStringList>
#include <QUrl>

#include <functional>
#include <optional>

#include <nlohmann/json.hpp>

#include "geryon/ui/answer_blocks.hh"

namespace geryon::ui {

class AnswerView;

/// An action's answer as its card: Explain's sentence, then what it takes, returns, changes and
/// calls, its call-out, and the rest behind More detail; Vulnerabilities' findings by severity,
/// each with the lines it rests on. A head says what it is and how sure. Words are typeset as
/// answers are, with chips and citations; the lines from the program as its code.
class ActionCard : public QFrame {
  Q_OBJECT

 public:
  struct Tools {
    QFont code;
    answer::Resolve resolve;
    answer::Locate locate;
    /// The C of the lines at those addresses, as the thread sent it; none where it didn't.
    std::function<std::optional<QString>(const QStringList& addresses)> excerpt;
  };
  /// `kind`: the action ("explain", "vulnerabilities"); `about`: what it's on ("parse_record").
  /// `answer`: its AiAnswer's id, which its outcomes' links name.
  ActionCard(const QString& kind, const QString& about, const nlohmann::json& answer, Tools tools, int answer_id = 0, QWidget* parent = nullptr);

 Q_SIGNALS:
  void link(const QUrl& url);
  void peek(const QUrl& url, QPoint global);

 private:
  [[nodiscard]] AnswerView* words(const QString& markdown, const QString& name, QWidget* parent);
  void explain(const nlohmann::json& answer, QWidget* body);
  void findings(const nlohmann::json& answer, QWidget* body);
  void triage(const nlohmann::json& answer, QWidget* body);

  Tools tools_;
  int answer_ = 0;
  std::map<int, QStringList> cited_;
};

}  // namespace geryon::ui
