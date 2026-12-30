#pragma once

#include <QFrame>
#include <QString>

#include <string>

class QLabel;
class QPushButton;

namespace geryon::ai {
struct Profile;
}

namespace geryon::ui {

class AiHost;

/// The question before anything goes to a host that isn't local or trusted, asked in the thread:
/// what would be sent and where, then Allow for This Project, Use <a local or trusted profile>
/// Instead, Cancel, and Trust <host> in Every Project under them. Allowing gives the project's
/// consent and trusting adds the host, here; the card says which was chosen.
class AiTrustCard : public QFrame {
  Q_OBJECT

 public:
  enum class Answer { Allowed, Trusted, UseInstead, Canceled };
  /// What would send it: a message, a batch's Run, or a test of what the endpoint can do.
  enum class For { Chat, Batch, Test };

  AiTrustCard(AiHost& host, QWidget* parent = nullptr);

  /// Asks about `profile` (a name or a role) for `program` ("this project" where none is named).
  /// False where nothing needs asking: it's local, trusted, or allowed for this project already.
  bool ask(const QString& profile, const QString& program, For sending = For::Chat);
  /// The same about a profile as a form has it, saved or not.
  bool ask(const ai::Profile& profile, const QString& program, For sending);
  /// The host asked about: host[:port], as consent and trust keep it.
  [[nodiscard]] const std::string& host() const { return host_; }
  /// The local or trusted profile offered instead, if one is.
  [[nodiscard]] const QString& instead() const { return instead_; }
  /// Answers it as its buttons do (for tests and keys).
  void answer(Answer a);

 Q_SIGNALS:
  void answered(Answer a);

 protected:
  void resizeEvent(QResizeEvent* event) override;

 private:
  /// Names the host in Trust … in Every Project where there's room for it.
  void fit_trust();
  AiHost& ai_;
  std::string host_;
  QString instead_;
  QLabel* title_ = nullptr;
  QLabel* body_ = nullptr;
  QLabel* endpoint_ = nullptr;
  QLabel* applies_ = nullptr;
  QPushButton* allow_ = nullptr;
  QPushButton* use_ = nullptr;
  QPushButton* cancel_ = nullptr;
  QPushButton* trust_ = nullptr;
};

}  // namespace geryon::ui
