#pragma once

#include <QPointer>
#include <QWidget>

#include <optional>
#include <string>

#include "geryon/ai/probe.hh"

class QAction;
class QComboBox;
class QVBoxLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QTimer;

namespace geryon::ui {

class AiHost;
class AiTrustCard;
class MainWindow;

/// The Assistant before any profile exists: connect a model where you'd ask. An endpoint (its
/// badge says how far its requests go), a model from what it lists and an optional key; what it
/// can do, checked, as a list; Use This Profile saves it as the chat's and the batches' profile,
/// named after its host, the key in the Secret Service. This machine's and trusted hosts' are
/// checked as typing stops; another host's when you ask and it's allowed, and a private address
/// can be trusted from here. The full editor stays in Settings.
class AiSetupCard : public QWidget {
  Q_OBJECT

 public:
  AiSetupCard(AiHost& host, MainWindow& window, QWidget* parent = nullptr);
  ~AiSetupCard() override;

  [[nodiscard]] QLineEdit* endpoint() const { return endpoint_; }
  [[nodiscard]] QComboBox* model() const { return model_; }
  [[nodiscard]] QLineEdit* key() const { return key_; }
  /// Lists the endpoint's models, then probes the model chosen: Test, Test Again.
  void test();
  /// Trusts the endpoint's host in every project, as its link under a private address does.
  void trust_host();
  /// Saves the profile and makes it the chat's and the batches'; false, saying why, if it can't.
  bool use();
  /// What the checks say, "Name: what" a line (for tests).
  [[nodiscard]] QStringList checks() const;

 Q_SIGNALS:
  /// A test finished, or stopped where it couldn't go on.
  void tested();

 private:
  /// Use This Profile, held until there is an endpoint and a model, and saying which is missing.
  void update_use();
  void endpoint_edited();
  void probe();
  void show_checks();
  void finish();
  [[nodiscard]] ai::Profile trial(const std::string& model) const;
  [[nodiscard]] std::string url() const;

  AiHost& host_;
  MainWindow& window_;
  QLineEdit* endpoint_ = nullptr;
  QAction* reach_ = nullptr;
  QComboBox* model_ = nullptr;
  QLineEdit* key_ = nullptr;
  QWidget* checks_box_ = nullptr;
  QVBoxLayout* checks_ = nullptr;
  QPushButton* test_ = nullptr;
  QPushButton* use_ = nullptr;
  AiTrustCard* asking_ = nullptr;  ///< the question before a test goes to another host
  QWidget* private_ = nullptr;
  QTimer* typing_ = nullptr;
  /// What was checked: the listing (its models and how long it took, or why not), then the probe.
  std::optional<QString> reached_;
  QString unreached_;
  bool probing_ = false;
  std::optional<ai::Capabilities> found_;
  QString probe_error_;
  int asked_ = 0;  ///< the newest test's number: older answers are dropped
};

}  // namespace geryon::ui
