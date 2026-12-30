#pragma once

#include <QPointer>
#include <QString>
#include <QWidget>

#include <atomic>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "geryon/ai/profile.hh"
#include "geryon/base/error.hh"
#include "geryon/mcp/client.hh"

class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QPlainTextEdit;
class QCheckBox;
class QSpinBox;
class QVBoxLayout;

namespace geryon::ui {
class AiHost;
class AiTrustCard;
}  // namespace geryon::ui

namespace geryon::ui::settings_window {

class AnswerLine;

/// What came of testing an endpoint or a server.
struct Answer {
  enum class State : std::uint8_t { Asking, Works, Failed, Stopped };
  State state = State::Asking;
  QString text;
  QString more;     ///< all there is to say, in its tooltip
  QString setting;  ///< the key of the setting in the way, if one is
  int test = 0;     ///< which test it's of: an answer to one given up isn't shown
};

/// Why what a form holds can't be kept, and the field that's about; none: the whole of it.
struct Fault {
  QString why;
  QWidget* field = nullptr;
};

/// Where a row says what its test came to, and the button that starts it.
struct TestParts {
  QPointer<AnswerLine> line;
  QPointer<QPushButton> button;
};

/// AI ▸ Profiles' own part, from ai.toml: which profile does what, then a card of the profiles,
/// each with its model, endpoint and key. Edit opens a profile's fields in place, Test asks its
/// endpoint what it can do, Set Key keeps a key in the Secret Service (never in a form's field).
class AiProfilesPage final : public QWidget {
  Q_OBJECT

 public:
  AiProfilesPage(AiHost& host, bool editable, QWidget* parent);

  /// A new profile, open for editing; it's kept once saved.
  void add_profile();
  /// Opens a profile's fields under it (closing any other).
  void edit(int at);
  /// The profile open for editing, or -1.
  [[nodiscard]] int editing() const { return editing_; }
  /// Keeps the open profile's fields; false with why shown under the one it's about.
  bool save_edit();
  void cancel_edit();
  /// Takes a profile away, with Undo.
  void remove(int at);
  /// Which profile a role ("chat", "batch", "embed") uses; empty for the first.
  void set_role(const std::string& role, const QString& profile);
  /// Asks for a key and keeps it in the Secret Service under the profile's name.
  void set_key(int at);
  /// The open profile's key is read from an environment variable: `name`, or asked for.
  void use_variable(const QString& name = {});
  /// The open profile has no key.
  void clear_key();
  /// Test: asks the profile's endpoint what it can do, on a thread of its own; probed() follows.
  void probe(int at);
  [[nodiscard]] QString probe_text(int at) const;

 Q_SIGNALS:
  void probed();

 private:
  void rebuild();
  /// The open form's profile, or why it isn't one that can be asked something.
  [[nodiscard]] std::expected<ai::Profile, Fault> form_profile() const;
  /// Says what's wrong in the open form, the keyboard at its field; an empty Fault: nothing is.
  void refuse(const Fault& fault);
  /// Saves `next`; false with the error shown. With `said`, that in a toast, whose Undo is `back`,
  /// put to the profiles as they are by then.
  bool keep(const ai::Profiles& next, const QString& said = {}, std::function<void(ai::Profiles&)> back = {});

  AiHost& host_;
  bool editable_;
  ai::Profiles shown_;  ///< the saved profiles, and one being added
  int editing_ = -1;
  bool adding_ = false;
  std::map<std::string, Answer> probes_;     ///< what the last test said, by profile name
  std::map<std::string, TestParts> tested_;  ///< and where its row says it
  int started_ = 0;                          ///< the tests started so far
  std::optional<std::pair<QString, QString>> go_to_;  ///< the profile, and the control in its row, the keyboard goes to next
  QVBoxLayout* v_ = nullptr;
  QLineEdit* name_ = nullptr;
  QLineEdit* base_url_ = nullptr;
  QLineEdit* model_ = nullptr;
  std::string key_ref_;         ///< where the open form's key is: "secret:<name>", "env:<NAME>", or none
  QLabel* key_state_ = nullptr;  ///< and that, in words
  QPushButton* key_clear_ = nullptr;
  void show_key();
  /// Shows what a test says in the profile's row.
  void show_probe(const std::string& name, Answer answer);
  /// Asks under the profile's row, on the card the chat asks on, before a test goes to a host
  /// that isn't trusted: the test goes on once that's allowed. False where nothing needs asking.
  bool ask_first(const std::string& name, const ai::Profile& profile);
  QPointer<AiTrustCard> asking_;  ///< that question, while it's there
  QSpinBox* concurrency_ = nullptr;
  QCheckBox* ghost_ = nullptr;  ///< may suggest names in the background
  QSpinBox* context_ = nullptr;
  QLineEdit* prices_ = nullptr;
  QPlainTextEdit* extra_body_ = nullptr;
  QPlainTextEdit* headers_ = nullptr;
  QPlainTextEdit* capabilities_ = nullptr;
  QLabel* error_ = nullptr;
};

/// AI ▸ MCP's head: Geryon's own server as it is now (where it listens, its HTTP token, a
/// client's configuration to paste) and the drafts its clients have in progress.
class McpServerCard final : public QWidget {
  Q_OBJECT

 public:
  McpServerCard(AiHost& host, QWidget* parent);
  [[nodiscard]] QString status_text() const;
  [[nodiscard]] QString snippet() const;

 private:
  void refresh();

  AiHost& host_;
  QLabel* status_ = nullptr;
  QLineEdit* token_ = nullptr;
  QPushButton* show_token_ = nullptr;
  QPushButton* copy_token_ = nullptr;
  QPlainTextEdit* snippet_ = nullptr;
  QPushButton* copy_snippet_ = nullptr;
  QLabel* drafts_ = nullptr;
  QPushButton* take_drafts_ = nullptr;
};

/// AI ▸ MCP's foot: the external servers whose tools the chat may use (mcp.toml), each off until
/// it's switched on. Edit opens a server's fields in place; Test connects and lists its tools.
class McpServersCard final : public QWidget {
  Q_OBJECT

 public:
  McpServersCard(AiHost& host, bool editable, QWidget* parent);
  ~McpServersCard() override;

  [[nodiscard]] int count() const { return static_cast<int>(shown_.servers.size()); }
  [[nodiscard]] const mcp::ServersFile& servers() const { return shown_; }
  void add_server();
  void edit(int at);
  [[nodiscard]] int editing() const { return editing_; }
  bool save_edit();
  void cancel_edit();
  void remove(int at);
  /// Offers its tools to the chat, or stops.
  void set_enabled(int at, bool on);
  /// Connects to it on a thread of its own and lists its tools; tested() follows. Again while it's
  /// at it: stops it.
  void test(int at);
  [[nodiscard]] QString test_text(int at) const;

 Q_SIGNALS:
  void tested();

 private:
  void rebuild();
  [[nodiscard]] std::expected<mcp::ServerConfig, Fault> form_server() const;
  void refuse(const Fault& fault);
  bool keep(const mcp::ServersFile& next, const QString& said = {}, std::function<void(mcp::ServersFile&)> back = {});
  /// Gives up a server's test, if one is going, and what the last one said.
  void forget_test(const std::string& name);
  void show_test(const std::string& name, Answer answer);

  AiHost& host_;
  bool editable_;
  mcp::ServersFile saved_;
  mcp::ServersFile shown_;  ///< the saved servers, and one being added
  QString unread_;          ///< why mcp.toml couldn't be read
  int editing_ = -1;
  bool adding_ = false;
  std::map<std::string, Answer> tests_;      ///< what the last test said, by server name
  std::map<std::string, TestParts> tested_;  ///< and where its row says it
  std::map<std::string, std::shared_ptr<std::atomic<bool>>> going_;  ///< the tests going on, by server name: set, one gives up
  int started_ = 0;                                                  ///< the tests started so far
  std::optional<std::pair<QString, QString>> go_to_;                 ///< the server, and the control in its row, the keyboard goes to next
  QVBoxLayout* v_ = nullptr;
  QLineEdit* name_ = nullptr;
  QComboBox* transport_ = nullptr;
  QLineEdit* command_ = nullptr;
  QLineEdit* cwd_ = nullptr;
  QPlainTextEdit* env_ = nullptr;
  QLineEdit* url_ = nullptr;
  QPlainTextEdit* headers_ = nullptr;
  QLineEdit* bearer_ = nullptr;
  QSpinBox* timeout_ = nullptr;
  QLineEdit* always_ = nullptr;
  QLabel* error_ = nullptr;
};

}  // namespace geryon::ui::settings_window
