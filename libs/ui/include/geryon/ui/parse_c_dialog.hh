#pragma once

#include <QString>
#include <QStringList>
#include <atomic>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/cparse/parse_job.hh"
#include "geryon/cparse/parser_profiles.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui_core/tasks.hh"

class QButtonGroup;
class QComboBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QScrollArea;
class QTableWidget;
class QTextBrowser;
class QTimer;
class QTreeWidget;
class QTreeWidgetItem;
class QVBoxLayout;

namespace geryon::compat {
struct Profile;
}
namespace geryon::lang {
class LanguageRegistry;
}
namespace geryon::project {
class Project;
}

namespace geryon::ui {

class ProgramDocument;
class Switch;

/// Parse C Source: a parser profile chosen, edited and parsed, as a task with its progress and
/// Cancel, into the open program, a new archive file or a new project archive. The profiles are
/// listed beside the chosen one's files, include paths, options and path maps; where the parse
/// goes is under them, and what it said under that once it has run. Ghidra's shipped profiles
/// are read-only and copied to the user's own on the first edit; each profile's path maps say
/// where its paths are on this machine; the results say how the parse went in a line, then each
/// message as a row that opens its header at its line, and the rest behind Details.
/// It stays open beside the window, so a header a message names can be opened and edited there.
class ParseCDialog : public FormDialog {
  Q_OBJECT

 public:
  struct Context {
    settings::Store* store = nullptr;
    std::filesystem::path shipped_dir;  ///< Ghidra's profiles (none without an install)
    std::filesystem::path user_dir;     ///< the user's (cparse::user_profiles_dir())
    const lang::LanguageRegistry* languages = nullptr;  ///< for the architecture
    const compat::Profile* profile = nullptr;           ///< what a new archive is made for
    std::shared_ptr<ProgramDocument> program;           ///< the program in front, if any
    project::Project* project = nullptr;                ///< the project, where it's writable
    std::filesystem::path output_dir;  ///< where a parse into a program writes <name>_CParser.out
    /// Shows a file at a line, read-only (a TextFileTab).
    std::function<void(const std::filesystem::path&, int)> open_file;
    /// Where a parse is listed as a task, if anywhere.
    TaskRegistry* tasks = nullptr;
  };
  enum class Target : std::uint8_t { Program, File, Project };

  explicit ParseCDialog(Context context, QWidget* parent = nullptr);
  ~ParseCDialog() override;

  // What the dialog holds, and what it does, as its controls do (for tests and scripts).
  [[nodiscard]] const std::vector<cparse::ProfileEntry>& profiles() const { return profiles_; }
  [[nodiscard]] const std::optional<cparse::ProfileEntry>& current() const { return current_; }
  /// Selects a profile by name and origin; false if there's none.
  bool select(const std::string& name, cparse::ProfileOrigin origin);
  /// The profile as the controls have it, and the job they make.
  [[nodiscard]] cparse::ParserProfile edited_profile() const;
  [[nodiscard]] cparse::ParseJob job() const;
  [[nodiscard]] cparse::ParseMode mode() const;
  /// Edits, as the controls make them (a shipped profile is copied first).
  void set_options(const QString& text);
  void add_file(const QString& path);
  void set_maps(const std::vector<cparse::PathMap>& maps);
  void set_target(Target target, const QString& where = {});
  [[nodiscard]] std::vector<cparse::MissingPath> missing() const;
  /// Starts a parse; false (and why, in the results) where it can't start.
  bool start();
  void cancel();
  [[nodiscard]] bool running() const { return running_; }
  /// What the results say: the line on how it went, the messages, then what's behind Details; and
  /// the outcome of the last parse.
  [[nodiscard]] QString results_text() const;
  [[nodiscard]] const std::optional<Result<cparse::ParseOutcome>>& outcome() const { return outcome_; }
  /// Where the results lead: the messages' files and lines, then Details' links.
  [[nodiscard]] std::vector<std::pair<std::filesystem::path, int>> result_links() const;

 Q_SIGNALS:
  /// A parse ended: done, failed or canceled.
  void finished();

 private:
  struct Run;
  void build();
  /// The chosen profile's parts, in the scrolling pane beside the list.
  [[nodiscard]] QWidget* build_details();
  /// Where the parse goes: a row under the list and its details.
  [[nodiscard]] QWidget* build_destination();
  /// A list of a profile's paths under its heading, with its filter, and its buttons under it.
  QTreeWidget* path_section(QWidget* page, QVBoxLayout* column, const QString& heading, const QString& filter_words, QLineEdit*& filter, bool files);
  void reload_profiles(const std::optional<cparse::ProfileEntry>& select_after);
  /// The chosen row of the list made the profile being edited.
  void choose(QTreeWidgetItem* item);
  void show_profile();
  bool keep_form_ = false;  ///< the profile on show was copied as it was being edited
  void fill_languages();
  /// The compilers of `language` as the compiler's choice, `keep` chosen where it's one of them
  /// (and added where it isn't, with `add_missing`: a profile's own is kept as it is).
  void fill_compilers(const QString& language, const QString& keep, bool add_missing);
  /// An edit to the profile's own content: a shipped one is copied first, then saved soon.
  void edited();
  /// The same for a change in a path list: once the change is whole (a drag takes rows out
  /// before it puts them back).
  void list_edited();
  /// An edit to the maps: kept for the profile, shipped or not.
  void maps_edited();
  void save_now();
  void update_missing();
  void update_state();
  /// The title (how many files go where) and the state line (the profile, its counts and its
  /// architecture).
  void update_header();
  /// The accent button's words, Cancel's staying Close: the profile's edits are kept as they're
  /// made, so there's nothing for it to cancel.
  void set_parse_words(const QString& words);
  void new_profile();
  /// Clear Profile: the profile being edited emptied.
  void clear_profile();
  void duplicate_profile();
  void rename_profile();
  void delete_profile();
  void progress(const cparse::ParseProgress& at);
  /// The parse into `target` is a task in ctx_.tasks too.
  void begin_task(const QString& target);
  void parse_done(Result<cparse::ParseOutcome> outcome, const QString& target_name, const std::filesystem::path& output);
  /// How the parse went, with its mark: an icon by name in a theme color.
  void say_result(const QString& words, const char* glyph, const char* color);
  /// A parser's messages as rows: `raw` is theirs, a line each; `output` the file it parsed.
  void add_messages(const std::string& raw, const std::filesystem::path& output);
  void open_message(const QTreeWidgetItem* item);
  [[nodiscard]] Target target() const;
  /// Whether the program in front can be parsed into.
  [[nodiscard]] bool have_program() const;
  /// Where the parse goes, as the title names it.
  [[nodiscard]] QString destination() const;
  [[nodiscard]] std::vector<cparse::PathMap> table_maps() const;

  Context ctx_;
  std::vector<cparse::ProfileEntry> profiles_;
  std::optional<cparse::ProfileEntry> current_;
  cparse::ProfileExtras extras_;
  bool loading_ = false;
  bool running_ = false;
  bool edit_queued_ = false;
  TaskRegistry::Id task_ = 0;  ///< the parse's, while it runs
  std::optional<Result<cparse::ParseOutcome>> outcome_;
  std::shared_ptr<Run> run_;

  // The profiles.
  QTreeWidget* list_ = nullptr;
  QLineEdit* profile_filter_ = nullptr;
  // The chosen one's parts.
  QScrollArea* pane_ = nullptr;
  QLabel* profile_title_ = nullptr;
  QLabel* origin_ = nullptr;
  QTreeWidget* files_ = nullptr;
  QLineEdit* files_filter_ = nullptr;
  QTreeWidget* includes_ = nullptr;
  QLineEdit* includes_filter_ = nullptr;
  QStringList missing_;  ///< the profile's paths that aren't on this machine, as they're mapped
  QWidget* mode_control_ = nullptr;
  QButtonGroup* mode_group_ = nullptr;  ///< 0 Ghidra-compatible, 1 standards
  Switch* has_architecture_ = nullptr;
  QComboBox* language_ = nullptr;
  QWidget* compiler_box_ = nullptr;  ///< holds the compiler's choice, made again for each language
  QWidget* compiler_control_ = nullptr;
  QStringList compilers_;
  QString compiler_;
  QPlainTextEdit* options_ = nullptr;
  QTableWidget* maps_ = nullptr;
  // Where it goes.
  QButtonGroup* targets_ = nullptr;  ///< by Target
  QLabel* program_note_ = nullptr;
  QWidget* file_box_ = nullptr;
  QLineEdit* file_path_ = nullptr;
  QLineEdit* project_path_ = nullptr;
  // What came of it.
  QFrame* results_rule_ = nullptr;
  QWidget* results_area_ = nullptr;
  QProgressBar* progress_ = nullptr;
  QLabel* status_mark_ = nullptr;
  QLabel* status_ = nullptr;
  QTreeWidget* messages_ = nullptr;
  QPushButton* more_ = nullptr;  ///< Details
  QTextBrowser* results_ = nullptr;
  // The footer's.
  QPushButton* new_ = nullptr;
  QPushButton* duplicate_ = nullptr;
  QPushButton* rename_ = nullptr;
  QPushButton* delete_ = nullptr;
  QPushButton* stop_ = nullptr;
  QTimer* save_timer_ = nullptr;
};

}  // namespace geryon::ui
