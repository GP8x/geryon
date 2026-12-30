#pragma once

#include <QPointer>
#include <QWidget>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/analysis/table_search.hh"
#include "geryon/changeset/replace.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/search/assembly.hh"
#include "geryon/search/bytes.hh"
#include "geryon/search/instructions.hh"
#include "geryon/search/references.hh"
#include "geryon/search/scalars.hh"
#include "geryon/search/search.hh"
#include "geryon/search/text.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/table_panel.hh"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QMenu;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QStackedWidget;
class QTabBar;
class QTimer;
class QToolButton;

class QAction;

namespace geryon::ui {

class ChipButton;
class ChoiceChip;
class ListingView;
class PanelAbout;
class ProgramDocument;

/// The Search panel: one place for every search of the program in front, by mode:
/// Bytes (hex as written, binary, values, floats, strings in any charset, regular expressions),
/// Text (the listing's fields), Instructions (sequences of instruction text, or code like a
/// selection's), Scalars, References to, Address tables, and Decompiled C. One scope for all:
/// loaded, other or all blocks, within the selection, the cursor's block or function, or another
/// tab's results. Each search's matches are a tab: a new search takes the unpinned one, pinned
/// tabs stay; a tab is run again, exported, selected, or combined with another. Searches run a
/// slice at a time on the window's thread; queries are kept per project in the sidecar, and
/// pinned ones come back as tabs, run when looked at.
class SearchPanel : public QWidget {
  Q_OBJECT

 public:
  enum class Mode { Bytes, Text, Instructions, Scalars, References, Tables, Decompiled };
  /// The kinds the panel had before modes, for scripts and tests: the byte formats, instruction
  /// text (a regular expression), and decompiled C.
  enum class Kind { Hex, Binary, String, Regex, Instruction, Decompiled, Assembly };
  /// What a search is kept within, beside its blocks.
  enum class Scope { All, Block, Selection };

  explicit SearchPanel(settings::Store& store, QWidget* parent = nullptr);
  ~SearchPanel() override;

  /// The listing in front; a search of another program is canceled. `sidecar`: the project's,
  /// where the history is kept.
  void set_view(ListingView* view, std::shared_ptr<ProgramDocument> document = nullptr);
  /// Searches as the form says, into the unpinned tab.
  void search();
  void cancel();
  [[nodiscard]] bool running() const { return running_; }
  /// For tests and scripts: fills the form. All searches every block, Block the cursor's, Selection
  /// the selection.
  void set_query(Kind kind, const QString& text, Scope scope = Scope::All);
  /// The mode, and the query field's text.
  void set_mode(Mode mode);
  [[nodiscard]] Mode mode() const;
  void set_text(const QString& text);
  /// The front tab's table (an empty one with no tabs).
  [[nodiscard]] TablePanel& results() const;
  [[nodiscard]] int tab_count() const;
  [[nodiscard]] bool pinned(int tab) const;
  void set_pinned(int tab, bool on);
  /// Shows rows another panel found (the Data Types panel's Find Uses, an address table of the
  /// selection) in a tab of their own, the unpinned one of them, called `title` ("Found" if
  /// none); `hits` are then the Search hits layer while it's in front.
  void show_rows(TableRows rows, const QString& status, const QString& title = {}, program::AddressSet hits = {});
  /// Puts the keyboard in the query field, its text selected.
  void focus_query();
  [[nodiscard]] QString status() const;
  /// The front tab's matches (the Search hits overlay), and the program it searched.
  [[nodiscard]] const program::AddressSet& hits() const;
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document() const { return document_; }
  /// Whether the panel was used after the find bar: F3 then steps through its front tab.
  [[nodiscard]] bool used_last() const { return used_last_; }
  void set_used_last(bool on) { used_last_ = on; }
  /// Goes to the front tab's next (or previous) match from the cursor; false if there's none.
  bool step(bool forward);
  /// Find Similar Code: the selection's instructions as the Instructions mode's pattern.
  void similar_to_selection();
  /// Find This Value: the scalar under the cursor in the Scalars mode, searched.
  void scalar_at_cursor();
  /// Looks for a value written as text (a constant in the C), among the scalars.
  void find_scalar(const QString& text);
  /// References to the cursor's code unit, or the selection, searched.
  void references_to_cursor();
  /// The project's sidecar, where queries are kept; empty: kept nowhere.
  void set_sidecar(const std::string& dir);
  /// The queries kept: each one's mode and text, newest first.
  [[nodiscard]] std::vector<std::pair<Mode, QString>> history() const;

 Q_SIGNALS:
  void activated(program::Address a);
  void picked(program::Address a);
  /// A search ended (finished, failed or canceled).
  void finished();
  /// hits() changed.
  void hits_changed();

 public:
  /// What a tab's search was: enough to run it again.
  struct Query {
    Mode mode = Mode::Bytes;
    QString text;
    search::ByteQuery bytes;
    search::TextQuery words;
    search::SequenceQuery sequence;
    /// Assembly with wildcards (the Instructions mode's third kind).
    bool wild = false;
    search::AssemblyQuery assembly;
    bool similar = false;
    search::InstructionPattern pattern;
    search::ScalarQuery scalars;
    search::ReferenceQuery references;
    analysis::TableQuery tables;
    search::Regions regions = search::Regions::Loaded;
    int within = 0;  ///< the Within choice
    std::optional<program::AddressSet> within_set;
    bool decompiled_case = false;
    /// Text with Replace on: what's renamed or rewritten, not searched.
    bool replace = false;
    changeset::ReplaceQuery replacement;
  };
  /// The Text mode's Replace: on or off, what replaces, and the kinds it looks in (by
  /// changeset::replace_kind_name).
  void set_replace(bool on, const QString& with = {}, const std::vector<changeset::ReplaceKind>& kinds = {});
  /// Applies the front tab's replacements that aren't errors: all of them, or those selected.
  bool apply_replacements(bool selected_only);
  /// Scalars: an equate of that name (asked for if none) on the operands of the rows selected.
  bool set_equate(const QString& name = {});
  /// References to: a DATA reference from each row selected to what it points to, or a pointer
  /// made there (an image-base offset for an image-relative one).
  bool reference_action(bool pointer);

 protected:
  void showEvent(QShowEvent* e) override;
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  struct Tab;
  void build_form();
  void update_form();
  /// The form in use with a program to search, and what the panel says before the first search.
  void show_form();
  /// How many options differ from what they start as, on their button; and all as they start.
  void count_options();
  void reset_options();
  /// What the form asks for now, as one text; the results shown are out of date once that isn't
  /// what it was when they came to the front.
  [[nodiscard]] QString asked() const;
  void update_stale();
  /// Where the query is typed, or its button where there's nothing to type.
  [[nodiscard]] QWidget* query_field() const;
  /// Says how a search went or what's wrong with it, beside what found the results.
  void say(const QString& text);
  void show_heading();
  /// The tabs and Replace's buttons, where there's use for them.
  void update_results_row();
  ChipButton* fold_ = nullptr;
  QWidget* folded_ = nullptr;
  QPushButton* apply_all_ = nullptr;
  QPushButton* apply_chosen_ = nullptr;
  QAction* everywhere_ = nullptr;
  QAction* usual_ = nullptr;
  void update_preview();
  [[nodiscard]] std::optional<Query> query_from_form(QString& error);
  void start(Query query, int tab);
  void step_search();
  void finish_search(bool canceled);
  void search_decompiled(Query query, int tab);
  /// How many matches a tab's search stops at; Show more, in the count's line, runs it again
  /// with room for four times as many.
  [[nodiscard]] std::size_t most_of(const Tab& tab) const;
  void show_more();
  std::size_t next_most_ = 0;
  [[nodiscard]] int tab_for_new_search();
  int add_tab(const QString& title);
  void close_tab(int tab);
  void show_tab(int tab);
  /// A tab to the front, as it is: a pending one isn't run.
  void bring_front(int tab);
  void fill_table(Tab& tab);
  void set_running(bool on);
  void tab_menu(int tab, const QPoint& global);
  void combine(int a, int b, search::Combine how);
  void export_tab(int tab, bool json);
  /// The matches (the selected ones, else all) selected in the listing; with `functions`, the
  /// bodies of the functions they're in.
  void select_in_listing(int tab, bool functions = false);
  void table_action(bool make);
  void remember(const Query& q);
  void load_history();
  void save_history();
  void restore_pinned();
  void set_mask_from_chips();
  [[nodiscard]] std::vector<const search::Match*> selected_matches() const;

  settings::Store& store_;
  QPointer<ListingView> view_;
  std::shared_ptr<ProgramDocument> document_;
  std::string sidecar_;
  bool used_last_ = false;
  // The form.
  ChoiceChip* mode_ = nullptr;
  QLineEdit* text_ = nullptr;
  QPlainTextEdit* lines_ = nullptr;
  QWidget* lines_hint_ = nullptr;
  QToolButton* history_ = nullptr;
  ProgressButton* go_ = nullptr;
  QStackedWidget* options_ = nullptr;
  // Bytes
  QComboBox* format_ = nullptr;
  QComboBox* size_ = nullptr;
  QCheckBox* unsigned_ = nullptr;
  QComboBox* endian_ = nullptr;
  QComboBox* charset_ = nullptr;
  QCheckBox* bytes_case_ = nullptr;
  QCheckBox* escapes_ = nullptr;
  QSpinBox* align_ = nullptr;
  QCheckBox* in_instructions_ = nullptr;
  QCheckBox* in_defined_ = nullptr;
  QCheckBox* in_undefined_ = nullptr;
  QLabel* preview_ = nullptr;
  // Text
  QComboBox* match_ = nullptr;
  QCheckBox* text_case_ = nullptr;
  QCheckBox* whole_word_ = nullptr;
  QComboBox* source_ = nullptr;
  std::vector<std::pair<ChipButton*, std::string>> fields_;
  ChipButton* replace_toggle_ = nullptr;
  QWidget* replace_row_ = nullptr;
  QLineEdit* replace_text_ = nullptr;
  std::vector<std::pair<ChipButton*, std::vector<changeset::ReplaceKind>>> replace_kinds_;
  // Instructions
  QComboBox* instruction_kind_ = nullptr;
  QComboBox* line_match_ = nullptr;
  QSpinBox* gap_ = nullptr;
  QWidget* sequence_options_ = nullptr;
  QWidget* similar_options_ = nullptr;
  QWidget* assembly_options_ = nullptr;
  QCheckBox* code_only_ = nullptr;
  std::vector<std::pair<ChipButton*, search::PatternMask>> masks_;
  QCheckBox* instructions_only_ = nullptr;
  QLabel* pattern_preview_ = nullptr;
  std::optional<search::InstructionPattern> pattern_;
  // Scalars
  QCheckBox* scalars_in_code_ = nullptr;
  QCheckBox* scalars_in_data_ = nullptr;
  QCheckBox* scalars_referenced_ = nullptr;
  // References to
  QSpinBox* ref_align_ = nullptr;
  QCheckBox* ref_pointers_ = nullptr;
  QCheckBox* ref_image_ = nullptr;
  // Address tables
  QSpinBox* table_min_ = nullptr;
  QSpinBox* table_align_ = nullptr;
  QSpinBox* table_skip_ = nullptr;
  // Decompiled C
  QCheckBox* decompiled_case_ = nullptr;
  // The scope.
  QComboBox* regions_ = nullptr;
  QComboBox* within_ = nullptr;
  PanelAbout* heading_ = nullptr;
  QLabel* status_ = nullptr;
  QString said_, shown_for_;
  // The results.
  QTabBar* tabs_ = nullptr;
  QStackedWidget* pages_ = nullptr;
  TablePanel* empty_ = nullptr;
  std::vector<std::unique_ptr<Tab>> tab_data_;
  // The search under way.
  bool running_ = false;
  bool decompiling_ = false;
  std::unique_ptr<search::Search> run_;
  int run_tab_ = -1;
  QTimer* step_timer_ = nullptr;
  // Kept queries, newest first.
  struct Kept {
    Mode mode = Mode::Bytes;
    QString text;
    std::string program;
    bool pinned = false;
    std::string options;  ///< the rest of the query, as JSON
  };
  std::vector<Kept> kept_;
};

}  // namespace geryon::ui
