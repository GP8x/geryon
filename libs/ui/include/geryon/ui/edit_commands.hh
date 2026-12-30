#pragma once

#include "geryon/fallback/ghidra_scripts.hh"

#include <QObject>
#include <QPoint>
#include <QString>

#include <functional>
#include <memory>
#include <map>
#include <optional>
#include <variant>
#include <vector>

#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/ui/edit_box.hh"

class QAction;
class QWidget;

namespace geryon::edit {
struct TracedVariable;
}
namespace geryon::program {
struct DataTypeRecord;
}
namespace geryon::settings {
class Store;
}

class QLineEdit;

namespace geryon::ui {

class CommandRegistry;
class MainWindow;
class ProgramDocument;
struct Prompt;

/// What Convert shows a number as.
enum class Convert { Hex, SignedHex, Decimal, SignedDecimal, Octal, Binary, Char, Float, Double };

/// Insert Link's annotation for what was typed: {@url …} for an http(s) URL, {@address …}
/// for an address ([space:]hex), {@symbol …} for anything else (Set Comments then writes a name
/// of one symbol as its address); quoted where Annotation would quote it.
[[nodiscard]] QString link_annotation(const QString& what);

/// The Edit menu's commands. They act where the keyboard is: the listing's cursor, or the
/// decompiler's token. Undo, Save and the marks of guesses are here too.
class EditCommands : public QObject {
  Q_OBJECT

 public:
  /// A legacy Ghidra script run on the program in front: its dialog, the program saved and
  /// its version from before kept, then headless Ghidra with the project handed over; what it
  /// prints in the Script Output; the program opened again at Ghidra's new version. False if it
  /// didn't start.
  bool run_ghidra_script(const fallback::GhidraScript& script, bool ask = true);
  /// The last Ghidra script run on the program in front, undone: its version from before back
  /// (Revert Ghidra Script Run); or compared with the program now (Show What the Script Changed).
  void revert_ghidra_script();
  void ghidra_script_changes();
  /// For the GUI test: the dialog's answers given in place of asking.
  struct GhidraScriptAnswers {
    std::vector<std::string> args;
    std::vector<std::pair<std::string, std::string>> properties;
    bool keep = true;
  };
  void set_ghidra_script_answers(std::optional<GhidraScriptAnswers> answers) { ghidra_answers_ = std::move(answers); }
  /// For tests: asked whether the N instructions in a context register's way are cleared and
  /// disassembled again; false changes nothing. Without it they are, said in a toast with Undo.
  void set_context_confirm(std::function<bool(int)> confirm) { confirm_context_ = std::move(confirm); }
  /// Set Language and Compiler without its dialog: saved, changed (natively for another
  /// compiler spec, by Ghidra for another language) and opened again; "" or why not. A language
  /// change only starts here: its job ends later, with the program opened again.
  QString apply_language(const std::shared_ptr<ProgramDocument>& document, const std::string& language, const std::string& compiler);
  /// Revert to Saved Version without its question: the kept version `version` brought back
  /// as the program's next, then opened again; "" or why not. What's unsaved is lost without
  /// asking; if the version can't be brought back, the program opens again as it was saved.
  QString revert_to_saved(const std::shared_ptr<ProgramDocument>& document, int version);
  /// A context register set over instructions: they're cleared and disassembled again
  /// with it, one step, said in a toast with Undo unless `quiet` (the caller says it); "" or why
  /// not.
  QString set_context_over_code(const std::shared_ptr<ProgramDocument>& doc, const std::string& reg, const program::AddressSet& where,
                                std::optional<std::uint64_t> value, bool quiet = false);
  EditCommands(MainWindow& window, CommandRegistry& commands, settings::Store& store);

  /// What can be done now follows the document in front.
  void update();
  /// Retype with the Last Type (Ghidra's Recently Used, Y): the type set last, on data, a member, a
  /// variable or the return at the cursor.
  void retype_last();
  /// The type set last this session: Set Type, a cycle, a favorite, a dropped type, Create
  /// Structure; "" before any.
  [[nodiscard]] const std::string& last_type() const { return last_type_; }
  /// Create Structure (CreateStructureCmd): the listing's selection made a structure, a
  /// new one named in a prompt or an existing one of its shape picked first; false without a
  /// selection there.
  bool create_structure();
  /// The same without the dialog, for tests and scripts: "" or why not.
  /// Add Label: another label at `at` (`ns::name` in a namespace that's there), the
  /// primary one if asked, pinned if asked (AddLabelCmd). What went wrong, else "".
  QString add_label_at(const std::shared_ptr<ProgramDocument>& doc, program::Address at, const QString& name, bool primary, bool pinned);
  /// Set Operand Label: the reference from operand `op` of `from` to `to` shows the label
  /// `name` there (made at `to` if it isn't); an empty name shows the primary again. "" or why not.
  QString set_operand_label_at(const std::shared_ptr<ProgramDocument>& doc, program::Address from, program::Address to, int op, const QString& name);
  /// Expand Block Up (`start`) or Down (`end`): the block at `at` grown so. "" or why not.
  QString expand_block_at(const std::shared_ptr<ProgramDocument>& doc, program::Address at, std::optional<program::Address> start, std::optional<program::Address> end);
  /// Apply Enum: the program's enum `type` (its path) as equates over `ranges`' instructions,
  /// in sub-operands too if asked. How many it set, or why not.
  std::variant<int, QString> apply_enum_at(const std::shared_ptr<ProgramDocument>& doc, const std::string& type, const program::AddressSet& ranges, bool sub_operands);
  /// Create Default Reference: from operand `op` of the code unit at `from` to the memory
  /// address its value names, as the operand's default reference type, primary. "" or why not.
  QString default_reference_at(const std::shared_ptr<ProgramDocument>& doc, program::Address from, int op, program::Address to);
  /// Force Union Field (ForceUnionAction): the union field the access at the decompiler's
  /// cursor reads, chosen from those that fit it, stored as a union facet. `choice` (a field's
  /// name, or "(no field)") instead of asking.
  void force_union_field(QString choice = {});
  /// Create Relative Pointer (CreatePointerRelative; Ghidra's Adjust Pointer Offset): a
  /// typedef of a pointer that points `offset` bytes into a type, named, and the pointer variable at
  /// the decompiler's cursor retyped as it. Asks for them (starting from what the variable's flow
  /// points into) unless `type` is given; an empty name is the default one.
  void relative_pointer(QString type = {}, std::optional<int> offset = std::nullopt, QString name = {});
  /// Edit Structure (EditStructureAction): the structure or union of the function variable
  /// at the listing's cursor (or the return, on the signature), or the one it points to, in its editor.
  void edit_variable_structure();
  /// Auto Set Fallthroughs (FallThroughModel.autoOverride): over `ranges`, each instruction
  /// falling into data has its fall-through set to the next instruction. How many it set.
  std::variant<int, QString> auto_fallthroughs_at(const std::shared_ptr<ProgramDocument>& doc, const program::AddressSet& ranges);
  /// Rename Overlay Space. "" or why not.
  QString rename_overlay_space(const std::shared_ptr<ProgramDocument>& doc, const QString& name, const QString& new_name);
  /// Label History: `at`'s history, every address's with none, newest first: each row its
  /// address, action, label(s), user and date.
  [[nodiscard]] static std::vector<QStringList> label_history_rows(const ProgramDocument& doc, std::optional<program::Address> at);
  QString create_structure_at(const std::shared_ptr<ProgramDocument>& doc, program::Address at, int length, const std::string& name,
                              const std::string& existing = {});
  /// CreateStructureVariableAction.adjustCreateStructureMenuText for where the cursor is: Auto
  /// Create (Class) Structure, or Auto Fill in (Class) Structure on a pointer to one.
  void refresh_auto_structure_title();
  /// Whether a command (by its id) has what it works on where the cursor is now: what it looks at
  /// first itself. A menu leaves out a row that could only say it can't.
  [[nodiscard]] std::function<bool(const QString& id)> offered();

  using Stored = listing::ListingModel::StoredSymbol;

  /// Where an edit happens.
  struct Spot {
    std::shared_ptr<ProgramDocument> document;
    QWidget* host = nullptr;  ///< what an edit box opens over
    QPoint at;                ///< where, in `host`
    program::Address address;  ///< what comments and bookmarks go on
    std::optional<program::Address> named;  ///< what a label edit goes on: none for a local variable
    std::optional<Stored> label;            ///< the stored label there, if any
    int comment_kind = 0;                   ///< the tab a comment box opens on
    const program::Function* function = nullptr;  ///< the function around here
    std::int64_t variable = 0;              ///< the function variable the cursor is on: its symbol
    bool on_return = false;                 ///< the cursor is on the function's return
    /// In the decompiler: what it said, and the local or parameter the cursor is on, and which use.
    std::shared_ptr<const decomp::DecodedFunction> high;
    const decomp::HighSymbol* high_symbol = nullptr;
    int high_varnode = -1;
    /// A constant under the cursor: its value, and where an equate on it goes.
    std::optional<std::int64_t> constant;
    program::Address constant_at;
    int constant_op = -1;
    std::uint64_t constant_hash = 0;
    int constant_bits = 0;
    bool constant_signed = false;
    QString constant_text;  ///< as it's written there: the number, or the equate's name
    /// A structure's or union's field the cursor is on (Rename Field, Retype Field): the type
    /// holding it, and the field's offset there (a union's: its ordinal); whether the cursor is on
    /// its name, where rename goes to it.
    std::optional<std::int64_t> field_holder;
    int field_offset = 0;
    bool on_field_name = false;
    /// A bit-field's token (ClangBitFieldToken): field_offset is its component's ordinal.
    bool field_by_ordinal = false;
    /// The decompiler's token at the cursor.
    std::optional<decomp::CToken> token;
  };

  [[nodiscard]] std::shared_ptr<ProgramDocument> document() const;
  /// Where the next edit goes, or nothing after saying why there's nowhere. The AI's actions act
  /// where it says too.
  [[nodiscard]] std::optional<Spot> spot();
  /// The same without a word, whether or not the program can be changed.
  [[nodiscard]] std::optional<Spot> here() const;
  /// What Edit Structure opens there: the structure or union of the variable, the field or what's
  /// returned, or the one it points to; 0 for none.
  [[nodiscard]] static std::int64_t structure_at(const Spot& spot);
  /// The union Force Union Field is about there; null for none.
  [[nodiscard]] static const program::DataTypeRecord* union_at(const Spot& spot);
  /// How long the pointer is that the variable there holds; 0 where it holds none.
  [[nodiscard]] static int pointer_at(const Spot& spot);
  /// A type the Data Types panel dragged, by its key, dropped at the cursor: in the
  /// listing, data of it there or over the selection (DataDropOnBrowserHandler); on a variable or
  /// the return, in the listing or the decompiler, it's retyped, as Retype would.
  void drop_type(const QString& key);
  /// News: what was done, or is being done.
  void say(const QString& message) const;
  /// What can't be done here, and why: a warning's notice, kept nowhere.
  void refuse(const QString& why) const;
  /// The same of an error: "Couldn't <act>: <why>".
  void refuse(const QString& act, const Error& error) const;
  /// An edit of a program that can't be changed.
  void refuse_change(const ProgramDocument& document) const;
  /// What was tried and failed: an error's notice, kept in the list of tasks.
  void failed(const QString& what, const Error& error) const;
  /// Save Bytes As (ResourceActionsPlugin's, for any bytes): the selection's, else the data at the
  /// cursor, else its memory block, as they are or as the imported file had them.
  /// `path` instead of asking for one (tests, scripts).
  /// Save Image As…: the cursor's image data, as PNG, JPG or BMP by extension; a GIF as its bytes. A path skips the dialog.
  void save_image_as(QString path = {});
  void save_bytes(bool original, QString path = {});
  /// Extract and Import: the same bytes written under the project's .geryon/extracted, named as
  /// Ghidra names them ("<program> <block>[<first>,<last>]"), and imported.
  /// The file it wrote; with `import` false it isn't imported (tests).
  std::filesystem::path extract_and_import(bool import = true);
  /// What Save Bytes and Extract take, and what to call it.
  struct Chosen {
    std::shared_ptr<ProgramDocument> document;
    std::vector<std::pair<program::Address, program::Address>> ranges;
    QString name;
  };
  [[nodiscard]] std::optional<Chosen> chosen_bytes();

 private:
  void disassemble_static();
  /// Why nothing at `at` can be made code, in words: what's there already, or that nothing is.
  [[nodiscard]] static QString why_not_code(const listing::ListingModel& model, program::Address at);
  void recreate_function();
  void create_functions();
  void auto_fallthroughs();
  void clear_flow();
  void stack_depth(bool remove);
  void apply_enum();
  void default_reference();
  void expand_block(bool up);
  void rename_overlay();
  void add_label();
  void set_operand_label();
  void label_history(bool all);
  /// A box for an edit at `spot`, its button doing `act`, or a dialog if editing.style says so.
  /// None while another waits with something typed in it: that one's in front now, to be finished
  /// or canceled first.
  [[nodiscard]] EditBox* make_box(const Spot& spot, const EditBox::Title& title, const QString& act) const;
  /// The function's variable the cursor is on, as the listing shows it.
  [[nodiscard]] static std::optional<program::Variable> variable_at(const Spot& where);
  /// A box's field for a type: what's typed completes to any type with it in its name, and is said
  /// as it's typed when it isn't one.
  QLineEdit* add_type_line(EditBox& box, const std::shared_ptr<ProgramDocument>& doc, const QString& seed) const;
  /// A prompt that opens again, the reason under the field, while `act` refuses what was typed:
  /// the value `act` took, or none for Cancel.
  static std::optional<QString> prompt_until_done(QWidget* parent, Prompt prompt, const std::function<QString(const QString&)>& act);
  /// The listing's cursor on a member of structure or union data: the data's start, the
  /// member's path and type, and an interior selection's length from it.
  struct MemberSpot {
    program::Address top;
    std::vector<int> path;
    std::string type;
    std::optional<int> length;
  };
  [[nodiscard]] std::optional<MemberSpot> member_spot() const;
  /// FillOutStructureCmd on a variable of a decompile, then the structure's editor.
  void run_auto_structure(const std::shared_ptr<ProgramDocument>& doc, const program::Function& function,
                          const std::shared_ptr<const decomp::DecodedFunction>& root, const edit::TracedVariable& var, int varnode);

  void undo();
  void redo();
  void save();
  void edit_label();
  void remove_label();
  void set_primary();
  void toggle_guess();
  void edit_comment();
  /// Ghidra's Delete Comments: the comment the cursor is on, of its kind; in the C, the one the
  /// comment shown comes from.
  void delete_comment();
  /// The comment the cursor is on, if it's on one: where it is and its kind.
  [[nodiscard]] std::optional<std::pair<program::Address, int>> comment_here() const;
  void edit_bookmark();
  void remove_bookmark();
  void edit_signature();
  void create_function();
  /// Makes a function here, without analyzing it yet: what that changed.
  [[nodiscard]] std::optional<db::Changes> make_function();
  void open_function_dialog();
  /// The function dialog at its Stack frame tab (Ghidra's Edit Stack Frame).
  void open_stack_frame();
  /// `page` is a FunctionDialog::Page.
  void open_function_dialog(const Spot& where, const QString& signature, int page = 0);
  void edit_variable_name(const Spot& where);
  void retype();
  /// Auto Create Structure and Auto Fill in Structure: FillOutStructureCmd at the cursor.
  void auto_create_structure();
  /// Make Field: a member the structure doesn't define, or `*(T *)(p + n)`, made a field
  /// of the type it's read or written as; on a pointer that isn't to a structure, Auto Create
  /// Structure is offered.
  void make_field();
  void delete_function();
  void edit_high_name(const Spot& where);
  /// Renames a variable where its name is drawn, or in a box where it isn't: `apply` does it, told
  /// whether it's a guess. `uses` is how often it's named there; 0 where that isn't known.
  void rename_variable(const Spot& where, const QString& name, int uses, const std::function<QString(const QString& typed, bool guess)>& apply);
  void disassemble();
  void clear_code();
  void clear_with_options();
  void set_color();
  void clear_color();
  void set_flow_override();
  void set_fall_through();
  void set_length_override();
  void set_data_type(const Spot& where);
  /// RenameStructFieldTask and RenameUnionFieldTask, and RetypeStructFieldTask and
  /// RetypeUnionFieldTask, on the field a spot is on.
  void rename_field(const Spot& where);
  void retype_field(const Spot& where);
  void cycle_integer();
  /// Cycle: float, double, longdouble (FloatCycleGroup), as cycle_integer.
  void cycle_float();
  /// A type's text applied where a spot is, as Set Type's box applies it; the type remembered
  /// as the last. "" or why not.
  QString apply_type_text(const Spot& where, const std::string& text);
  void remember_type(const std::string& text);
  std::string last_type_;
  QAction* retype_last_ = nullptr;
  void make_array();
  void make_string(const char* type);
  void patch_bytes();
  /// Patch Instruction: a line of assembly, its encodings to choose from, applied as
  /// Ghidra's patchProgram.
  void patch_instruction();
  /// Edit Value: Ghidra's Patch Data, the edit box at the value under the cursor.
  void edit_value();
  /// Translate Strings: the string at the cursor translated by hand, with Edit Value's box
  /// (blank, or the string itself, takes the translation off); the strings in the selection (or
  /// at the cursor) translated by the AI; their translations cleared, or each shown the other way.
  void translate();
  void translate_with_ai();
  enum class Translation { Clear, Toggle };
  void translation(Translation what);
  /// The strings a translation command works on: those starting in the selection, else the one at
  /// the cursor (its address, settings address, text and translation).
  struct StringAt {
    listing::ListingModel::DataUnit unit;
    std::string text;
    std::optional<std::string> translation;
    bool shown = false;
  };
  [[nodiscard]] std::vector<StringAt> strings_here(const Spot& where);
  /// Copy As: the format's text from the Hex tab in front, else the listing, to the
  /// clipboard; Copy Again uses the last format.
  void copy_as(const std::string& id);
  /// Bytes from the clipboard at the cursor: straight away over undefined bytes, after a box
  /// saying what they cover over code or data; in the Hex tab, pending as typed ones.
  void paste();
  /// Labels and comments (markup JSON) pasted at the cursor, as CodeUnitInfoPasteCmd pastes them.
  void paste_markup(const std::string& json, bool labels, bool comments);
  /// Select Bytes (SelectBytesPlugin, folded into the selection): a box at the cursor takes a
  /// length (0x40, 64), "-n" for backwards, or where to end (an address, a name, name+0x20); with a
  /// selection, each range is replaced from its start (or its end, backwards).
  void select_bytes();
  /// Export: its dialog for the program in front, the selection offered.
  void export_program();
  /// Create Offset Table (OffsetTablePlugin): its dialog over the selection, with a preview.
  void offset_table();
  /// The patch of `bytes` at `at` as one step, then what D runs: what went wrong, or nothing.
  QString apply_patch(const std::shared_ptr<ProgramDocument>& doc, program::Address at, const std::vector<std::byte>& bytes);
  std::string last_copy_ = "bytes";
  void edit_reference();
  void add_block();
  void move_block();
  void set_image_base();
  void set_language();
  void revert_saved();
  /// Every tab on `document`, in every window, closed (the program is about to change under
  /// them); without `ask`, unsaved changes go without a question.
  void close_tabs_of(const std::shared_ptr<ProgramDocument>& document, bool ask = true);
  void rename_block();
  void split_block();
  void join_block();
  void remove_block();
  void block_permissions();
  void add_reference();
  void remove_reference();
  void set_register_value();
  /// Set ARM/Thumb for This Function: TMode the other way over its body, its code read again.
  void set_thumb_for_function();
  void upgrade(const std::shared_ptr<ProgramDocument>& document);
  void set_thunk();
  void revert_thunk();
  void override_signature();
  void remove_override();
  void edit_equate();
  void convert(Convert to);
  /// Data Settings (DataSettingsDialog): the data at the cursor's instance settings, or a
  /// selection's in common.
  void data_settings();
  /// Choose Charset: the string (or other data with a Charset setting) at the cursor read in
  /// each charset, the most readable first (the charset picker); the one chosen set as its
  /// Charset, one step of undo.
  void choose_charset();
  /// Default Settings on data: its field's default settings where it's a structure's or union's
  /// component, else its type's.
  void data_default_settings();
  void remove_equate();
  void isolate_variable();
  void commit_parameters();
  void commit_locals();

  MainWindow& window_;
  settings::Store& store_;
  QAction* undo_ = nullptr;
  QAction* auto_structure_ = nullptr;
  QAction* delete_comment_ = nullptr;
  QAction* redo_ = nullptr;
  QAction* save_ = nullptr;
  std::vector<QAction*> edits_;
  std::function<bool(int)> confirm_context_;
  std::optional<GhidraScriptAnswers> ghidra_answers_;
  /// Each program's last Ghidra script run: the version kept from before it.
  std::map<QString, int> ghidra_runs_;
};

}  // namespace geryon::ui
