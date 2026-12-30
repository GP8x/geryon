#pragma once

#include <QObject>
#include <QPoint>
#include <QString>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"

namespace geryon::program {
struct Symbol;
}
namespace geryon::changeset {
struct ChangeSet;
class Value;
}

namespace geryon::ui {

class ListingView;
class MainWindow;
class ProgramDocument;
class SymbolTreePanel;
struct Prompt;

/// The Symbol Tree's commands (the SymbolTreePlugin's actions): Create Namespace, Class,
/// Library and External Location; Convert to Class; Pin and Clear Pinned Symbol; Cut and Paste
/// into a namespace; Edit External Location and Set External Program; Go To, Rename and Delete.
/// Each acts on the tree's selected rows while its menu is open or it has the keyboard, else at
/// the listing's cursor: the symbol there, or the external location its code unit refers to.
/// Every change is a ChangeSet op, so the AI, scripts and the CLI have them too.
class SymbolTreeCommands : public QObject {
  Q_OBJECT

 public:
  using ViewOf = std::function<ListingView*()>;
  using DocumentOf = std::function<std::shared_ptr<ProgramDocument>()>;
  SymbolTreeCommands(settings::Store& store, MainWindow& window, SymbolTreePanel& tree, ViewOf view, DocumentOf document);
  ~SymbolTreeCommands() override;

  /// The tree's menu, from ui.menu.symbol_tree: the commands that apply to its rows.
  void show_menu(QPoint global);
  /// For tests: the next question's answer, in place of a prompt, card or pick; an empty one
  /// cancels. Create and Edit External Location take four in turn (library, label, address,
  /// library's program path), Create External Location a fifth ("function" makes it one); Set
  /// External Program a program's path, or "(none)".
  void answer_next(const QString& text) { answers_.push_back(text); }
  /// What Cut holds for Paste: symbol ids.
  [[nodiscard]] const std::vector<std::int64_t>& cut() const { return cut_; }
  /// Whether a command applies to what it would act on now (the menu leaves the rest out).
  [[nodiscard]] bool applies(const QString& id) const;
  /// The last command's failure, as the status bar or the prompt said it; empty when it worked.
  [[nodiscard]] const QString& last_error() const { return last_error_; }

 private:
  void add_commands();
  /// The rows, while the menu is open or the tree has the keyboard.
  [[nodiscard]] bool on_tree() const;
  [[nodiscard]] std::vector<const program::Symbol*> targets() const;
  [[nodiscard]] const program::Symbol* single_target() const;
  /// Where Create Namespace and Create Class make one: the namespace, class, library or function
  /// at the row (a label's own), else the global namespace.
  [[nodiscard]] std::int64_t parent_for_new() const;
  /// Where Paste moves what was cut: the same, at the current row.
  [[nodiscard]] std::int64_t paste_into() const;
  /// The library of an external location (its nearest), or the library itself.
  [[nodiscard]] const program::Symbol* library_of(const program::Symbol& s) const;
  [[nodiscard]] bool is_namespace_kind(const program::Symbol& s) const;
  [[nodiscard]] bool is_code_symbol(const program::Symbol& s) const;
  [[nodiscard]] QString unique_name(const QString& base, std::int64_t parent, bool library) const;

  void go_to();
  void rename();
  void remove();
  void create_namespace(bool as_class);
  void create_library();
  void external_location(bool create);
  void set_external_program();
  void convert_to_class();
  void pin(bool pinned);
  void cut_symbols();
  void paste();

  /// The next answer given in advance, else the prompt's value; "" for Cancel.
  QString ask(const Prompt& prompt);
  /// Asks until `act` takes the value, what it refuses said under the field; an answer given in
  /// advance is tried once. The outcome is reported.
  void ask_until_done(Prompt prompt, const std::function<QString(const QString&)>& act);
  /// What a symbol is, in a question: label, function, namespace, class or library.
  [[nodiscard]] QString kind_of(const program::Symbol& s) const;
  /// Applies it, selecting what it made in the tree once the tree shows it. The failure, if any.
  QString apply(const changeset::ChangeSet& cs, std::vector<changeset::Value>* results = nullptr);
  void report(const QString& failure);

  settings::Store& store_;
  MainWindow& window_;
  SymbolTreePanel& tree_;
  ViewOf view_;
  DocumentOf document_;
  std::vector<QString> answers_;
  std::vector<std::int64_t> cut_;
  bool menu_open_ = false;
  QString last_error_;
};

}  // namespace geryon::ui
