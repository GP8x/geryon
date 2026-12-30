#pragma once

#include <QString>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "geryon/analysis/pdb_load.hh"
#include "geryon/ui/form_dialog.hh"

class QLabel;
class QPushButton;
class QTreeWidget;
class QVBoxLayout;
class QWidget;

namespace geryon::program {
class Program;
}

namespace geryon::ui {

class Switch;

/// Load PDB (PdbPlugin's Load PDB File) on the form frame: titled for the program it loads
/// symbols into, a state line saying which PDB the program records; the files the store and the
/// search locations hold for it (searched locally or everywhere, matched by GUID and age, by GUID
/// alone or by name alone: Ghidra's Search Local, Search All, Ignore Age and Ignore GUID), or that
/// there's none and what else would find one; what the load applies, Import Source Line Info and
/// whether to record the file in the program's option (off). Warnings say when the program is
/// analyzed already, a PDB is loaded already, or the file chosen doesn't match: Load reads Load
/// anyway then. "Choose a file…" adds one from disk; "Where to look…" edits the store and the
/// search locations.
class LoadPdbDialog : public FormDialog {
  Q_OBJECT

 public:
  struct Where {
    std::string storage;               ///< analysis.pdb.symbol_storage
    std::vector<std::string> search;   ///< analysis.pdb.symbol_search
  };
  LoadPdbDialog(const program::Program& program, Where where, QWidget* parent = nullptr);

  /// The file chosen, if one is.
  [[nodiscard]] std::optional<analysis::PdbFound> chosen() const;
  [[nodiscard]] analysis::PdbLoadOptions options() const;
  [[nodiscard]] const std::vector<analysis::PdbFound>& found() const { return found_; }
  /// For tests: search again with these, and choose the row of `file` if it's there.
  void search(bool local_only, bool ignore_age, bool ignore_guid);
  void choose(const std::filesystem::path& file);
  /// Where to look, as "Where to look…" left it, for the settings.
  [[nodiscard]] const Where& where() const { return where_; }
  [[nodiscard]] bool where_changed() const { return where_changed_; }

 private:
  void fill();
  /// The list, or what stands in its place while nothing's found.
  void update_found();
  void update_warnings();
  /// Searches again as the controls ask.
  void search_again();
  void browse();
  void edit_locations();

  const program::Program& program_;
  Where where_;
  bool where_changed_ = false;
  std::optional<analysis::PdbIdentity> identity_;
  std::vector<analysis::PdbFound> found_;
  QString problem_;  ///< why the file chosen from disk can't be taken, until the next search
  QTreeWidget* list_ = nullptr;
  QWidget* nothing_ = nullptr;    ///< in the list's place while nothing's found
  QLabel* advice_ = nullptr;      ///< in it: what else would find a file
  QPushButton* choose_ = nullptr;  ///< the footer's "Choose a file…", while there's a list
  QWidget* scope_ = nullptr;  ///< local only, or everywhere
  QWidget* match_ = nullptr;  ///< by GUID and age, by GUID, by name
  QWidget* apply_ = nullptr;  ///< the applicator's control
  Switch* source_lines_ = nullptr;
  Switch* record_ = nullptr;
  QVBoxLayout* warnings_ = nullptr;
};

}  // namespace geryon::ui
