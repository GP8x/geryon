#pragma once

#include <QObject>
#include <QPointer>
#include <memory>
#include <vector>

#include "geryon/listing/patches.hh"
#include "geryon/settings/store.hh"



namespace geryon::ui {

class ChipButton;
class ListingView;
class ProgramDocument;
class TablePanel;
struct TableRows;

/// The Patches panel: the program's patches in the shared table, worked out each time
/// from its bytes and joined to their records, with its Unrecorded chip (patches.unrecorded),
/// Revert, Note, Export (a ChangeSet, or an x64dbg .1337 file) and Apply a Patch File, which shows
/// what it will change first.
class PatchesPanel : public QObject {
  Q_OBJECT

 public:
  PatchesPanel(settings::Store& store, TablePanel& panel, QObject* parent = nullptr);
  ~PatchesPanel() override;

  /// The table's rows for the view in front.
  [[nodiscard]] TableRows rows(ListingView& view, std::shared_ptr<ProgramDocument> document);
  [[nodiscard]] const std::vector<listing::PatchRow>& patches() const { return *rows_; }

  /// The selected rows' bytes put back, one step: what was there before a recorded patch, the
  /// file's bytes where none explains it. What it did, or why not.
  QString revert_selected();
  /// The selected recorded patch's note set to `note`.
  QString set_note(const QString& note);
  /// The rows (the selected ones, else all) written to `path`: a ChangeSet, or a .1337 file.
  QString export_to(const QString& path, bool x64dbg, bool selected_only);
  /// A .1337 file or a ChangeSet applied as one step; `confirm` is asked with what it will change
  /// (the window's dialog; tests answer it themselves).
  QString apply_file(const QString& path, const std::function<bool(const QString& summary)>& confirm);

 Q_SIGNALS:
  /// Something to say in the status bar.
  void message(const QString& text);
  /// The Unrecorded chip was turned on or off: the table is wanted again.
  void filter_changed();

 private:
  [[nodiscard]] std::vector<const listing::PatchRow*> selected() const;
  /// set_note's work: "" once kept, else why not.
  QString write_note(const QString& note);
  /// apply_file, with `confirm` told how many changes the file makes too.
  QString apply_counted(const QString& path, const std::function<bool(const QString& summary, std::size_t count)>& confirm);
  void edit_note();
  void export_menu();
  void import_file();

  settings::Store& store_;
  TablePanel& panel_;
  ChipButton* unrecorded_ = nullptr;
  QPointer<ListingView> view_;
  std::shared_ptr<ProgramDocument> document_;
  std::shared_ptr<std::vector<listing::PatchRow>> rows_ = std::make_shared<std::vector<listing::PatchRow>>();
};

}  // namespace geryon::ui
