#pragma once

#include <QObject>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/program/address_set.hh"
#include "geryon/program/program.hh"
#include "geryon/settings/store.hh"

namespace geryon::ui {

class ListingView;
class ProgramDocument;
class TablePanel;
struct TableRows;

/// A program's source files and the lines its addresses came from (the Source Map), indexed
/// once per change for the panel, Open Source and the linked tab.
struct SourceIndex {
  std::map<std::int64_t, program::SourceFile> files;
  std::vector<program::SourceMapEntry> entries;  ///< by base address
  /// The entries whose range holds `a` (a point entry, its address).
  [[nodiscard]] std::vector<const program::SourceMapEntry*> at(program::Address a) const;
  /// The ranges a file's line came from (every line with none).
  [[nodiscard]] program::AddressSet addresses_of(std::int64_t file, std::optional<int> line = std::nullopt) const;
  [[nodiscard]] static SourceIndex read(const program::Program& p);
};

/// The Source Files panel: each source file the program records, as its transforms read
/// it and whether it's there, with how much code came from it. Open Source shows it (Geryon's
/// linked tab, or the editor), Scope to File makes its code the program's scope, Show Lines lists
/// its entries in a Search tab, and Transform… reads it from elsewhere for this program.
class SourceFilesPanel : public QObject {
  Q_OBJECT

 public:
  SourceFilesPanel(settings::Store& store, TablePanel& panel, QObject* parent = nullptr);
  ~SourceFilesPanel() override;

  [[nodiscard]] TableRows rows(ListingView& view, std::shared_ptr<ProgramDocument> document);
  [[nodiscard]] const std::vector<program::SourceFile>& files() const { return *files_; }
  [[nodiscard]] const SourceIndex& index() const { return *index_; }
  /// The selected file, if one is.
  [[nodiscard]] const program::SourceFile* selected() const;
  /// The selected file read from `target` for this program (none: as it was); "" or why not.
  QString transform_selected(const QString& target);

 Q_SIGNALS:
  void message(const QString& text);
  /// Open Source on a file, at its first line with code.
  void open_wanted(const program::SourceFile& file, int line);
  /// Scope to File: the file's code.
  void scope_wanted(const program::AddressSet& set, const QString& label);
  /// Show Lines: its entries as rows for the Search panel.
  void lines_wanted(const QString& status, TableRows rows);

 private:
  settings::Store& store_;
  TablePanel& panel_;
  ListingView* view_ = nullptr;
  std::shared_ptr<ProgramDocument> document_;
  std::shared_ptr<std::vector<program::SourceFile>> files_;
  std::shared_ptr<SourceIndex> index_;
};

}  // namespace geryon::ui
