#pragma once

#include <QString>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "geryon/importer/importer.hh"
#include "geryon/ui/form_dialog.hh"

class QLabel;
class QLineEdit;
class QTreeWidget;
class QWidget;

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class Program;
}
namespace geryon::project {
class Project;
}

namespace geryon::ui {

/// Load Libraries (LoadLibrariesOptionsDialog) on the form frame: a title naming the program, or
/// counting the programs, whose libraries it loads; a state line counting the libraries they name
/// and how many were found; the loader's library options as described rows (the search paths and
/// their editing, the depth, which Ghidra keeps at 1 unoffered, where new libraries are saved, the
/// mirrored layout, linking what the project has); and under a filter each library as the load
/// would find it now (linked, in the project, on disk, another architecture, missing). That is
/// worked out again as an option changes, after the search paths are edited, and on Search again.
/// Nothing loads until Load.
class LoadLibrariesDialog : public FormDialog {
  Q_OBJECT

 public:
  /// A program to load the libraries of: its path in the project, and it as it is now.
  struct Target {
    std::string path;
    const program::Program* program = nullptr;
    listing::ListingModel* model = nullptr;
  };
  LoadLibrariesDialog(project::Project& project, const importer::Importer& importer, std::vector<std::string> default_paths, std::vector<Target> targets,
                      importer::LibraryPlan plan, QWidget* parent = nullptr);
  ~LoadLibrariesDialog() override;

  /// The options as the controls have them (the plan's where they don't parse).
  [[nodiscard]] std::vector<loaders::Option> options() const;
  /// The preview's rows: program, library, how it's found, where.
  [[nodiscard]] const std::vector<std::pair<std::string, importer::LibraryLookup>>& preview() const { return rows_; }
  /// For tests: the option named given a value, the preview worked out now.
  void set_option(const std::string& name, const loaders::Option::Value& value);
  void refresh_preview();

 private:
  /// How an option is shown: a switch, a number, a project folder with Choose…, or the import
  /// dialog's own editor for a kind none of those takes.
  enum class Shown : std::uint8_t { Switch, Number, Folder, Editor };
  /// An option's control: which of the plan's options it shows, and how.
  struct Control {
    std::size_t index = 0;
    Shown shown = Shown::Editor;
    QWidget* widget = nullptr;
  };

  [[nodiscard]] QWidget* option_row_for(std::size_t index);
  /// The search paths' row: where the libraries are looked for on disk, and Edit….
  [[nodiscard]] QWidget* paths_row();
  /// The search paths as Edit… shows them: the project's own, else the defaults.
  [[nodiscard]] std::vector<std::string> search_paths() const;
  /// The name of the program at a project path, for the list's headings.
  [[nodiscard]] QString name_of(const std::string& path) const;
  void fill_list();
  void update_state(qsizetype problems);

  project::Project& project_;
  const importer::Importer& importer_;
  std::vector<std::string> default_paths_;
  std::vector<Target> targets_;
  importer::LibraryPlan plan_;
  std::vector<Control> controls_;
  QWidget* paths_row_ = nullptr;
  QLineEdit* filter_ = nullptr;
  QTreeWidget* list_ = nullptr;
  QLabel* problems_ = nullptr;
  std::vector<std::pair<std::string, importer::LibraryLookup>> rows_;
};

}  // namespace geryon::ui
