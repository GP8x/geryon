// The import Options dialog's editors, one per loader option kind, as Ghidra's options give
// them: a check box, text fields for strings and numbers, AddressInput for an address,
// a space list for an address space, and a project folder chosen from the project's tree.

#pragma once

#include <QString>

#include <cstddef>
#include <string_view>

#include "geryon/loaders/loader.hh"

class QWidget;

namespace geryon::project {
class Project;
}

namespace geryon::ui {

/// An option as a dialog says it: a title, and what it does in a line. What's stored, and the
/// command line, keep the loader's names.
struct OptionWords {
  QString title;
  QString description;
};
/// `several`: the option is asked for several programs at once.
[[nodiscard]] OptionWords option_words(const loaders::Option& option, bool several = false);

/// Where an option's row goes: a format's own first, in the loader's order (0), then the
/// libraries': the search on disk and what's made of it, then linking what the project has.
[[nodiscard]] std::size_t option_rank(std::string_view name);

/// An editor for `option`, showing its value. `language` gives an address its spaces (null: an
/// address is typed in full); `project` gives a folder its tree.
[[nodiscard]] QWidget* make_option_editor(const loaders::Option& option, const loaders::Language* language, const project::Project& project,
                                          QWidget* parent);

/// The editor's value into `option`; what's wrong with it, if anything (empty when it's taken).
[[nodiscard]] QString take_option_value(QWidget* editor, loaders::Option& option, const loaders::Language* language);

/// A project folder, chosen from the project's tree (DataTreeDialog's CHOOSE_FOLDER): its path,
/// or empty if none was chosen.
[[nodiscard]] QString choose_project_folder(const project::Project& project, const QString& start, QWidget* parent);

}  // namespace geryon::ui
