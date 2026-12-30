#pragma once

#include <string>
#include <vector>

#include "geryon/settings/store.hh"
#include "geryon/ui/extensions.hh"
#include "geryon/ui/more_analyzers.hh"

namespace geryon::ui {

/// The extensions' analyzers as an analysis runs them: analyzers as the native ones are,
/// at their priority for what wakes them, each calling its Python on the analysis's thread with
/// the analysis's own view of the program (`path`, its settings in `settings`), its writes the
/// analysis's steps. Made of what the extensions declare now; one named as a native analyzer is
/// left out.
[[nodiscard]] MoreAnalyzers python_analyzers(std::vector<ExtensionAnalyzer> declared, std::string path, settings::Context settings);

}  // namespace geryon::ui
