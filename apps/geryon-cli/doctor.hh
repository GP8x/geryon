#pragma once

#include <vector>

#include "geryon/settings/files.hh"
#include "geryon/settings/store.hh"

namespace geryon::cli {

/// `geryon-cli doctor`: checks the Ghidra install, its natives and specs, the Java fallback,
/// Python and the kernel's sandbox support. Returns 0 when nothing failed.
int run_doctor(const settings::Store& store, const settings::StandardDirs& dirs,
               const std::vector<settings::Diagnostic>& diags, bool json);

}  // namespace geryon::cli
