#pragma once

#include "geryon/base/error.hh"
#include "geryon/edit/overwrite.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"

namespace geryon::analysis {

namespace keys {
inline constexpr settings::Key<settings::StringList> overwrite_analysis{"analysis.overwrite.analysis"};
inline constexpr settings::Key<settings::StringList> overwrite_debug_info{"analysis.overwrite.debug_info"};
inline constexpr settings::Key<settings::StringList> overwrite_analyzers{"analysis.overwrite.analyzers"};
inline constexpr settings::Key<settings::StringList> overwrite_ai{"analysis.overwrite.ai"};
/// How many values analysis replaced each address keeps, the newest.
inline constexpr settings::Key<std::int64_t> overwrite_kept{"analysis.overwrite.kept"};
// Where analyzers look outside the program, in Ghidra's own forms, Ghidra's
// preferences standing in while these are unset.
inline constexpr settings::Key<settings::StringList> debug_file_search{"analysis.debug_files.search"};
inline constexpr settings::Key<std::string> debug_file_storage{"analysis.debug_files.storage"};
inline constexpr settings::Key<std::string> pdb_symbol_storage{"analysis.pdb.symbol_storage"};
inline constexpr settings::Key<settings::StringList> pdb_symbol_search{"analysis.pdb.symbol_search"};
inline constexpr settings::Key<settings::StringList> fid_added{"analysis.function_id.added"};
inline constexpr settings::Key<settings::StringList> fid_inactive{"analysis.function_id.inactive"};
/// Populating a Function ID database from files: the analyzers turned off and on for the
/// files' analysis, as FunctionIDHeadlessPrescript sets them.
inline constexpr settings::Key<settings::StringList> fid_populate_off{"analysis.function_id.populate_off"};
inline constexpr settings::Key<settings::StringList> fid_populate_on{"analysis.function_id.populate_on"};
// Ghidra's development-mode analyzer options, each analyzer's developer_options.
inline constexpr settings::Key<bool> developer_options{"analysis.developer_options"};
/// Analyzers Geryon leaves off where a program's options don't say: Ghidra has them on.
inline constexpr settings::Key<settings::StringList> default_off{"analysis.default_off"};
// Recover Classes: what its dialog starts with, as last chosen; and whether a run waits for
// review before it's applied.
inline constexpr settings::Key<bool> classes_fixup{"analysis.classes.fixup"};
inline constexpr settings::Key<bool> classes_members{"analysis.classes.members"};
inline constexpr settings::Key<bool> classes_signatures{"analysis.classes.signatures"};
inline constexpr settings::Key<bool> classes_thiscalls{"analysis.classes.thiscalls"};
inline constexpr settings::Key<bool> classes_bookmarks{"analysis.classes.bookmarks"};
inline constexpr settings::Key<bool> classes_short_templates{"analysis.classes.short_template_names"};
inline constexpr settings::Key<bool> classes_virtual_inheritance{"analysis.classes.virtual_inheritance"};
inline constexpr settings::Key<bool> classes_library_bases{"analysis.classes.library_bases"};
inline constexpr settings::Key<bool> classes_review{"analysis.classes.review"};
/// Live vtable sync: a virtual function's new signature taken to its slots' definitions
/// and the overrides: "ask" (a banner), "always" or "never".
inline constexpr settings::Key<std::string> classes_vtable_sync{"analysis.classes.vtable_sync"};
}  // namespace keys

[[nodiscard]] Result<void> register_settings(settings::Registry& registry);

/// The overwrite matrix as it's set, at a scope. What doesn't read is left out.
[[nodiscard]] edit::OverwritePolicy overwrite_policy(const settings::Store& store, const settings::Context& context = {});

}  // namespace geryon::analysis
