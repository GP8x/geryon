#pragma once

// Comparison's settings that aren't the window's: the program match's matchers
// and Program Diff's Apply Settings, for the window, scripts and the CLI alike.

#include <cstdint>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/compare/port.hh"
#include "geryon/compare/program_match.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"

namespace geryon::compare {

namespace keys {
inline constexpr settings::Key<bool> match_exact_bytes{"match.exact_bytes"};
inline constexpr settings::Key<bool> match_exact_instructions{"match.exact_instructions"};
inline constexpr settings::Key<bool> match_names{"match.names"};
inline constexpr settings::Key<bool> match_references{"match.references"};
inline constexpr settings::Key<bool> match_calls{"match.calls"};
inline constexpr settings::Key<bool> match_structure{"match.structure"};
inline constexpr settings::Key<std::int64_t> match_min_function_size{"match.min_function_size"};
inline constexpr settings::Key<bool> match_skip_stubs{"match.skip_stubs"};
inline constexpr settings::Key<double> match_confident{"match.confident"};
/// Program Diff's Apply Settings, a choice per kind, and whether Apply goes through the
/// Review panel.
inline constexpr settings::Key<std::string> diff_apply_program_context{"diff.apply.program_context"};
inline constexpr settings::Key<std::string> diff_apply_bytes{"diff.apply.bytes"};
inline constexpr settings::Key<std::string> diff_apply_code_units{"diff.apply.code_units"};
inline constexpr settings::Key<std::string> diff_apply_references{"diff.apply.references"};
inline constexpr settings::Key<std::string> diff_apply_plate_comments{"diff.apply.plate_comments"};
inline constexpr settings::Key<std::string> diff_apply_pre_comments{"diff.apply.pre_comments"};
inline constexpr settings::Key<std::string> diff_apply_eol_comments{"diff.apply.eol_comments"};
inline constexpr settings::Key<std::string> diff_apply_repeatable_comments{"diff.apply.repeatable_comments"};
inline constexpr settings::Key<std::string> diff_apply_post_comments{"diff.apply.post_comments"};
inline constexpr settings::Key<std::string> diff_apply_labels{"diff.apply.labels"};
inline constexpr settings::Key<std::string> diff_apply_bookmarks{"diff.apply.bookmarks"};
inline constexpr settings::Key<std::string> diff_apply_properties{"diff.apply.properties"};
inline constexpr settings::Key<std::string> diff_apply_functions{"diff.apply.functions"};
inline constexpr settings::Key<std::string> diff_apply_function_tags{"diff.apply.function_tags"};
inline constexpr settings::Key<std::string> diff_apply_source_map{"diff.apply.source_map"};
inline constexpr settings::Key<bool> diff_apply_review{"diff.apply.review"};
/// What Diff Against… starts with: the alignment and the kinds diffed.
inline constexpr settings::Key<std::string> diff_align{"diff.align"};
inline constexpr settings::Key<settings::StringList> diff_kinds{"diff.kinds"};
/// What Port carries from the matched functions and data.
inline constexpr settings::Key<bool> port_confident_only{"port.confident_only"};
inline constexpr settings::Key<bool> port_names{"port.names"};
inline constexpr settings::Key<std::string> port_signature{"port.signature"};
inline constexpr settings::Key<settings::StringList> port_comments{"port.comments"};
inline constexpr settings::Key<bool> port_keep_comments{"port.keep_comments"};
inline constexpr settings::Key<bool> port_labels{"port.labels"};
inline constexpr settings::Key<bool> port_tags{"port.tags"};
inline constexpr settings::Key<bool> port_data_labels{"port.data_labels"};
inline constexpr settings::Key<bool> port_data_types{"port.data_types"};
inline constexpr settings::Key<std::string> port_variables{"port.variables"};
}  // namespace keys

[[nodiscard]] Result<void> register_settings(settings::Registry& registry);

/// The matchers' options as the settings have them.
[[nodiscard]] MatchOptions match_options(const settings::Store& store);
/// Port's options as the settings have them.
[[nodiscard]] PortOptions port_options(const settings::Store& store);
/// A comment kind's id (eol, pre, post, plate, repeatable) as apply_comments numbers it, or -1.
[[nodiscard]] int comment_kind_named(std::string_view id);

}  // namespace geryon::compare
