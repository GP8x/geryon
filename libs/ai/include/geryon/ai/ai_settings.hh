#pragma once

#include <chrono>
#include <string>
#include <string_view>

#include "geryon/base/error.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"

namespace geryon::ai {

namespace keys {
/// The master switch: off, nothing of the AI or MCP shows or opens a connection. A
/// system configuration's lock, or GERYON_DISABLE_AI=1, holds it off whatever the user sets.
inline constexpr settings::Key<bool> enabled{"ai.enabled"};
/// What it leaves on: the application's own AI (chat, actions, the agent), the MCP server, the
/// MCP client, and scripts' gy.ai.
inline constexpr settings::Key<bool> builtin_enabled{"ai.builtin.enabled"};
inline constexpr settings::Key<bool> mcp_server_enabled{"ai.mcp.server.enabled"};
inline constexpr settings::Key<bool> mcp_client_enabled{"ai.mcp.client.enabled"};
inline constexpr settings::Key<bool> scripts_enabled{"ai.scripts.enabled"};
/// What a project lets the AI use: off, the allow-listed profiles, or any; a
/// project narrows the user's, never widens it. A project marked sensitive is off unless it says.
inline constexpr settings::Key<std::string> policy{"ai.policy.mode"};
inline constexpr settings::Key<settings::StringList> policy_profiles{"ai.policy.profiles"};
inline constexpr settings::Key<bool> sensitive{"ai.project.sensitive"};
/// Hosts trusted as the loopback is: no confirmation asked before the first request to them.
inline constexpr settings::Key<settings::StringList> trusted_hosts{"ai.trusted_hosts"};
/// The audit log (a JSON line per request, in the project's sidecar), and whether it keeps the
/// requests' and the answers' bodies.
inline constexpr settings::Key<bool> audit_enabled{"ai.audit.enabled"};
inline constexpr settings::Key<bool> audit_bodies{"ai.audit.bodies"};
/// How requests go: given up connecting, given up when nothing comes, tries, the first wait.
inline constexpr settings::Key<std::chrono::milliseconds> connect_timeout{"ai.request.connect_timeout"};
inline constexpr settings::Key<std::chrono::milliseconds> idle_timeout{"ai.request.idle_timeout"};
inline constexpr settings::Key<std::int64_t> max_attempts{"ai.request.max_attempts"};
inline constexpr settings::Key<std::chrono::milliseconds> backoff{"ai.request.backoff"};
/// What a prompt about a function is given (ai::ContextOptions).
inline constexpr settings::Key<std::int64_t> context_callers{"ai.context.callers"};
inline constexpr settings::Key<std::int64_t> context_callees{"ai.context.callees"};
inline constexpr settings::Key<std::int64_t> context_strings{"ai.context.strings"};
inline constexpr settings::Key<std::int64_t> context_string_length{"ai.context.string_length"};
inline constexpr settings::Key<bool> context_disassembly{"ai.context.disassembly"};
inline constexpr settings::Key<std::string> context_function_form{"ai.context.function_form"};
inline constexpr settings::Key<std::int64_t> context_disassembly_lines{"ai.context.disassembly_lines"};
inline constexpr settings::Key<std::int64_t> context_max_tokens{"ai.context.max_tokens"};
inline constexpr settings::Key<std::int64_t> context_answer_tokens{"ai.context.answer_tokens"};
/// What Ask AI on a type is given.
inline constexpr settings::Key<std::int64_t> context_type_lines_around{"ai.context.type_lines_around"};
inline constexpr settings::Key<std::int64_t> context_type_functions{"ai.context.type_functions"};
/// Whether each run's prompt and answer are kept in the project's sidecar (ai/transcripts).
inline constexpr settings::Key<bool> transcripts{"ai.transcripts"};
/// The profile, or role, the AI's actions on a function use.
inline constexpr settings::Key<std::string> actions_profile{"ai.actions.profile"};
inline constexpr settings::Key<bool> actions_structured{"ai.actions.structured"};
inline constexpr settings::Key<bool> chat_follow_ups{"ai.chat.follow_ups"};
inline constexpr settings::Key<bool> code_lens{"ai.code.lens"};
inline constexpr settings::Key<bool> ghost_enabled{"ai.ghost.enabled"};
inline constexpr settings::Key<bool> batch_one_page{"ai.batch.one_page"};
inline constexpr settings::Key<std::int64_t> review_tab_threshold{"ai.review.tab_threshold"};
inline constexpr settings::Key<std::int64_t> review_confident{"ai.review.confident"};
inline constexpr settings::Key<bool> code_selection_toolbar{"ai.code.selection_toolbar"};
/// The profile, or role, a batch uses.
inline constexpr settings::Key<std::string> batch_profile{"ai.batch.profile"};
/// The chat and the agent: its profile, which context chips attach by themselves,
/// and a run's limits.
inline constexpr settings::Key<std::string> chat_profile{"ai.chat.profile"};
inline constexpr settings::Key<bool> chat_chip_function{"ai.chat.chips.function"};
inline constexpr settings::Key<bool> chat_chip_selection{"ai.chat.chips.selection"};
/// What the navigation tools do: act, while the chat's program is in front; suggest, a
/// button in the chat that does it; off, they aren't offered.
inline constexpr settings::Key<std::string> chat_navigation{"ai.chat.navigation"};
inline constexpr settings::Key<std::int64_t> agent_max_steps{"ai.agent.max_steps"};
inline constexpr settings::Key<std::int64_t> agent_max_tokens{"ai.agent.max_tokens"};
/// Whether a project's own prompts are used.
inline constexpr settings::Key<bool> prompts_project{"ai.prompts.project"};
/// The AI in the graphs: how much code a region's, blocks' or path's prompt has, a
/// card's summary's length, the most cards summarized at once, and the answers' cache.
inline constexpr settings::Key<std::int64_t> graph_context_lines{"ai.graph.context_lines"};
inline constexpr settings::Key<std::int64_t> graph_card_length{"ai.graph.card_length"};
inline constexpr settings::Key<std::int64_t> graph_max_cards{"ai.graph.max_cards"};
inline constexpr settings::Key<bool> graph_cache{"ai.graph.cache"};
inline constexpr settings::Key<std::int64_t> graph_cache_entries{"ai.graph.cache_entries"};
/// Review: whether AI changes wait for it, and where it shows.
inline constexpr settings::Key<bool> review_enabled{"ai.review.enabled"};
/// Translate Strings: whether the AI's translations wait for review too (they apply at
/// once by default), what they're into, and the most strings one run asks about.
inline constexpr settings::Key<bool> review_translations{"ai.review.translations"};
inline constexpr settings::Key<std::string> translate_language{"ai.translate.language"};
inline constexpr settings::Key<std::int64_t> translate_max_strings{"ai.translate.max_strings"};
inline constexpr settings::Key<bool> review_inline_decompiler{"ai.review.inline.decompiler"};
inline constexpr settings::Key<bool> review_inline_listing{"ai.review.inline.listing"};
inline constexpr settings::Key<std::string> review_accept_glyph{"ai.review.inline.accept_glyph"};
inline constexpr settings::Key<std::string> review_reject_glyph{"ai.review.inline.reject_glyph"};
/// The MCP server: the window's Unix socket for geryon-cli mcp, HTTP on the
/// loopback and its port, whether its navigation tools act, how long a draft waits unused before it
/// goes to review by itself, and the clients whose changes apply without review.
inline constexpr settings::Key<bool> mcp_server_socket{"ai.mcp.server.socket"};
inline constexpr settings::Key<bool> mcp_server_http{"ai.mcp.server.http"};
inline constexpr settings::Key<std::int64_t> mcp_server_port{"ai.mcp.server.port"};
inline constexpr settings::Key<std::string> mcp_server_navigation{"ai.mcp.server.navigation"};
inline constexpr settings::Key<std::int64_t> mcp_server_draft_idle{"ai.mcp.server.draft_idle"};
inline constexpr settings::Key<settings::StringList> mcp_server_auto_apply{"ai.mcp.server.auto_apply"};
}  // namespace keys

[[nodiscard]] Result<void> register_settings(settings::Registry& registry);

/// What reaches out: the parts of the AI the master switch's finer toggles name.
enum class Surface { Builtin, McpServer, McpClient, Scripts };

/// Whether the master switch is on: GERYON_DISABLE_AI=1 holds it off, whatever the settings say.
[[nodiscard]] bool ai_enabled(const settings::Store& store);
/// Whether a surface may work: Errc::PermissionDenied saying why not (the master switch, its
/// environment variable, the surface's own toggle).
[[nodiscard]] Result<void> allowed(const settings::Store& store, Surface surface);

/// A project's AI policy, narrowed from the user's (off < allow-listed < any).
enum class Policy { Off, AllowListed, Any };
struct EffectivePolicy {
  Policy policy = Policy::Any;
  settings::StringList profiles;  ///< with AllowListed: the profiles allowed, by name
  std::string by;                 ///< the setting that narrows it, by key; empty for Any
  bool project = false;           ///< the project does, not the user
};
/// The policy as the user (and the system) set it, narrowed by the project's (`context`), which
/// can't widen it; a sensitive project is off unless its own policy says otherwise.
[[nodiscard]] EffectivePolicy effective_policy(const settings::Store& store, const settings::Context& context = {});
/// Whether a profile may be used under a policy: why not, if not.
[[nodiscard]] Result<void> profile_allowed(const EffectivePolicy& policy, std::string_view profile);

}  // namespace geryon::ai
