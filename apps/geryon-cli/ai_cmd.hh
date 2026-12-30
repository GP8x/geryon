#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/compare/program_match.hh"

namespace geryon::decomp {
struct DecodedFunction;
}
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
struct Function;
}

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct AiArgs {
  std::string action;      ///< profiles, probe, key, chat, tools, action, transcripts, changes
  std::string key_action;  ///< set, forget
  std::string name;        ///< a profile (probe), a key's name (key)
  std::string profile = "chat";  ///< chat: a profile or a role
  std::string profiles_file;     ///< in place of ai.toml in the configuration directory
  std::string project;           ///< a project (.gpr): its AI policy, consent and audit log
  std::vector<std::string> prompt;
  bool fresh = false;      ///< probe: ask again, not the cache
  bool yes = false;        ///< chat: a host that isn't trusted is let without asking
  bool no_stream = false;  ///< chat: the answer whole
  bool json = false;       ///< profiles, probe, action: JSON
  // action
  std::string act;       ///< explain, summarize, name, retype, comment, struct, vulnerabilities
  std::string program;   ///< the program's path in the project
  std::string function;  ///< by name or address
  std::string target;    ///< struct: the variable it's about
  bool apply = false;    ///< apply the proposals ticked (what the AI row allows), and save
  bool all = false;      ///< with --apply: the unticked ones too
  // chat --program
  bool agent = false;    ///< the write tools too: what they change is proposed
  std::vector<std::string> selection;  ///< START-END ranges whose listing goes with the message
  std::string continue_chat;           ///< a kept conversation to carry on
  bool allow_tools = false;            ///< external MCP servers' tools run without asking, this once
  // changes
  std::string run;  ///< an agent turn's run id: its kept changes
  // batch
  std::string on = "default";  ///< default, all, name:TEXT
  int limit = 0;
  std::int64_t max_tokens = 0;
  double max_cost = 0;
  int concurrency = 0;
  std::string resume;         ///< a batch to go on with
  std::string batch_profile;  ///< in place of ai.batch.profile
};

/// geryon-cli ai: the AI profiles, their endpoints' capabilities, keys in the Secret
/// Service, and a chat from the command line.
int run_ai(const settings::Store& store, const AiArgs& args);

/// Triage the Changes, for `geryon-cli match --triage`: matched pairs of
/// functions through the AI's compare_triage, a batch on the batch role's profile kept in the first
/// program's project as it goes, each pair's kind, interest, line and confidence
/// printed as it comes.
struct TriageArgs {
  std::string project;  ///< the first program's project (.gpr): its sidecar, AI policy and trusted hosts
  std::string program, other_program;  ///< as the batch names them
  std::string profile;                 ///< a profile or a role; ai.batch.profile if empty
  std::string profiles_file;
  bool yes = false;   ///< a host that isn't trusted is let without asking
  bool json = false;  ///< a JSON line each
  std::int64_t max_tokens = 0;
  double max_cost = 0;
  int concurrency = 0;
};
/// A function decompiled for the context, or why not (the pair then goes without its C).
using TriageDecompile = std::function<Result<std::shared_ptr<const decomp::DecodedFunction>>(const listing::ListingModel&, const program::Function&)>;
int run_triage(const settings::Store& store, const TriageArgs& args, listing::ListingModel& a, listing::ListingModel& b, const std::vector<compare::FunctionMatch>& pairs,
               const TriageDecompile& decompile);

struct McpArgs {
  std::string project;  ///< the project (.gpr)
  std::string program;  ///< the program a call naming none is on
  bool http = false;    ///< Streamable HTTP on the loopback, not standard input and output
  int port = 0;
  bool headless = false;  ///< never relay to a window that has the project open
};

/// geryon-cli mcp: an MCP server on standard input and output (or HTTP), relayed to
/// the Geryon window that has the project open, or headless, its clients' changes kept in the
/// project's review queue for the window.
int run_mcp(const settings::Store& store, const McpArgs& args);

}  // namespace geryon::cli
