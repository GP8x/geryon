#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/base/error.hh"
#include "geryon/program/address_set.hh"
#include "geryon/settings/store.hh"

namespace geryon::decomp {
struct DecodedFunction;
}
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
struct Function;
}

namespace geryon::ai {

/// How much of a function's surroundings goes into a prompt (`ai.context.*`).
/// How a function goes with a message: its listing and its C, or one of them.
enum class FunctionForm { Both, Listing, Decompilation };
[[nodiscard]] std::string_view form_name(FunctionForm form);  ///< "both", "listing", "decompilation"
[[nodiscard]] FunctionForm form_named(std::string_view name);  ///< "both" for anything else

struct ContextOptions {
  bool c = true;        ///< its decompiled C
  int callers = 10;     ///< the most callers named, with their signatures
  int callees = 20;     ///< likewise of the functions it calls
  int strings = 30;     ///< the most strings it refers to
  int string_length = 200;  ///< each string's, cut at this many characters
  bool disassembly = false;  ///< its instructions, after the C
  int disassembly_lines = 400;
  /// The prompt's budget in tokens, its answer's left out; 0: the profile's context window less
  /// the answer's.
  int max_tokens = 0;
  int answer_tokens = 16384;  ///< kept back for the answer, a reasoning model's thinking with it
  /// Ask AI on a type: the lines of C each side of an access, and the most functions.
  int type_lines_around = 2;
  int type_functions = 40;

  /// These, for a function sent in that form.
  [[nodiscard]] ContextOptions in_form(FunctionForm form) const;
  [[nodiscard]] static ContextOptions from(const settings::Store& store, const settings::Context& context = {});
};

/// An answer's limit on an endpoint of this context window (0: not known): `answer_tokens`, but at
/// most half a window that's known, so the prompt keeps the rest (an 8k model can't keep 16k back).
///
[[nodiscard]] int answer_budget(int answer_tokens, int context_window);

/// What a template is given about a program and one of its functions: `program` (name,
/// format, language, compiler, image_base), `function` (name, entry, signature, comment, c,
/// c_with_addresses, disassembly, parameters, locals, callers, callees, strings, truncated) and
/// `with_addresses`. The C is the decompile's, when there is one; without it, the function's
/// signature and the rest. Addresses are written as the listing writes them (00101190).
[[nodiscard]] nlohmann::json function_context(listing::ListingModel& model, const program::Function& f, const decomp::DecodedFunction* c,
                                              const ContextOptions& options);

/// What a template is given about a program alone (the chat's): its name, format, language,
/// compiler and image base, as function_context's `program`.
[[nodiscard]] nlohmann::json program_context(const listing::ListingModel& model);

/// What a template is given about a selection (the chat's chip): `selection` with
/// `ranges` (start, end, length), `text` ("00101190-001011c4, …"), `listing` (each code unit in
/// it on a line after its address, undefined bytes as hex; `ai.context.disassembly_lines` at
/// most), `functions` (the names of those it's in, joined) and `truncated`.
[[nodiscard]] nlohmann::json selection_context(listing::ListingModel& model, const program::AddressSet& selection, const ContextOptions& options);
/// How a selection is written: its ranges, "00101190-001011c4", joined by ", ".
[[nodiscard]] std::string selection_text(const program::AddressSet& selection);

/// Cuts a context down until `measure` (tokens in the prompt it makes) is within `budget`, in
/// this order: the disassembly, the callers, the callees, the strings, the locals' list, then the
/// C from its end. What went is named in `function.truncated`. Fails if even the C's first lines
/// are too many.
[[nodiscard]] Result<nlohmann::json> fit_context(nlohmann::json context, int budget, const std::function<Result<int>(const nlohmann::json&)>& measure);

/// What a program's imports say it reads: input from the network (recv, accept, WSARecv …), its
/// files (fopen, read, ReadFile …), or neither. The names as their symbols have them: leading
/// underscores and a decoration after `@` aside.
enum class Reads { Network, Files, Neither };
[[nodiscard]] Reads what_it_reads(const std::vector<std::string>& imports);

}  // namespace geryon::ai
