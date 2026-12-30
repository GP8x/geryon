#pragma once

// The program's triage: what it does, from an overview of the whole program in one request, kept
// with its program as its brief.

#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/actions.hh"
#include "geryon/base/error.hh"
#include "geryon/program/address.hh"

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

/// The functions whose C goes with a triage, in order: the entry points' (main first), then
/// those called from most places, then the largest; `most` at most, thunks and imports left out.
[[nodiscard]] std::vector<program::Address> triage_functions(const listing::ListingModel& model, std::size_t most);

/// Who wrote a section of a document: the AI (and which model) or you, and on what day; its text's
/// hash, to know the section again. No author: not known (written before authors were kept).
struct SectionAuthor {
  std::string hash = {};
  std::string author = {};  ///< "ai", "you", or none
  std::string model = {};
  std::string date = {};    ///< the day, as ISO has it
  bool operator==(const SectionAuthor&) const = default;
};

/// A Markdown document's sections: what comes before its first heading (if anything), then each
/// heading with what follows it up to the next.
[[nodiscard]] std::vector<std::string> document_sections(std::string_view text);
/// A section's hash, its spaces at either end aside.
[[nodiscard]] std::string section_hash(std::string_view section);
/// The authors of `after`'s sections, once `by` has changed `before` (whose sections' authors
/// were `authors`) into it: a section as it was keeps its author, or none; one changed or new is
/// `by`'s. One a section, in order.
[[nodiscard]] std::vector<SectionAuthor> authors_after(std::string_view before, const std::vector<SectionAuthor>& authors, std::string_view after,
                                                       const SectionAuthor& by);

/// A program's project notes: Markdown that you and the AI write (ai/notes/<program>.md in the
/// sidecar), whether it's pinned to the program's chats, and who wrote each section
/// (ai/notes/<program>.json).
struct Notes {
  std::string text;
  bool pinned = false;
  std::vector<SectionAuthor> authors;
};
[[nodiscard]] Notes read_notes(const std::filesystem::path& sidecar, const std::string& program);
[[nodiscard]] Result<void> keep_notes(const std::filesystem::path& sidecar, const std::string& program, const Notes& notes);

/// An overview of a program for its triage: `program` (as program_context), `entry_points`
/// ({name, address}), `imports` by library ({library, names}), `strings` the most used ({address,
/// value, uses}), `functions` ({count, unnamed, largest: [{name, entry, size, callers}]}) and
/// `code` ({name, entry, c}) for each function given with its decompile. `truncated` empty.
[[nodiscard]] nlohmann::json program_overview(const listing::ListingModel& model,
                                              const std::vector<std::pair<const program::Function*, const decomp::DecodedFunction*>>& code);

/// An overview cut until `measure` (the prompt's tokens) is within `budget`: the code from the
/// last, then the strings from the least used, then the largest functions' list; each named in
/// `truncated`. Fails if even the program's facts alone don't fit.
[[nodiscard]] Result<nlohmann::json> fit_overview(nlohmann::json overview, int budget, const std::function<Result<int>(const nlohmann::json&)>& measure);

/// The triage as an action on the program: its prompt and the JSON it answers in (summary,
/// traits, where_to_start, talks_to, open_questions, follow_ups); lenient.
[[nodiscard]] const ActionSpec& program_triage_action();

/// A brief: the program's triage as kept, with when, by what, what it was written from (the
/// overview's counts), and every function's name then (by entry), to tell how stale it is.
struct Brief {
  std::string program;  ///< its path in the project
  std::string written;  ///< when (UTC, ISO 8601)
  std::string profile, model;
  nlohmann::json answer = nlohmann::json::object();
  nlohmann::json sources = nlohmann::json::object();  ///< {functions, strings, imports, unnamed, total}
  std::map<std::string, std::string> names;            ///< entry → name, when it was written
  std::string edited = {};  ///< as someone edited it (Markdown); empty: as the AI wrote it
  std::string edited_at = {};
  std::vector<SectionAuthor> authors = {};  ///< who wrote each section of `edited`
};
/// The latest brief kept for each program (`ai/briefs/` in the sidecar, a file per program).
[[nodiscard]] Result<void> keep_brief(const std::filesystem::path& sidecar, const Brief& brief);
[[nodiscard]] std::optional<Brief> read_brief(const std::filesystem::path& sidecar, const std::string& program);
/// How many functions are named otherwise than when it was written (renamed, gone or new).
[[nodiscard]] int renamed_since(const Brief& brief, const std::map<std::string, std::string>& names_now);
/// The names of a program's functions by entry, as a brief keeps them.
[[nodiscard]] std::map<std::string, std::string> function_names(const listing::ListingModel& model);
/// A brief as Markdown: Export Markdown's, and the triage's words in its thread.
[[nodiscard]] std::string brief_markdown(const nlohmann::json& answer, const std::string& program);
/// A brief as the AI wrote it, and as it reads now: as it was edited, if it was.
[[nodiscard]] std::string written_text(const Brief& brief);
[[nodiscard]] std::string brief_text(const Brief& brief);
/// Who wrote each section of it as it reads now. An edit kept without them: the AI what's still as
/// it wrote it, you the rest.
[[nodiscard]] std::vector<SectionAuthor> brief_authors(const Brief& brief);
/// It reads `text` from now on: what that changes in it is `by`'s, of the day `when` (ISO 8601) is.
void edit_brief(Brief& brief, std::string text, SectionAuthor by, const std::string& when);

}  // namespace geryon::ai
