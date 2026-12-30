#include "geryon/ui_core/runs.hh"

#include <algorithm>
#include <cmath>
#include <tuple>
#include <utility>

namespace geryon::ui {

RunDay run_day(std::int64_t ended, std::int64_t today) {
  const std::int64_t ago = today - ended;
  if (ago <= 0) return RunDay::Today;
  if (ago == 1) return RunDay::Yesterday;
  return ago < 7 ? RunDay::Earlier : RunDay::Older;
}

std::vector<GridCell> grid_cells(const std::vector<CellState>& functions, std::size_t most) {
  std::vector<GridCell> cells;
  if (functions.empty()) return cells;
  most = std::max<std::size_t>(most, 1);
  const std::size_t each = (functions.size() + most - 1) / most;  // functions a cell
  cells.reserve((functions.size() + each - 1) / each);
  for (std::size_t first = 0; first < functions.size(); first += each) {
    const std::size_t count = std::min(each, functions.size() - first);
    const auto from = functions.begin() + static_cast<std::ptrdiff_t>(first);
    cells.push_back({*std::min_element(from, from + static_cast<std::ptrdiff_t>(count)), first, count});
  }
  return cells;
}

namespace {

/// A built-in tool's words: while it runs, once it's done, the arguments its subject may be (the
/// first given, of those split by '|'), and words after. "{key}" is that argument.
struct StepRow {
  std::string_view tool, doing, done, subject, after;
};

constexpr StepRow kSteps[] = {
    {"decompile", "Decompiling", "Decompiled", "function", ""},
    {"get_function", "Reading", "Read", "function", ""},
    {"disassemble", "Disassembling", "Disassembled", "function|address", ""},
    {"get_cfg", "Reading the blocks of", "Read the blocks of", "function", ""},
    {"get_pcode", "Reading the P-code of", "Read the P-code of", "function", ""},
    {"callgraph", "Walking the calls of", "Walked the calls of", "function", ""},
    {"xrefs_to", "Finding what refers to", "Found what refers to", "target", ""},
    {"find_references_to", "Finding what refers to", "Found what refers to", "address", ""},
    {"xrefs_from", "Following the references from", "Followed the references from", "function", ""},
    {"compare_functions", "Comparing", "Compared", "function", " with {other}"},
    {"diff_programs", "Comparing with", "Compared with", "other_program", ""},
    {"match_programs", "Matching with", "Matched with", "other_program", ""},
    {"read_memory", "Reading memory at", "Read memory at", "address", ""},
    {"describe_address", "Looking at", "Looked at", "address", ""},
    {"instruction_info", "Looking at", "Looked at", "address", ""},
    {"peek_code", "Looking at", "Looked at", "address", ""},
    {"fragment_at", "Looking at", "Looked at", "address", ""},
    {"get_comments", "Reading the comments at", "Read the comments at", "address", ""},
    {"get_comment_history", "Reading the comment history at", "Read the comment history at", "address", ""},
    {"get_type", "Reading the type", "Read the type", "name", ""},
    {"get_class", "Reading the class", "Read the class", "path", ""},
    {"program_info", "Reading the program's facts", "Read the program's facts", "", ""},
    {"current_location", "Checking where you are", "Checked where you are", "", ""},
    {"rename", "Renaming", "Renamed", "", ""},
    {"rename_variable", "Renaming in", "Renamed in", "function", ""},
    {"retype_variable", "Retyping {name} in", "Retyped {name} in", "function", " as {type}"},
    {"set_signature", "Setting the signature of", "Set the signature of", "function", ""},
    {"set_comment", "Commenting at", "Commented at", "address", ""},
    {"create_function", "Making a function at", "Made a function at", "address", ""},
    {"create_struct", "Making the struct", "Made the struct", "name", ""},
    {"apply_type", "Applying {type} at", "Applied {type} at", "address", ""},
    {"add_bookmark", "Bookmarking", "Bookmarked", "address", ""},
    {"add_tag", "Tagging", "Tagged", "function", " as {tag}"},
    {"tag_functions", "Tagging functions as {tag}", "Tagged functions as {tag}", "", ""},
    {"make_string", "Making a string at", "Made a string at", "address", ""},
    {"patch_bytes", "Patching bytes at", "Patched bytes at", "address", ""},
    {"replace_names", "Replacing names", "Replaced names", "", ""},
    {"goto", "Going to", "Went to", "address", ""},
    {"highlight", "Marking", "Marked", "ranges", " in the listing"},
    {"open_view", "Opening {view}", "Opened {view}", "address", ""},
    {"report_finding", "Noting {title}", "Noted {title}", "", ""},
};

/// What a tool that changes the program proposed, said before its subject: nothing has changed
/// until it's reviewed.
constexpr std::pair<std::string_view, std::string_view> kStaged[] = {
    {"rename", "Staged a rename"},
    {"rename_variable", "Staged a rename in"},
    {"retype_variable", "Staged a type for {name} in"},
    {"set_signature", "Staged a signature for"},
    {"set_comment", "Staged a comment at"},
    {"create_function", "Staged a function at"},
    {"create_struct", "Staged the struct"},
    {"apply_type", "Staged {type} at"},
    {"add_bookmark", "Staged a bookmark at"},
    {"add_tag", "Staged a tag for"},
    {"tag_functions", "Staged the tag {tag} on functions"},
    {"make_string", "Staged a string at"},
    {"patch_bytes", "Staged a patch at"},
    {"replace_names", "Staged new names"},
};

/// A move of the view, where the assistant only suggests them.
constexpr std::pair<std::string_view, std::string_view> kSuggested[] = {
    {"goto", "Suggested going to"},
    {"highlight", "Suggested marking"},
    {"open_view", "Suggested opening {view}"},
};

constexpr std::pair<std::string_view, std::string_view> kViews[] = {
    {"listing", "the listing"},
    {"decompiler", "the decompiler"},
    {"pcode", "the P-code"},
    {"symbol_tree", "the symbol tree"},
    {"search", "the search"},
    {"review", "Review"},
    {"ai_changes", "the applied changes"},
    {"function_graph", "the function graph"},
    {"call_graph", "the call graph"},
    {"program_call_graph", "the program's call graph"},
    {"block_flow_graph", "the block flow graph"},
    {"code_flow_graph", "the code flow graph"},
    {"calls_graph", "the graph of calls"},
    {"data_references_graph", "the graph of data references"},
};

using Argument = std::function<std::string(std::string_view)>;

std::string expand(std::string_view text, const Argument& argument) {
  std::string out;
  for (std::size_t i = 0; i < text.size();) {
    if (text[i] == '{') {
      if (const std::size_t end = text.find('}', i); end != std::string_view::npos) {
        out += argument(text.substr(i + 1, end - i - 1));
        i = end + 1;
        continue;
      }
    }
    out += text[i++];
  }
  return out;
}

/// The first of `keys` given, and which it was.
std::pair<std::string, std::string> first_given(std::string_view keys, const Argument& argument) {
  while (!keys.empty()) {
    const std::size_t bar = keys.find('|');
    const std::string_view key = keys.substr(0, bar);
    if (std::string v = argument(key); !v.empty()) return {std::move(v), std::string(key)};
    if (bar == std::string_view::npos) break;
    keys.remove_prefix(bar + 1);
  }
  return {};
}

std::string spaced(std::string_view name) {
  std::string out(name);
  std::ranges::replace(out, '_', ' ');
  return out;
}

/// "00101190" or "0x1190": a place that has no name yet, rather than one.
bool is_address(std::string_view text) {
  const bool marked = text.starts_with("0x");
  if (marked) text.remove_prefix(2);
  const auto digit = [](char c) { return c >= '0' && c <= '9'; };
  return text.size() >= 4 && std::ranges::all_of(text, [&](char c) { return digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }) &&
         (marked || digit(text.front()));
}

}  // namespace

std::string view_words(std::string_view view) {
  for (const auto& [id, words] : kViews) {
    if (id == view) return std::string(words);
  }
  return "the " + spaced(view);
}

std::string StepWords::said(StepState state) const {
  switch (state) {
    case StepState::Running:
    case StepState::Failed: return doing;
    case StepState::Staged: return staged.empty() ? done : staged;
    case StepState::Suggested: return suggested.empty() ? done : suggested;
    case StepState::Nothing: return subject.empty() && was.empty() ? "Nothing to change" : about == "function" ? "Nothing to change in" : "Nothing to change at";
    case StepState::Done: break;
  }
  return done;
}

std::string StepWords::line(StepState state) const {
  std::string out = said(state);
  if (state == StepState::Nothing) return out + (subject.empty() && was.empty() ? "" : " ") + (subject.empty() ? was : subject);
  if (!subject.empty()) out += " " + subject;
  out += after;
  if (!was.empty()) out += " " + was + " to";
  if (!now.empty()) out += " " + now;
  return out;
}

StepWords step_words(std::string_view tool, const Argument& given) {
  const Argument argument = [&](std::string_view key) { return key == "view" ? view_words(given(key)) : given(key); };
  StepWords w;
  for (const auto& [name, words] : kStaged) {
    if (name == tool) w.staged = expand(words, argument);
  }
  for (const auto& [name, words] : kSuggested) {
    if (name == tool) w.suggested = expand(words, argument);
  }
  // A rename's two names; a place without one is named.
  if (tool == "rename" || tool == "rename_variable") {
    w.was = argument(tool == "rename" ? "target" : "name");
    w.now = argument("new_name");
    if (tool == "rename" && is_address(w.was)) {
      w.doing = "Naming";
      w.done = "Named";
      w.staged = "Staged a name for";
      w.subject = std::exchange(w.was, {});
      w.about = "address";
      return w;
    }
  }
  for (const StepRow& row : kSteps) {
    if (row.tool != tool) continue;
    w.doing = expand(row.doing, argument);
    w.done = expand(row.done, argument);
    std::tie(w.subject, w.about) = first_given(row.subject, argument);
    // Words after that name an argument not given say nothing.
    if (!row.after.empty()) {
      const std::string after = expand(row.after, argument);
      if (after != expand(row.after, [](std::string_view) { return std::string(); }) || row.after.find('{') == std::string_view::npos) w.after = after;
    }
    if (tool == "open_view" && !w.subject.empty()) {
      for (std::string* said : {&w.doing, &w.done, &w.suggested}) *said += " at";
    }
    if (const std::string places = tool == "highlight" ? argument("ranges#") : std::string(); !places.empty() && places != "1") {
      for (std::string* said : {&w.doing, &w.done, &w.suggested}) *said += " " + places + " places";
    }
    return w;
  }
  // The rest of the built-in reads by their names: "list_tags" lists tags, "search_bytes" searches bytes.
  if (tool.starts_with("list_")) {
    w.doing = "Listing " + spaced(tool.substr(5));
    w.done = "Listed " + spaced(tool.substr(5));
    return w;
  }
  if (tool.starts_with("search_")) {
    w.doing = "Searching " + spaced(tool.substr(7));
    w.done = "Searched " + spaced(tool.substr(7));
    return w;
  }
  w.doing = "Running " + std::string(tool);
  w.done = "Ran " + std::string(tool);
  std::tie(w.subject, w.about) = first_given("function|address|target|name", argument);
  return w;
}

BatchPace batch_pace(std::int64_t done, std::chrono::seconds elapsed, std::int64_t left) {
  BatchPace pace;
  if (done < 2 || elapsed < std::chrono::seconds(5)) return pace;
  pace.per_minute = static_cast<double>(done) * 60.0 / static_cast<double>(elapsed.count());
  pace.left = std::chrono::seconds(static_cast<std::int64_t>(std::ceil(static_cast<double>(std::max<std::int64_t>(left, 0)) * 60.0 / pace.per_minute)));
  return pace;
}

}  // namespace geryon::ui
