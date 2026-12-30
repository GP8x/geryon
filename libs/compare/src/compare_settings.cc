#include "geryon/compare/compare_settings.hh"

#include "geryon/diff/program_diff.hh"

#include <utility>
#include <vector>

namespace geryon::compare {

namespace {

using settings::Spec;
using settings::Type;

Spec spec(std::string_view key, Type type, settings::Value value, std::string category, std::string doc) {
  Spec s;
  s.key = std::string(key);
  s.type = type;
  s.default_value = std::move(value);
  s.category = std::move(category);
  s.doc = std::move(doc);
  return s;
}

}  // namespace

Result<void> register_settings(settings::Registry& registry) {
  // The program match: each matcher, in the order they run.
  const std::pair<std::string_view, const char*> matchers[] = {
      {keys::match_exact_bytes.name, "Match Programs pairs functions whose bytes are the same, one of a kind on both sides (Version Tracking's Exact Function Bytes Match)."},
      {keys::match_exact_instructions.name, "Match Programs pairs functions whose instructions are the same with their operands masked, one of a kind on both sides "
                                            "(Exact Function Instructions Match)."},
      {keys::match_names.name, "Match Programs pairs functions of the same name, one not given by default, one of a kind on both sides."},
      {keys::match_references.name, "Match Programs pairs functions that refer to the same strings and imports, one of a kind on both sides."},
      {keys::match_calls.name, "Match Programs pairs the callees of matched functions in the order they're called, and a matched pair's one caller left on each side."},
      {keys::match_structure.name, "Match Programs pairs functions of the same shape: blocks, edges, loops and mnemonics, one of a kind on both sides."},
  };
  for (const auto& [key, doc] : matchers) {
    if (auto r = registry.add(spec(key, Type::Bool, true, "Comparison/Match", doc)); !r) return r;
  }
  Spec size = spec(keys::match_min_function_size.name, Type::Int, std::int64_t{10}, "Comparison/Match",
                   "The smallest function, in addresses, the exact matchers take (Version Tracking's Function Minimum Size).");
  size.min = 1;
  size.max = 100000;
  if (auto r = registry.add(std::move(size)); !r) return r;
  if (auto r = registry.add(spec(keys::match_skip_stubs.name, Type::Bool, true, "Comparison/Match",
                                 "The exact and structure matchers leave linker stubs alone (a few instructions ending in a computed jump, as a PLT entry is): "
                                 "their bytes tell where an import's pointer is kept, not which import it is. The names matcher still takes them."));
      !r) {
    return r;
  }
  Spec confident = spec(keys::match_confident.name, Type::Float, 0.8, "Comparison/Match",
                        "The confidence from which a match counts as confident: what Port takes by default and the Matches tab marks.");
  confident.min = 0;
  confident.max = 1;
  if (auto r = registry.add(std::move(confident)); !r) return r;

  // Program Diff's Apply Settings, Ghidra's defaults.
  struct Choice {
    std::string_view key;
    const char* fallback;
    std::vector<std::string> values;
    const char* what;
  };
  const std::vector<std::string> replace = {"ignore", "replace"}, merge = {"ignore", "replace", "merge"};
  const Choice choices[] = {
      {keys::diff_apply_program_context.name, "replace", replace, "the program context"},
      {keys::diff_apply_bytes.name, "replace", replace, "bytes"},
      {keys::diff_apply_code_units.name, "replace", replace, "code units"},
      {keys::diff_apply_references.name, "replace", replace, "references"},
      {keys::diff_apply_plate_comments.name, "merge", merge, "plate comments"},
      {keys::diff_apply_pre_comments.name, "merge", merge, "pre comments"},
      {keys::diff_apply_eol_comments.name, "merge", merge, "EOL comments"},
      {keys::diff_apply_repeatable_comments.name, "merge", merge, "repeatable comments"},
      {keys::diff_apply_post_comments.name, "merge", merge, "post comments"},
      {keys::diff_apply_labels.name, "merge_primary", {"ignore", "replace", "merge", "merge_primary"}, "labels"},
      {keys::diff_apply_bookmarks.name, "replace", replace, "bookmarks"},
      {keys::diff_apply_properties.name, "replace", replace, "user properties"},
      {keys::diff_apply_functions.name, "replace", replace, "functions"},
      {keys::diff_apply_function_tags.name, "merge", merge, "function tags"},
      {keys::diff_apply_source_map.name, "ignore", replace, "the source map"},
  };
  for (const Choice& c : choices) {
    Spec s = spec(c.key, Type::Enum, std::string(c.fallback), "Comparison/Program Diff",
                  std::string("What Apply does with differences of ") + c.what + ": ignore them, replace this program's with the other's" +
                      (c.values.size() > 3 ? ", merge the two, or merge them with the other's primary label." : c.values.size() > 2 ? ", or merge the two." : "."));
    s.enum_values = c.values;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  if (auto r = registry.add(spec(keys::diff_apply_review.name, Type::Bool, false, "Comparison/Program Diff",
                                 "Program Diff's Apply goes through Review, in the Assistant, rather than writing at once."));
      !r) {
    return r;
  }
  Spec align = spec(keys::diff_align.name, Type::Enum, std::string("same"), "Comparison/Program Diff",
                    "How Diff Against… aligns the two programs at first: the same addresses (Ghidra's), by the image bases' offset, or by memory blocks "
                    "matched by name and file offset.");
  align.enum_values = {"same", "image_base", "blocks"};
  if (auto r = registry.add(std::move(align)); !r) return r;
  settings::StringList every;
  for (int i = 0; i < diff::kDiffKinds; ++i) every.emplace_back(diff::diff_kind_id(static_cast<diff::DiffKind>(i)));
  Spec kinds = spec(keys::diff_kinds.name, Type::List, every, "Comparison/Program Diff",
                    "The kinds of difference Diff Against… looks for at first: program_context, bytes, code_units, eol_comments, pre_comments, "
                    "post_comments, plate_comments, repeatable_comments, references, equates, labels, functions, bookmarks, properties, "
                    "function_tags, source_map.");
  kinds.enum_values = std::move(every);
  if (auto r = registry.add(std::move(kinds)); !r) return r;

  // Port: what it carries from matched functions and data. Its ChangeSet goes through
  // the Review panel, which leaves a name the user wrote unticked.
  const std::pair<std::string_view, const char*> ports[] = {
      {keys::port_confident_only.name, "Port takes only the pairs that are confident (match.confident); the others are left for you to pick."},
      {keys::port_names.name, "Port gives each matched function the other's name and namespace, where it has one not given by default."},
      {keys::port_keep_comments.name, "Port leaves a comment this program has where the other has one of the same kind."},
      {keys::port_labels.name, "Port adds the other function's labels at its matched instructions."},
      {keys::port_tags.name, "Port adds the other function's tags."},
      {keys::port_data_labels.name, "Port gives matched data the other's primary label."},
      {keys::port_data_types.name, "Port gives matched data the other's type, cloned from it."},
  };
  for (const auto& [key, doc] : ports) {
    if (auto r = registry.add(spec(key, Type::Bool, true, "Comparison/Port", doc)); !r) return r;
  }
  Spec signature = spec(keys::port_signature.name, Type::Enum, std::string("skeleton"), "Comparison/Port",
                        "What Port does with the matched functions' signatures: none; skeleton, their types as skeletons (Apply Signature); full, their "
                        "types whole (Apply Signature and Data Types).");
  signature.enum_values = {"none", "skeleton", "full"};
  if (auto r = registry.add(std::move(signature)); !r) return r;
  Spec variables = spec(keys::port_variables.name, Type::Enum, std::string("none"), "Comparison/Port",
                        "What Port does with the variables Pinning matches between the pair's decompiles: none; skeleton, their names and their types "
                        "as skeletons; full, their names and types whole. Every pair is decompiled, so it's slower.");
  variables.enum_values = {"none", "skeleton", "full"};
  if (auto r = registry.add(std::move(variables)); !r) return r;
  Spec comments = spec(keys::port_comments.name, Type::List, settings::StringList{"eol", "pre", "post", "plate", "repeatable"}, "Comparison/Port",
                       "The kinds of comment Port takes at matched instructions: eol, pre, post, plate, repeatable.");
  comments.enum_values = std::get<settings::StringList>(comments.default_value);
  return registry.add(std::move(comments));
}

MatchOptions match_options(const settings::Store& store) {
  MatchOptions out;
  out.enabled = {store.get(keys::match_exact_bytes), store.get(keys::match_exact_instructions), store.get(keys::match_names),
                 store.get(keys::match_references),  store.get(keys::match_calls),              store.get(keys::match_structure)};
  out.min_function_size = static_cast<int>(store.get(keys::match_min_function_size));
  out.skip_stubs = store.get(keys::match_skip_stubs);
  return out;
}

int comment_kind_named(std::string_view id) {
  constexpr std::string_view kinds[] = {"eol", "pre", "post", "plate", "repeatable"};
  for (int i = 0; i < 5; ++i) {
    if (kinds[i] == id) return i;
  }
  return -1;
}

PortOptions port_options(const settings::Store& store) {
  PortOptions out;
  out.names = store.get(keys::port_names);
  const std::string signature = store.get(keys::port_signature);
  out.signature = signature == "none" ? PortOptions::Signature::None : signature == "full" ? PortOptions::Signature::Full : PortOptions::Signature::Skeleton;
  out.comments.clear();
  for (const std::string& kind : store.get(keys::port_comments)) {
    if (const int k = comment_kind_named(kind); k >= 0) out.comments.push_back(k);
  }
  out.keep_comments = store.get(keys::port_keep_comments);
  out.labels = store.get(keys::port_labels);
  out.tags = store.get(keys::port_tags);
  out.data_labels = store.get(keys::port_data_labels);
  out.data_types = store.get(keys::port_data_types);
  const std::string variables = store.get(keys::port_variables);
  out.variables = variables == "skeleton" ? PortOptions::Variables::Skeleton : variables == "full" ? PortOptions::Variables::Full : PortOptions::Variables::None;
  return out;
}

}  // namespace geryon::compare
