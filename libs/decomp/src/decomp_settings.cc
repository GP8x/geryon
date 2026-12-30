#include "geryon/decomp/decomp_settings.hh"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <set>
#include <sstream>
#include <string_view>
#include <system_error>
#include <utility>

#include "geryon/base/log.hh"
#include "geryon/base/paths.hh"
#include "geryon/compat/compat.hh"
#include "geryon/decomp/cache.hh"
#include "geryon/program/program.hh"
#include "geryon/settings/files.hh"

namespace geryon::decomp {

namespace {

using settings::Key;
using settings::Spec;
using settings::Type;

/// Ghidra's Analysis and Display options, by setting: its name in Ghidra's Tool Options, so
/// they can be found by it. The defaults are Ghidra's, whose output they must leave alone.
struct Flag {
  Key<bool> key;
  bool fallback;  ///< the decompiler's own default, which needn't be sent
  const char* doc;
  std::optional<bool> ours = std::nullopt;  ///< the setting's default, where it isn't that
};
struct Choice {
  Key<std::string> key;
  std::vector<std::string> values;
  const char* fallback;
  const char* doc;
};
struct Number {
  Key<std::int64_t> key;
  std::int64_t fallback, least;
  const char* doc;
};

constexpr Flag kPredicate{{"decompiler.analysis.simplify_predication"}, true, "Conditionally executed code is merged into its branches."};
constexpr Flag kUnreachable{{"decompiler.analysis.eliminate_unreachable"}, true, "Branches that constants show can't be taken are removed."};
constexpr Flag kDoublePrecision{{"decompiler.analysis.simplify_double_precision"}, true, "Wide arithmetic done in two registers is written as one operation."};
constexpr Flag kSplitStructures{{"decompiler.analysis.split_structures"}, true, "An assignment that copies several fields of a structure at once is split into one per field."};
constexpr Flag kSplitArrays{{"decompiler.analysis.split_arrays"}, true, "An assignment that copies several elements of an array at once is split into one per element."};
constexpr Flag kSplitPointers{{"decompiler.analysis.split_pointers"}, true, "A read or write through a pointer that covers several fields or elements at once is split into one per field or element."};
constexpr Flag kReadonly{{"decompiler.analysis.respect_readonly"}, true, "The contents of read-only memory are taken as constants."};
constexpr Flag kIgnoreUnimplemented{{"decompiler.analysis.ignore_unimplemented"}, false, "Unimplemented instructions are taken as doing nothing, with a warning."};
constexpr Flag kInferPointers{{"decompiler.analysis.infer_constant_pointers"}, true, "Constants that look like addresses show as references."};
constexpr Flag kForLoops{{"decompiler.analysis.recover_for_loops"}, true, "Loops with a counter are written as for loops rather than while loops."};
constexpr Flag kBitfields{{"decompiler.analysis.simplify_bitfields"}, true, "Reads and writes of a bit-field are written as the field rather than as masks and shifts."};
constexpr Flag kNullToken{{"decompiler.display.print_null"}, false, "A null pointer is written NULL rather than as a cast zero."};
constexpr Flag kInplace{{"decompiler.display.inplace_operators"}, false, "A variable updated from itself is written with an in-place operator: x += 1 rather than x = x + 1."};
constexpr Flag kConvention{{"decompiler.display.calling_convention"}, true, "A function's signature names its calling convention (__stdcall, __fastcall …)."};
constexpr Flag kNoCast{{"decompiler.display.disable_casts"}, false, "The C leaves out type casts."};
constexpr Flag kCommentPlate{{"decompiler.display.comments.plate"}, false, "Plate comments inside the function show in the C, above the statement they're at."};
constexpr Flag kCommentPre{{"decompiler.display.comments.pre"}, true, "Pre-comments show in the C, above the statement they're at."};
constexpr Flag kCommentEol{{"decompiler.display.comments.eol"}, false, "End-of-line comments show in the C, above the statement they're at. Ghidra has them off.", true};
constexpr Flag kCommentPost{{"decompiler.display.comments.post"}, false, "Post-comments show in the C, above the statement they're at. Ghidra has them off.", true};
constexpr Flag kCommentWarn{{"decompiler.display.comments.warning"}, true, "The decompiler's warnings show as comments in the C."};
constexpr Flag kCommentHeader{{"decompiler.display.comments.header"}, true, "The function's header comment (the plate comment at its entry) shows above its signature."};

const Choice& nan_ignore() {
  static const Choice c{{"decompiler.analysis.nan_operations"}, {"none", "compare", "all"}, "compare", "NaN operations: how much to leave out checks for floating-point NaN."};
  return c;
}
const Choice& alias_block() {
  static const Choice c{{"decompiler.analysis.alias_blocking"}, {"none", "struct", "array", "all"}, "array", "Alias blocking: which data types stop a pointer alias reaching across them on the stack."};
  return c;
}
const std::vector<std::string>& brace_values() {
  static const std::vector<std::string> v = {"same", "next", "skip"};
  return v;
}
const Choice& brace_function() {
  static const Choice c{{"decompiler.display.braces.function"}, brace_values(), "skip", "Where a function's opening brace goes: on the same line as its signature, on the next line, or after a blank line."};
  return c;
}
const Choice& brace_if() {
  static const Choice c{{"decompiler.display.braces.if_else"}, brace_values(), "same", "Where the opening brace of an if or an else goes: on the same line, on the next line, or after a blank line."};
  return c;
}
const Choice& brace_loop() {
  static const Choice c{{"decompiler.display.braces.loop"}, brace_values(), "same", "Where a loop's opening brace goes: on the same line, on the next line, or after a blank line."};
  return c;
}
const Choice& brace_switch() {
  static const Choice c{{"decompiler.display.braces.switch"}, brace_values(), "same", "Where a switch's opening brace goes: on the same line, on the next line, or after a blank line."};
  return c;
}
const Choice& comment_style() {
  static const Choice c{{"decompiler.display.comment_style"}, {"c", "cplusplus"}, "c", "How the C writes comments: /* C */ or // C++."};
  return c;
}
const Choice& namespaces() {
  static const Choice c{{"decompiler.display.namespaces"}, {"minimal", "all", "none"}, "minimal", "Which names the C writes with their namespaces: just enough to tell names apart, all of them, or none."};
  return c;
}
const Choice& integer_format() {
  static const Choice c{{"decompiler.display.integer_format"}, {"best", "hex", "dec"}, "best", "How the C writes integers: in hexadecimal, in decimal, or each as suits it best."};
  return c;
}
constexpr Number kMaxWidth{{"decompiler.display.line_width"}, 100, 20, "The most characters a line of C takes before it wraps."};
constexpr Number kIndent{{"decompiler.display.indent"}, 2, 0, "How many characters each level of nesting is indented."};
constexpr Number kCommentIndent{{"decompiler.display.comment_indent"}, 20, 0, "How many characters each line of a comment is indented."};
constexpr Number kMaxInstructions{{"decompiler.analysis.max_instructions"}, 100000, 1, "Most instructions decompiled in one function."};
constexpr Number kMaxJumpTable{{"decompiler.analysis.max_jump_table"}, 1024, 1, "Most entries recovered in one jump table."};
constexpr Number kMaxBadData{{"decompiler.analysis.max_bad_data"}, 4, 0, "Most pieces of bad data tolerated before giving up on a function."};

Result<void> add_flag(settings::Registry& registry, const Flag& f) {
  Spec s;
  s.key = std::string(f.key.name);
  s.type = Type::Bool;
  s.default_value = f.ours.value_or(f.fallback);
  s.category = "Decompiler";
  s.doc = f.doc;
  s.scopes = settings::kUpToFunction;
  return registry.add(std::move(s));
}

Result<void> add_choice(settings::Registry& registry, const Choice& c) {
  Spec s;
  s.key = std::string(c.key.name);
  s.type = Type::Enum;
  s.enum_values = c.values;
  s.default_value = std::string(c.fallback);
  s.category = "Decompiler";
  s.doc = c.doc;
  s.scopes = settings::kUpToFunction;
  return registry.add(std::move(s));
}

Result<void> add_number(settings::Registry& registry, const Number& n) {
  Spec s;
  s.key = std::string(n.key.name);
  s.type = Type::Int;
  s.default_value = n.fallback;
  s.min = n.least;
  s.category = "Decompiler";
  s.doc = n.doc;
  s.scopes = settings::kUpToFunction;
  return registry.add(std::move(s));
}

constexpr std::string_view kAsDefault = "default";

/// The decompiler's options Ghidra never sends. Those that take a rule, a group or the root
/// action have settings of their own.
bool is_hidden(std::string_view option) {
  static constexpr std::array<std::string_view, 10> kHidden = {"extrapop", "errorunimplemented", "errorreinterpreted", "errortoomanyinstructions", "defaultprototype",
                                                               "inline", "noreturn", "warning", "allowcontextset", "jumpload"};
  return std::ranges::find(kHidden, option) != kHidden.end();
}

constexpr settings::Key<std::string> root_action_key() { return {"decompiler.expert.root_action"}; }
constexpr settings::Key<std::string> prototype_evaluation_key() { return {"decompiler.expert.prototype_evaluation"}; }

/// The groups of the actions and rules, sorted.
const std::vector<std::string>& action_groups() {
  static const std::vector<std::string> groups = [] {
    const compat::Profile& catalog = compat::newest_profile();
    std::set<std::string> names;
    for (const compat::DecompilerAction& a : catalog.decompiler_actions) names.emplace(a.group);
    for (const compat::DecompilerRule& r : catalog.decompiler_rules) names.emplace(r.group);
    return std::vector<std::string>(names.begin(), names.end());
  }();
  return groups;
}

/// What the source says of it, up to the end of its first sentence.
/// What an option of the decompiler's own takes, in words, where its source says it only in
/// passing; the rest keep its first sentence and the types it takes.
std::string_view option_doc(std::string_view name) {
  static constexpr std::pair<std::string_view, std::string_view> kDocs[] = {
      {"warning", "A warning in the C when an action or rule applies: its name, then on or off."},
      {"defaultprototype", "The calling convention a function with none is decompiled with, by name."},
      {"extrapop",
       "Bytes a call pops off the stack on return: a number, or unknown to work it out. A function's name after it sets that function's "
       "alone; without, it's the default calling convention's (its extrapop)."},
      {"inline", "One function decompiled inline where it's called: its name, then true or false. For example: memcpy true."},
      {"noreturn", "One function marked as never returning: its name, then true or false. For example: fatal_error true."},
      {"jumpload", "The jump table a switch reads is recorded, so it can be labeled: on or off."},
      {"allowcontextset", "Disassembly may change the context register as it goes: on or off."},
      {"errorunimplemented", "An unimplemented instruction ends the decompile with an error, not a warning comment: on or off."},
      {"errortoomanyinstructions", "More instructions in a function than the limit end its decompile with an error, not a stop in its flow: on or off."},
      {"errorreinterpreted", "Bytes read as code at two offsets (off-cut) end the decompile with an error: on or off."},
  };
  for (const auto& [n, doc] : kDocs) {
    if (n == name) return doc;
  }
  return {};
}

std::string first_sentence(std::string_view doc, std::string_view fallback) {
  if (doc.empty()) return std::string(fallback);
  // Ghidra's comments lost their line breaks, so a sentence can end without a period: "… unknown
  // functions The first parameter …". The first ends at a period, or where a capitalized word
  // follows a lowercase one, but for the decompiler's own names.
  static constexpr std::array<std::string_view, 4> kNames = {"Varnode", "Varnodes", "Ghidra", "Boolean"};
  const auto lower = [](char c) { return std::islower(static_cast<unsigned char>(c)) != 0; };
  for (std::size_t i = 1; i + 1 < doc.size(); ++i) {
    if (doc[i] == '.' && doc[i + 1] == ' ') return std::string(doc.substr(0, i + 1));
    if (doc[i] != ' ') continue;
    const char before = doc[i - 1];
    const bool word_end = lower(before) || std::isdigit(static_cast<unsigned char>(before)) != 0 || before == ')' || before == '`';
    // A list that lost its "Forms include:": "… using INT_SBORROW - `sborrow(V,0) => false` …".
    if ((word_end || std::isupper(static_cast<unsigned char>(before)) != 0) && doc.substr(i).starts_with(" - `")) return std::string(doc.substr(0, i)) + ".";
    if (std::isupper(static_cast<unsigned char>(doc[i + 1])) == 0) continue;
    std::size_t j = i + 2;
    while (j < doc.size() && lower(doc[j])) ++j;
    if (j < doc.size() && std::isalpha(static_cast<unsigned char>(doc[j])) != 0) continue;
    const std::string_view next = doc.substr(i + 1, j - i - 1);
    if (std::ranges::find(kNames, next) != kNames.end()) continue;
    // A one-letter word starts a sentence only as "A"; after a name in capitals (BOOL_NEGATE) as after any word.
    if (!(word_end || std::isupper(static_cast<unsigned char>(before)) != 0) || (next.size() == 1 && next != "A")) continue;
    return std::string(doc.substr(0, i)) + ".";
  }
  return std::string(doc);
}

Spec expert_spec(std::string key, std::string category) {
  Spec s;
  s.key = std::move(key);
  s.category = std::move(category);
  s.level = settings::Level::Advanced;
  s.scopes = settings::kUpToFunction;
  return s;
}

/// Expert: the root action, every rule, every group of actions and rules, the options
/// Ghidra never sends. A rule or group left at "default" is as the root action has it.
Result<void> add_expert(settings::Registry& registry) {
  const compat::Profile& catalog = compat::newest_profile();
  const std::vector<std::string> tristate = {std::string(kAsDefault), "on", "off"};
  {
    Spec s = expert_spec(std::string(root_action_key().name), "Decompiler/Expert");
    s.type = Type::Enum;
    for (const compat::DecompilerRoot& root : catalog.decompiler_roots) s.enum_values.emplace_back(root.name);
    s.default_value = std::string("decompile");
    s.doc = "Decompile goes all the way; the others leave out analysis and can read wrongly.";
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s = expert_spec(std::string(prototype_evaluation_key().name), "Decompiler/Expert");
    s.type = Type::Enum;
    s.enum_values = {std::string(kCompilerSpecEvaluation), "default"};
    s.default_value = std::string(kCompilerSpecEvaluation);
    s.doc = "The compiler spec's model, as Ghidra's windows use, or the program's default model. It judges a function with no calling convention.";
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  for (const compat::DecompilerRule& rule : catalog.decompiler_rules) {
    Spec s = expert_spec("decompiler.expert.rule." + std::string(rule.name), "Decompiler/Expert/Rules");
    s.type = Type::Enum;
    s.enum_values = tristate;
    s.default_value = std::string(kAsDefault);
    s.doc = "[" + std::string(rule.group) + "] " + first_sentence(rule.doc, rule.class_name);
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  for (const std::string& group : action_groups()) {
    // Each action once, however often the group runs it.
    std::vector<std::string> members;
    for (const compat::DecompilerAction& a : catalog.decompiler_actions) {
      std::string name = "`" + std::string(a.name) + "`";
      if (a.group == group && std::ranges::find(members, name) == members.end()) members.push_back(std::move(name));
    }
    const auto rules = std::ranges::count(catalog.decompiler_rules, group, &compat::DecompilerRule::group);
    if (rules != 0) members.push_back(rules == 1 ? "1 rule" : std::to_string(rules) + " rules");
    std::string all;
    for (const std::string& m : members) all += (all.empty() ? "" : ", ") + m;
    Spec s = expert_spec("decompiler.expert.group." + group, "Decompiler/Expert/Action groups");
    s.type = Type::Enum;
    s.enum_values = tristate;
    s.default_value = std::string(kAsDefault);
    s.doc = "Actions the decompiler turns on and off together. This one has " + all + ".";
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  for (const compat::DecompilerOption& option : catalog.decompiler_options) {
    if (!is_hidden(option.name)) continue;
    Spec s = expert_spec("decompiler.expert.option." + std::string(option.name), "Decompiler/Expert/Options");
    s.type = Type::String;
    s.default_value = std::string();
    std::string params;
    for (const std::string_view p : option.params) params += (params.empty() ? "" : " ") + std::string(p);
    const std::string_view own = option_doc(option.name);
    s.doc = !own.empty() ? std::string(own) : first_sentence(option.doc, option.class_name) + " Takes, separated by spaces: " + params + ".";
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  return {};
}

}  // namespace

std::vector<DecompileOption> decompile_options(const settings::Store& store, const settings::Context& context) {
  std::vector<DecompileOption> out;
  const auto on = [](bool v) { return std::string(v ? "on" : "off"); };
  const auto add = [&](std::string element, std::string p1, std::string p2 = {}, std::string p3 = {}) {
    out.push_back({std::move(element), std::move(p1), std::move(p2), std::move(p3)});
  };
  const auto flag = [&](const Flag& f, auto emit) {
    if (const bool v = store.get(f.key, context); v != f.fallback) emit(on(v));
  };
  const auto current = [&](std::string a, std::string b = {}) {
    return [&add, a = std::move(a), b = std::move(b)](const std::string& v) {
      if (b.empty()) {
        add("currentaction", a, v);
      } else {
        add("currentaction", a, b, v);
      }
    };
  };
  const auto plain = [&](std::string element) { return [&add, element = std::move(element)](const std::string& v) { add(element, v); }; };
  const auto comment = [&](std::string element, std::string kind) {
    return [&add, element = std::move(element), kind = std::move(kind)](const std::string& v) { add(element, kind, v); };
  };
  const auto choice = [&](const Choice& c, auto emit) {
    if (std::string v = store.get(c.key, context); v != c.fallback) emit(v);
  };
  const auto number = [&](const Number& n, std::string element) {
    if (const std::int64_t v = store.get(n.key, context); v != n.fallback) add(std::move(element), std::to_string(v));
  };
  flag(kPredicate, current("conditionalexe"));
  flag(kUnreachable, current("decompile", "unreachable"));
  flag(kDoublePrecision, current("decompile", "doubleprecis"));
  const bool structures = store.get(kSplitStructures.key, context), arrays = store.get(kSplitArrays.key, context), pointers = store.get(kSplitPointers.key, context);
  if (!structures || !arrays || !pointers) add("splitdatatype", structures ? "struct" : "", arrays ? "array" : "", pointers ? "pointer" : "");
  choice(nan_ignore(), plain("nanignore"));
  add("readonly", on(store.get(kReadonly.key, context)));
  add("setlanguage", "c-language");  // set early: the options after it need it in place
  flag(kIgnoreUnimplemented, plain("ignoreunimplemented"));
  flag(kInferPointers, plain("inferconstptr"));
  flag(kForLoops, plain("analyzeforloops"));
  flag(kNullToken, plain("nullprinting"));
  flag(kInplace, plain("inplaceops"));
  choice(alias_block(), plain("aliasblock"));
  flag(kBitfields, current("bitfields"));
  flag(kConvention, plain("conventionprinting"));
  flag(kNoCast, plain("nocastprinting"));
  choice(brace_function(), comment("braceformat", "function"));
  choice(brace_if(), comment("braceformat", "ifelse"));
  choice(brace_loop(), comment("braceformat", "loop"));
  choice(brace_switch(), comment("braceformat", "switch"));
  number(kMaxWidth, "maxlinewidth");
  number(kIndent, "indentincrement");
  number(kCommentIndent, "commentindent");
  choice(comment_style(), plain("commentstyle"));
  flag(kCommentPlate, comment("commentinstruction", "header"));
  flag(kCommentPre, comment("commentinstruction", "user2"));
  flag(kCommentEol, comment("commentinstruction", "user1"));
  flag(kCommentPost, comment("commentinstruction", "user3"));
  flag(kCommentWarn, comment("commentinstruction", "warning"));
  flag(kCommentHeader, comment("commentheader", "header"));
  flag(kCommentWarn, comment("commentheader", "warningheader"));
  choice(namespaces(), plain("namespacestrategy"));
  choice(integer_format(), plain("integerformat"));
  number(kMaxInstructions, "maxinstruction");
  number(kMaxJumpTable, "jumptablemax");
  number(kMaxBadData, "baddatacount");
  // Expert: the root action, then what's changed of it.
  const compat::Profile& catalog = compat::newest_profile();
  const std::string root = store.get(root_action_key(), context);
  if (root != "decompile") add("setaction", root);
  for (const std::string& group : action_groups()) {
    const std::string key = "decompiler.expert.group." + group;
    if (std::string v = store.get(settings::Key<std::string>{key}, context); v != kAsDefault) add("currentaction", root, group, v);
  }
  for (const compat::DecompilerRule& rule : catalog.decompiler_rules) {
    const std::string key = "decompiler.expert.rule." + std::string(rule.name);
    if (std::string v = store.get(settings::Key<std::string>{key}, context); v != kAsDefault) add("togglerule", std::string(rule.name), v);
  }
  for (const compat::DecompilerOption& option : catalog.decompiler_options) {
    if (!is_hidden(option.name)) continue;
    const std::string key = "decompiler.expert.option." + std::string(option.name);
    std::istringstream text(store.get(settings::Key<std::string>{key}, context));
    std::array<std::string, 3> values;
    for (std::string& value : values) text >> value;
    if (!values[0].empty()) add(std::string(option.name), values[0], values[1], values[2]);
  }
  add("protoeval", store.get(prototype_evaluation_key(), context));
  return out;
}

std::vector<DecompileOption> analysis_decompile_options(bool unreachable, std::string_view style) {
  std::vector<DecompileOption> out;
  if (!unreachable) out.push_back({"currentaction", std::string(style), "unreachable", "off"});
  out.push_back({"readonly", kReadonly.fallback ? "on" : "off", "", ""});
  out.push_back({"setlanguage", "c-language", "", ""});
  out.push_back({"protoeval", std::string(kCompilerSpecEvaluation), "", ""});
  return out;
}

std::string ProgramScopes::address_key(program::Address a) {
  char offset[32];
  std::snprintf(offset, sizeof offset, "%016llx", static_cast<unsigned long long>(a.offset));
  return a.space->name + "-" + offset;
}

settings::Context ProgramScopes::of(const std::string& key) const {
  settings::Context c = context;
  c.function = context.program + "\n" + key;
  return c;
}

namespace {

void read_scope(settings::Store& store, const std::filesystem::path& dir, settings::Scope scope, const std::string& id) {
  settings::LoadedScope loaded = settings::load_scope_dir(dir, scope, store.registry(), false);
  for (const auto& d : loaded.diagnostics) log_warn("settings", "{}: {}", d.source, d.message);
  store.replace_layers(scope, id, std::move(loaded.layers));
}

}  // namespace

std::set<std::string> ProgramScopes::load(settings::Store& store) const {
  std::set<std::string> functions;
  if (dir.empty()) return functions;
  read_scope(store, dir, settings::Scope::Program, context.program);
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator(dir / "functions", ec)) {
    const std::string key = entry.path().filename().string();
    functions.insert(key);
    read_scope(store, entry.path(), settings::Scope::Function, of(key).function);
  }
  return functions;
}

void ProgramScopes::unload(settings::Store& store, const std::set<std::string>& functions) const {
  store.replace_layers(settings::Scope::Program, context.program, {});
  for (const std::string& key : functions) store.replace_layers(settings::Scope::Function, of(key).function, {});
}

std::set<std::string> load_program_function_options(settings::Store& store, const ProgramScopes& scopes, const program::Program& program) {
  std::set<std::string> functions;
  const db::TableInfo* table = program.db().find_table(kFunctionOptionsTable);
  if (table == nullptr || table->schema.columns.size() != 1 || table->schema.columns[0].type.kind != db::FieldKind::String) return functions;
  (void)program.db().scan(*table, [&](const db::Record& row) {
    const std::string key = ProgramScopes::address_key(program.decode(row.key.integer));
    settings::ParsedLayer parsed = settings::parse_layer(row.values[0].bytes, program.name() + ": " + key, settings::Scope::Function, store.registry(), false);
    for (const auto& d : parsed.diagnostics) log_warn("settings", "{}: {}", d.source, d.message);
    parsed.layer.writable = true;  // where the function's options are set, and kept from
    std::vector<settings::Layer> layers;
    layers.push_back(std::move(parsed.layer));
    store.replace_layers(settings::Scope::Function, scopes.of(key).function, std::move(layers));
    functions.insert(key);
    return true;
  });
  return functions;
}

std::string function_options_text(const settings::Store& store, const ProgramScopes& scopes, program::Address function) {
  const std::optional<settings::Layer> layer = store.writable_layer(settings::Scope::Function, scopes.of(function).function);
  if (!layer || (layer->values.empty() && layer->unknown.empty())) return {};
  // As a settings file has it, less its comments, which are for a file a person opens.
  std::istringstream full(settings::render_managed(*layer, store.registry()));
  std::string out;
  for (std::string line; std::getline(full, line);) {
    if (line.empty() || line.starts_with('#')) continue;
    out += line + '\n';
  }
  return out;
}

ProgramScopes program_scopes(const std::filesystem::path& sidecar, const std::string& project_id, const std::string& program_path) {
  ProgramScopes scopes;
  scopes.context.project = project_id;
  scopes.context.program = project_id + "\n" + program_path;
  if (!sidecar.empty()) scopes.dir = sidecar / "programs" / cache_key({program_path});
  return scopes;
}

void load_project_scope(settings::Store& store, const std::filesystem::path& sidecar, const std::string& project_id) {
  if (sidecar.empty() || project_id.empty()) return;
  read_scope(store, sidecar, settings::Scope::Project, project_id);
}

namespace catalog {

const std::vector<std::string>& groups() { return action_groups(); }

std::string rule_setting(std::string_view rule) { return "decompiler.expert.rule." + std::string(rule); }

std::string group_setting(std::string_view group) { return "decompiler.expert.group." + std::string(group); }

std::vector<std::string> option_settings(std::string_view option) {
  // What decompile_options sends each for; a test holds the two together.
  static const std::vector<std::pair<std::string_view, std::string_view>> kSent = {
      {"currentaction", kPredicate.key.name},
      {"currentaction", kUnreachable.key.name},
      {"currentaction", kDoublePrecision.key.name},
      {"currentaction", kBitfields.key.name},
      {"splitdatatype", kSplitStructures.key.name},
      {"splitdatatype", kSplitArrays.key.name},
      {"splitdatatype", kSplitPointers.key.name},
      {"nanignore", nan_ignore().key.name},
      {"readonly", kReadonly.key.name},
      {"ignoreunimplemented", kIgnoreUnimplemented.key.name},
      {"inferconstptr", kInferPointers.key.name},
      {"analyzeforloops", kForLoops.key.name},
      {"nullprinting", kNullToken.key.name},
      {"inplaceops", kInplace.key.name},
      {"aliasblock", alias_block().key.name},
      {"conventionprinting", kConvention.key.name},
      {"nocastprinting", kNoCast.key.name},
      {"braceformat", brace_function().key.name},
      {"braceformat", brace_if().key.name},
      {"braceformat", brace_loop().key.name},
      {"braceformat", brace_switch().key.name},
      {"maxlinewidth", kMaxWidth.key.name},
      {"indentincrement", kIndent.key.name},
      {"commentindent", kCommentIndent.key.name},
      {"commentstyle", comment_style().key.name},
      {"commentinstruction", kCommentPlate.key.name},
      {"commentinstruction", kCommentPre.key.name},
      {"commentinstruction", kCommentEol.key.name},
      {"commentinstruction", kCommentPost.key.name},
      {"commentinstruction", kCommentWarn.key.name},
      {"commentheader", kCommentHeader.key.name},
      {"commentheader", kCommentWarn.key.name},
      {"namespacestrategy", namespaces().key.name},
      {"integerformat", integer_format().key.name},
      {"maxinstruction", kMaxInstructions.key.name},
      {"jumptablemax", kMaxJumpTable.key.name},
      {"baddatacount", kMaxBadData.key.name},
      {"setaction", root_action_key().name},
      {"protoeval", prototype_evaluation_key().name},
  };
  std::vector<std::string> out;
  for (const auto& [sent, setting] : kSent) {
    if (sent == option) out.emplace_back(setting);
  }
  if (is_hidden(option)) out.push_back("decompiler.expert.option." + std::string(option));
  return out;
}

}  // namespace catalog

Result<void> apply_overrides(DecompileSetup& setup, const DecompileOverrides& overrides) {
  const compat::Profile& profile = compat::newest_profile();
  const auto quoted = [](std::string_view name) { return "\"" + std::string(name) + "\""; };
  if (overrides.style) {
    if (std::ranges::none_of(profile.decompiler_roots, [&](const compat::DecompilerRoot& r) { return r.name == *overrides.style; })) {
      std::string known;
      for (const compat::DecompilerRoot& r : profile.decompiler_roots) known += (known.empty() ? "" : ", ") + quoted(r.name);
      return fail(Errc::InvalidArgument, "a simplification style is one of " + known + ", not " + quoted(*overrides.style));
    }
    // The call's style is the root action: one the settings picked gives way.
    std::erase_if(setup.options, [](const DecompileOption& o) { return o.element == "setaction"; });
    setup.style = *overrides.style;
  }
  // What a group is switched in: the root action in force.
  std::string root = setup.style;
  for (const DecompileOption& o : setup.options) {
    if (o.element == "setaction") root = o.p1;
  }
  for (const auto& [group, on] : overrides.groups) {
    if (!std::ranges::binary_search(catalog::groups(), group)) return fail(Errc::InvalidArgument, "the decompiler has no group of actions " + quoted(group));
    setup.options.push_back({"currentaction", root, group, on ? "on" : "off"});
  }
  for (const auto& [rule, on] : overrides.rules) {
    // By its name, or by its class in the decompiler's source: "collect_terms", "RuleCollectTerms".
    const auto known = std::ranges::find_if(profile.decompiler_rules, [&](const compat::DecompilerRule& r) { return r.name == rule || r.class_name == rule; });
    if (known == profile.decompiler_rules.end()) return fail(Errc::InvalidArgument, "the decompiler has no rule " + quoted(rule));
    setup.options.push_back({"togglerule", std::string(known->name), on ? "on" : "off", ""});
  }
  for (const DecompileOption& option : overrides.options) {
    const auto known = std::ranges::find_if(profile.decompiler_options, [&](const compat::DecompilerOption& o) { return o.name == option.element; });
    if (known == profile.decompiler_options.end()) return fail(Errc::InvalidArgument, "the decompiler has no option " + quoted(option.element));
    setup.options.push_back(option);
  }
  return {};
}

std::vector<CustomOption> custom_options(const settings::Store& store, const settings::Context& context) {
  std::vector<CustomOption> out;
  for (const Spec* spec : store.registry().all()) {
    const std::string_view key = spec->key;
    if (!key.starts_with("decompiler.analysis.") && !key.starts_with("decompiler.display.") && !key.starts_with("decompiler.expert.")) continue;
    auto resolved = store.resolve(key, context);
    if (!resolved || resolved->origin.scope == settings::Scope::Default || resolved->value == spec->default_value) continue;
    out.push_back({spec->key, settings::format_display(*spec, resolved->value), resolved->origin.scope, resolved->origin.source});
  }
  return out;
}


Result<void> register_settings(settings::Registry& registry) {
  for (const Flag* f : {&kPredicate, &kUnreachable, &kDoublePrecision, &kSplitStructures, &kSplitArrays, &kSplitPointers, &kReadonly, &kIgnoreUnimplemented,
                        &kInferPointers, &kForLoops, &kBitfields, &kNullToken, &kInplace, &kConvention, &kNoCast, &kCommentPlate, &kCommentPre, &kCommentEol,
                        &kCommentPost, &kCommentWarn, &kCommentHeader}) {
    if (auto r = add_flag(registry, *f); !r) return r;
  }
  for (const Choice* c : {&nan_ignore(), &alias_block(), &brace_function(), &brace_if(), &brace_loop(), &brace_switch(), &comment_style(), &namespaces(), &integer_format()}) {
    if (auto r = add_choice(registry, *c); !r) return r;
  }
  for (const Number* n : {&kMaxWidth, &kIndent, &kCommentIndent, &kMaxInstructions, &kMaxJumpTable, &kMaxBadData}) {
    if (auto r = add_number(registry, *n); !r) return r;
  }
  if (auto r = add_expert(registry); !r) return r;
  {
    Spec s;
    s.key = std::string(keys::bisect_timeout.name);
    s.type = Type::Duration;
    s.default_value = std::int64_t{5'000};
    s.min = 100;
    s.category = "Decompiler";
    s.doc = "How long Which Rule Did This? gives each decompile: with half the rules off, some never finish.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::processes.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{0};
    s.min = 0;
    s.max = 1024;
    s.category = "Decompiler";
    s.doc = "How many decompiler processes each program may run at once. 0 means one fewer than "
            "the CPUs Geryon may run on (the machine's, unless taskset or a container limits them).";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::timeout.name);
    s.type = Type::Duration;
    s.default_value = std::int64_t{30'000};
    s.min = 1'000;
    s.category = "Decompiler";
    s.doc = "How long one function may take to decompile before it is given up on (Ghidra's "
            "\"Decompiler Timeout\").";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::max_payload.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{50};
    s.min = 1;
    s.category = "Decompiler";
    s.doc = "Most output, in MiB, one function may give (Ghidra's \"Decompiler Max-Payload\").";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::memory_limit.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{4096};
    s.min = 0;
    s.category = "Decompiler";
    s.doc = "Most address space, in MiB, each decompiler process may use; past it that function "
            "fails. 0 means no limit.";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::cached_functions.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{256};
    s.min = 1;
    s.category = "Decompiler";
    s.doc = "How many decompiled functions each open program keeps in memory, for going back to "
            "them at once.";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::cached_styles.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{64};
    s.min = 1;
    s.category = "Decompiler";
    s.doc = "How many decompiles under another simplification style (the P-code panel's, the stage "
            "graphs') each open program keeps in memory, the oldest going first.";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::cache_size.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{1024};
    s.min = 0;
    s.category = "Decompiler";
    s.doc = "Most, in MiB, that decompiled functions may take on disk in the user cache directory, "
            "the oldest going first. 0 keeps none there.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::prefetch.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{8};
    s.min = 0;
    s.category = "Decompiler";
    s.doc = "How many of the functions it calls, then those beside it, are decompiled ahead of "
            "time while idle after a function is shown. They give way at once to anything wanted "
            "now. 0 turns this off.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::sandbox.name);
    s.type = Type::Enum;
    s.enum_values = {"strict", "off"};
    s.default_value = std::string("strict");
    s.category = "Security";
    s.doc = "How far the decompiler's processes are confined. strict leaves them no network, no "
            "other files and nothing else to run; off is for debugging. File parsers run inside "
            "Geryon itself and aren't confined.";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    s.security = true;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  return {};
}

DecompilerPool::Options pool_options(const settings::Store& store, const settings::Context& context) {
  DecompilerPool::Options o;
  o.processes = static_cast<int>(store.get(keys::processes));
  o.timeout = store.get(keys::timeout);
  o.max_output = static_cast<std::size_t>(store.get(keys::max_payload)) << 20;
  o.memory_limit = static_cast<std::uint64_t>(store.get(keys::memory_limit)) << 20;
  o.confine = store.get(keys::sandbox) != "off";
  o.options = decompile_options(store, context);
  o.cache_dir = paths::user_cache_dir() / "decompiler";
  o.cache_limit = static_cast<std::uint64_t>(store.get(keys::cache_size)) << 20;
  return o;
}

}  // namespace geryon::decomp
