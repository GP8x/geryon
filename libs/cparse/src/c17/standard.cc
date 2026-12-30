#include "geryon/cparse/standard.hh"

#include <set>

#include "../monitor_tick.hh"
#include "geryon/cparse/predefines.hh"
#include "../c_parser.hh"
#include "builder.hh"
#include "geryon/compat/compat.hh"
#include "geryon/cparse/ghidra_preprocessor.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "parser.hh"
#include "preprocessor.hh"

namespace geryon::cparse {

namespace {

/// The preprocessor's options for a job: its include paths and -I options, its -D and -U, the
/// standard's macros and the compiler's set.
Result<c17::PreprocessorOptions> preprocessor_options(const ParseJob& job, const StandardOptions& options, std::string& set_id,
                                                      const ParseMonitor* monitor, const PredefinedSet** chosen = nullptr) {
  const ResolvedJob resolved = resolve(job);
  c17::PreprocessorOptions o;
  o.working_dir = job.working_dir;
  o.include_paths = resolved.include_paths;
  for (const std::string& arg : parse_options(resolved.options)) {
    if (arg.starts_with("-I")) {
      o.include_paths.push_back(arg.substr(2));
    } else if (arg.starts_with("-D")) {
      o.defines.push_back(arg.substr(2));
    } else if (arg.starts_with("-U")) {
      o.undefines.push_back(arg.substr(2));
    }
  }
  const PredefinedSet* set = nullptr;
  if (options.predefined == "none") {
    set_id = "none";
  } else if (!options.predefined.empty()) {
    set = predefined_set(options.predefined);
    if (set == nullptr) return fail(Errc::NotFound, "no predefined macro set " + options.predefined);
  } else {
    const std::string language = !options.language.empty() ? options.language : job.profile.language.value_or("");
    const std::string compiler = !options.compiler.empty() ? options.compiler : job.profile.compiler.value_or("");
    set = choose_predefined(language, compiler);
    set_id = "none";
  }
  // A compiler's set has the standard's macros as that compiler defines them (MSVC's no
  // __STDC__, as its headers expect); without one, the standard's own.
  if (set != nullptr) {
    o.predefines = std::string(set->text);
    set_id = std::string(set->id);
    const auto words = [](std::string_view list) {
      std::set<std::string, std::less<>> out;
      for (std::size_t at = 0; at < list.size();) {
        const auto space = list.find(' ', at);
        out.emplace(list.substr(at, space == std::string_view::npos ? std::string_view::npos : space - at));
        if (space == std::string_view::npos) break;
        at = space + 1;
      }
      return out;
    };
    o.asks.given = true;
    o.asks.features = words(set->features);
    o.asks.extensions = words(set->extensions);
    o.asks.attributes = words(set->attributes);
    o.asks.c_attributes = words(set->c_attributes);
    o.asks.builtins = words(set->builtins);
  } else {
    o.predefines = std::string(standard_predefines());
  }
  o.error_limit = options.error_limit;
  o.keep_output = options.keep_output;
  o.case_insensitive_includes = options.includes_case == "always" || (options.includes_case == "msvc" && set != nullptr && set->compiler == "msvc");
  o.monitor = monitor;
  if (chosen != nullptr) *chosen = set;
  return o;
}

void add_files(c17::Preprocessor& pp, const ParseJob& job) {
  for (const std::string& f : resolve(job).files) {
    const auto first = f.find_first_not_of(" \t");
    if (first == std::string::npos || f[first] == '#') continue;
    pp.add_file(f);
  }
}

}  // namespace

Result<StandardPreprocessed> standard_preprocess(const ParseJob& job, const StandardOptions& options, const ParseMonitor* monitor) {
  StandardPreprocessed out;
  auto o = preprocessor_options(job, options, out.predefined, monitor);
  if (!o) return std::unexpected(o.error());
  c17::Preprocessor pp(std::move(*o));
  add_files(pp, job);
  try {
    while (pp.next().kind != c17::Tok::Eof) {
    }
  } catch (const ParseCanceled&) {
    return fail(Errc::Canceled, "the parse was canceled");
  }
  out.output = pp.output();
  if (!out.output.empty() && out.output.back() != '\n') out.output += '\n';
  for (const c17::Diagnostic& d : pp.diagnostics()) {
    out.messages += d.text();
    if (d.level == c17::Diagnostic::Level::Warning) ++out.warnings;
  }
  out.errors = pp.errors();
  return out;
}

Result<StandardChecked> standard_check(const ParseJob& job, const StandardOptions& options, const ParseMonitor* monitor) {
  StandardChecked out;
  const PredefinedSet* set = nullptr;
  auto o = preprocessor_options(job, options, out.predefined, monitor, &set);
  if (!o) return std::unexpected(o.error());
  o->keep_output = false;
  c17::Preprocessor pp(std::move(*o));
  add_files(pp, job);
  c17::ParserOptions po;
  po.target = set != nullptr ? c17::Target::from_set(*set) : c17::Target::fallback();
  po.ms_extensions = set != nullptr && set->compiler == "msvc";
  po.gcc_recovery = set != nullptr && set->compiler == "gcc";
  c17::Parser parser(pp, std::move(po));
  c17::Unit unit;
  try {
    unit = parser.parse();
  } catch (const ParseCanceled&) {
    return fail(Errc::Canceled, "the parse was canceled");
  }
  std::set<const void*> seen;
  for (const c17::Entity& e : unit.entities) {
    switch (e.kind) {
      case c17::Entity::Kind::Record:
        if (seen.insert(e.type->record.get()).second) ++out.declared[e.type->record->is_union ? "union" : "structure"];
        break;
      case c17::Entity::Kind::Enum:
        if (seen.insert(e.type->enumdef.get()).second) ++out.declared["enum"];
        break;
      case c17::Entity::Kind::Typedef: ++out.declared["typedef"]; break;
      case c17::Entity::Kind::Function: ++out.declared["function"]; break;
      case c17::Entity::Kind::Object: ++out.declared["object"]; break;
    }
  }
  for (const c17::Diagnostic& d : pp.diagnostics()) {
    out.messages += d.text();
    if (d.level == c17::Diagnostic::Level::Warning) ++out.warnings;
  }
  out.errors = pp.errors();
  out.skipped = unit.skipped;
  out.objc_skipped = unit.objc_skipped;
  return out;
}

Result<ParseOutcome> standard_parse_in_step(edit::Editor& editor, const ParseJob& job, const ParseMonitor* monitor) {
  const StandardSettings& st = job.standard;
  StandardOptions so;
  so.predefined = st.predefined;
  so.error_limit = st.error_limit;
  so.keep_output = st.write_output;
  so.includes_case = st.includes_case;
  // The set is the target's architecture's: the program's, or the one the archive names.
  if (const program::Program* p = editor.program()) {
    so.language = p->language_id();
    so.compiler = p->compiler_spec_id();
  } else if (const auto& a = editor.types().architecture()) {
    so.language = a->first;
    so.compiler = a->second;
  }
  ParseOutcome out;
  out.mode = ParseMode::Standard;
  const PredefinedSet* set = nullptr;
  auto o = preprocessor_options(job, so, out.predefined, monitor, &set);
  if (!o) return std::unexpected(o.error());
  c17::Preprocessor pp(std::move(*o));
  // The layouts: the target's sizes with the compiler's rules, or the compiler's own (sizes).
  const c17::Target archive = c17::Target::from_organization(editor.types().organization());
  const c17::Target compiler = set != nullptr ? c17::Target::from_set(*set) : archive;
  const c17::Target target = st.sizes == "compiler" ? compiler : archive.with_rules_of(compiler);
  if (set != nullptr) {
    const std::vector<std::string> differ = archive.differences(compiler);
    if (!differ.empty()) {
      std::string list;
      for (const std::string& d : differ) list += (list.empty() ? "" : "; ") + d;
      c17::Token where;
      where.file = -1;
      pp.report(c17::Diagnostic::Level::Warning, where,
                std::string("the target's data organization and ") + std::string(set->id) + "'s compiler differ (" + list + "): " +
                    (st.sizes == "compiler" ? "the compiler's sizes are used" : "the target's sizes are used"));
    }
  }
  add_files(pp, job);
  c17::ParserOptions po;
  po.target = target;
  po.ms_extensions = set != nullptr && set->compiler == "msvc";
  po.gcc_recovery = set != nullptr && set->compiler == "gcc";
  po.name_function_objects = st.name_function_objects;
  po.rename_typedef_enums = st.rename_typedef_enums;
  c17::Parser parser(pp, std::move(po));
  c17::Unit unit;
  try {
    unit = parser.parse();
  } catch (const ParseCanceled&) {
    return fail(Errc::Canceled, "the parse was canceled");
  }
  out.preprocessed = true;
  out.errors = pp.errors();
  out.skipped = unit.skipped;
  out.applied = st.apply_with_errors || out.errors == 0;
  if (out.applied) {
    // The step says its type tables changed rather than listing each record.
    editor.list_no_type_changes();
    editor.keep_deleted_types(true);
    edit::TypeMaker maker(editor);
    maker.cut_stale_views(true);
    maker.shallow_views(true);
    c17::BuildOptions bo;
    bo.categories_by_header = st.categories_by_header;
    bo.functions_category = st.functions_category;
    bo.compiler_layouts = st.compiler_layouts;
    auto built = c17::build_types(maker, unit, pp.files(), target, bo);
    if (!built) {
      maker.release();
      return std::unexpected(built.error());
    }
    out.laid_out = std::move(built->laid_out);
    out.differ = std::move(built->differ);
    out.problems = std::move(built->problems);
    if (st.defines) {
      // Each macro the files define whose expansion is an integer constant expression, in the
      // order they were defined, as Ghidra's define_NAME enums.
      std::vector<DefineEquate> equates;
      for (const auto& [macro, tokens] : pp.object_macros()) {
        const auto value = parser.constant(tokens);
        if (!value) continue;
        DefineEquate eq;
        eq.name = macro->name;
        eq.value = *value;
        if (macro->file >= 0 && st.categories_by_header) eq.header = c17::header_name(pp.files()[static_cast<std::size_t>(macro->file)]);
        equates.push_back(std::move(eq));
      }
      if (auto r = add_define_equates(maker, equates); !r) {
        maker.release();
        return std::unexpected(r.error());
      }
    }
    maker.release();
  }
  out.output = pp.output();
  if (!out.output.empty() && out.output.back() != '\n') out.output += '\n';
  for (const c17::Diagnostic& d : pp.diagnostics()) {
    out.c_messages += d.text();
    if (d.level == c17::Diagnostic::Level::Warning) ++out.warnings;
  }
  out.ok = out.errors == 0;
  return out;
}

}  // namespace geryon::cparse
