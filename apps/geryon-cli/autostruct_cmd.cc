// `geryon-cli auto-struct`: Auto Create Structure on each pointer-sized parameter
// of a program's functions, for tools/oracle/types/autostruct-check.py. Each is run as
// FillOutStructureCmd runs it from the listing (the parameter's storage, computeHighVariable),
// applied as a step, written out as a JSON line, and undone, each from the program as it was
// (OracleAutoStruct.java opens it afresh for each). The program must be a copy: it's opened for
// writing.

#include "autostruct_cmd.hh"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/auto_structure.hh"
#include "geryon/edit/editor.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/project.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

/// DataType.getPathName of a variable's type: a stored one's path; a pointer's its target's with
/// " *"; a class structure not made yet where it would go; else its name at the root.
std::string type_path(const program::DataTypeManager& types, const program::VarType& t) {
  switch (t.kind) {
    case program::VarType::Kind::Stored:
      if (t.id != 0 && types.find(t.id) != nullptr) return types.path(t.id);
      break;
    case program::VarType::Kind::Pointer: {
      const std::string target = t.target != nullptr ? type_path(types, *t.target) : std::string("/pointer");
      if (t.target == nullptr) return target;
      const int size = t.size;
      return target + " *" + (size > 0 && size != types.organization().pointer_size ? std::to_string(size * 8) : std::string());
    }
    case program::VarType::Kind::Placeholder: return (t.category == "/" ? std::string() : t.category) + "/" + t.name;
    default: break;
  }
  return "/" + program::var_type_name(types, t);
}

}  // namespace

int run_auto_struct(const settings::Store& store, const AutoStructArgs& args) {
  auto locator = project::Locator::from_path(args.project);
  if (!locator) return report(locator.error());
  auto project = project::Project::open_for_write(*locator);
  if (!project) return report(project.error());
  const auto [folder, name] = project::split_path(args.program);
  auto files = (*project)->files(folder);
  if (!files) return report(files.error());
  const project::FileEntry* file = nullptr;
  for (const project::FileEntry& f : *files) {
    if (f.name == name) file = &f;
  }
  if (file == nullptr) return report(Error{Errc::NotFound, "no file " + args.program});
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto database = db::Database::open(file->item.data_dir, db::unpack_options(store));
  if (!database) return report(database.error());
  auto program = program::Program::open(std::move(*database), name, *languages, *install.selected->profile);
  if (!program) return report(program.error());
  auto editor = edit::Editor::open(**program, file->item.data_dir, db::store_options(store));
  if (!editor) return report(editor.error());
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  auto config = listing::ListingModel::default_config(**program);
  config.guids = &*guids;
  auto opened = listing::ListingModel::open(**program, config);
  if (!opened) return report(opened.error());
  std::unique_ptr<listing::ListingModel> model = std::move(*opened);
  (*editor)->use_model(model.get());
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*install.selected, tool).path.value_or(std::filesystem::path());
  }
  if (binary.empty()) return report(Error{Errc::NotFound, "the install has no decompile"});
  const decomp::Ids ids((*program)->profile());
  // FillOutStructureHelper.setUpDecompiler: C, the syntax tree, the "decompile" style. A pool for
  // each run, so that nothing's kept from before an undo.
  std::unique_ptr<decomp::DecompilerPool> pool;
  const auto open_pool = [&]() -> Result<void> {
    pool.reset();
    decomp::DecompilerPool::Options options = decomp::pool_options(store);
    options.binary = binary;
    options.processes = 1;
    options.syntax_tree = true;
    if (args.timeout > 0) options.timeout = std::chrono::seconds(args.timeout);
    auto made = decomp::DecompilerPool::open(*model, std::move(options));
    if (!made) return std::unexpected(made.error());
    pool = std::move(*made);
    return {};
  };
  int decompiles = 0;
  const edit::DecompileFor decompile = [&](const program::Function& f) -> Result<decomp::DecodedFunction> {
    std::optional<Result<decomp::Decompiled>> answer;
    pool->submit(f, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> done) { answer = std::move(done); });
    pool->wait();
    ++decompiles;
    if (!answer || !*answer) return fail(Errc::Internal, "the decompile failed");
    if ((*answer)->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, (*answer)->error);
    return decomp::decode_function(ids, (*program)->addresses(), (*answer)->output);
  };
  edit::AutoStructureOptions options;
  if (args.depth >= 0) options.call_depth = args.depth;
  if (args.cut_off >= 0) options.cut_off = args.cut_off;
  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});

  // The functions and their parameters as they are before any run (each run is undone).
  struct Job {
    program::Address entry;
    int index = 0;
    program::Address storage;
  };
  std::vector<Job> jobs;
  const int pointer = model->types().organization().pointer_size;
  for (const program::Function& f : model->functions().all()) {
    if (f.external || f.thunked) continue;
    const std::vector<program::Variable> params = model->functions().parameters(f);
    for (std::size_t i = 0; i < params.size(); ++i) {
      const program::VarType t = model->functions().data_type(params[i]);
      const int length = t.kind == program::VarType::Kind::Stored ? model->types().length(t.id) : t.size > 0 ? t.size : pointer;
      if (length > pointer || params[i].storage.varnodes.empty()) continue;  // the action's isEnabledForContext
      jobs.push_back({f.entry, static_cast<int>(i), params[i].storage.varnodes.front().address});
    }
    if (args.limit > 0 && static_cast<int>(jobs.size()) >= args.limit) break;
  }
  int made = 0;
  const auto start = std::chrono::steady_clock::now();
  for (const Job& job : jobs) {
    nlohmann::json line{{"entry", job.entry.offset}, {"param", job.index}};
    const program::Function* function = model->function_at(job.entry);
    if (function == nullptr) continue;
    if (auto r = open_pool(); !r) return report(r.error());
    auto root = decompile(*function);
    if (!root || !root->tree) {
      line["result"] = "nodecompile";
      std::fprintf(out, "%s\n", line.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str());
      continue;
    }
    const auto var = edit::variable_at_storage(*root, job.storage, function->entry);
    if (!var) {
      line["result"] = "novar";
      std::fprintf(out, "%s\n", line.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str());
      continue;
    }
    auto plan = edit::plan_structure(**editor, model->functions(), *function, *root, *var, decompile, options);
    if (!plan || !*plan) {
      line["result"] = plan ? "none" : "error: " + plan.error().message;
      std::fprintf(out, "%s\n", line.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str());
      continue;
    }
    const std::string function_name = model->symbols().name(*function->symbol);
    edit::AppliedStructure applied;
    auto step = (*editor)->step("Fill Out Structure", [&]() -> Result<void> {
      auto a = edit::apply_structure(**editor, *function, function_name, *root, *var, -1, **plan, options);
      if (!a) return std::unexpected(a.error());
      applied = *a;
      return {};
    });
    if (!step) {
      line["result"] = "error: " + step.error().message;
      std::fprintf(out, "%s\n", line.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str());
      continue;
    }
    model->apply((*editor)->changes());
    ++made;
    // What it made: the structure's defined components, and the function's parameters now.
    const program::DataTypeManager& types = model->types();
    line["result"] = "ok";
    line["structure"] = types.path(applied.structure);
    line["length"] = types.length(applied.structure);
    nlohmann::json fields = nlohmann::json::array();
    if (const program::DataTypeRecord* r = types.find(applied.structure)) {
      for (const program::TypeComponent& c : r->components) {
        fields.push_back(nlohmann::json{c.offset, c.length, types.path(c.type), c.name ? nlohmann::json(*c.name) : nlohmann::json(nullptr),
                                        c.comment ? nlohmann::json(*c.comment) : nlohmann::json(nullptr)});
      }
    }
    line["fields"] = fields;
    line["class"] = applied.made_class;
    if (const program::Function* now = model->function_at(job.entry)) {
      nlohmann::json params = nlohmann::json::array();
      for (const program::Variable& v : model->functions().parameters(*now)) params.push_back(type_path(types, model->functions().data_type(v)));
      line["params"] = params;
      line["name"] = model->symbols().path(*now->symbol);
    }
    std::fprintf(out, "%s\n", line.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str());
    // Undone: each starts from the program as it was, as the oracle opens it afresh for each.
    if (auto r = (*editor)->undo(); !r) return report(r.error());
    model->apply((*editor)->changes());
    (*editor)->discard_undone();
  }
  const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
  std::fprintf(stderr, "%zu variables, %d structures, %d decompiles, %.1f s\n", jobs.size(), made, decompiles, seconds);
  if (out != stdout) std::fclose(out);
  return 0;
}

}  // namespace geryon::cli
