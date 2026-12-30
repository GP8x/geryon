#include "decomp_cmd.hh"

#include <array>
#include <chrono>
#include <cstdio>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "dump_cmd.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

}  // namespace

int run_decompile(const settings::Store& store, const DecompArgs& args) {
  DumpArgs where_args;
  where_args.target = args.target;
  where_args.program = args.program;
  auto where = locate_program(where_args);
  if (!where) return report(where.error());
  auto database = db::Database::open(where->first, db::unpack_options(store));
  if (!database) return report(database.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  auto program = program::Program::open(std::move(*database), where->second, *languages, *install.selected->profile);
  if (!program) return report(program.error());
  auto config = listing::ListingModel::default_config(**program);
  config.guids = &*guids;
  auto model = listing::ListingModel::open(**program, std::move(config));
  if (!model) return report(model.error());
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*install.selected, tool).path.value_or(std::filesystem::path());
  }
  if (binary.empty()) return report(Error{Errc::NotFound, "the install has no decompile"});
  const decomp::Ids ids((*program)->profile());
  std::mutex answers;
  std::map<std::string, int> asked;
  decomp::DecompilerPool::Options options = decomp::pool_options(store);
  options.binary = binary;
  if (args.jobs > 0) options.processes = args.jobs;
  options.syntax_tree = args.tree;
  if (args.timeout > 0) options.timeout = std::chrono::seconds(args.timeout);
  if (!options.confine) std::fprintf(stderr, "warning: security.sandbox is off: the decompiler runs unconfined\n");
  if (args.trace) {
    options.trace = [&](std::string_view q) {
      const std::lock_guard<std::mutex> lock(answers);
      ++asked[std::string(q)];
    };
  }
  auto pool = decomp::DecompilerPool::open(**model, std::move(options));
  if (!pool) return report(pool.error());
  const std::optional<program::Address> wanted = args.function.empty() ? std::nullopt : (*model)->find(args.function);
  if (!args.function.empty() && !wanted) return report(Error{Errc::NotFound, "no function " + args.function});
  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});
  std::vector<const program::Function*> functions;
  for (const program::Function& f : (*model)->functions().all()) {
    if (!f.external && (!wanted || f.entry == *wanted)) functions.push_back(&f);
  }
  if (!args.debug_xml.empty()) {
    if (functions.size() != 1) return report(Error{Errc::InvalidArgument, "--debug-xml wants one --function"});
    auto setup = std::make_shared<decomp::DecompileSetup>();
    setup->debug_dump = true;
    setup->options = decomp::pool_options(store).options;
    setup->syntax_tree = args.tree;
    std::optional<Error> problem;
    (*pool)->submit(*functions.front(), decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> done) {
      if (!done) {
        problem = done.error();
        return;
      }
      std::FILE* dump = std::fopen(args.debug_xml.c_str(), "w");
      if (dump == nullptr || std::fwrite(done->output.data(), 1, done->output.size(), dump) != done->output.size()) problem = Error{Errc::Io, "can't write " + args.debug_xml};
      if (dump != nullptr) std::fclose(dump);
    }, setup);
    (*pool)->wait();
    if (problem) return report(*problem);
    return 0;
  }
  // One at a time, in order, whichever finishes first.
  std::map<std::size_t, std::string> finished;
  std::size_t next = 0;
  std::optional<Error> failed;
  const auto text_of = [&](const program::Function& f, const decomp::Decompiled& done) -> Result<std::string> {
    std::string text;
    if (done.status == decomp::Decompiled::Status::Ok) {
      auto function = decomp::decode_function(ids, (*program)->addresses(), done.output);
      if (!function) return std::unexpected(function.error());
      text = decomp::c_text(function->lines);
    }
    if (!args.json) {
      if (!done.error.empty()) std::fprintf(stderr, "%s: %s\n", f.entry.str().c_str(), done.error.c_str());
      return text;
    }
    constexpr std::array<const char*, 4> kStatus = {"ok", "error", "timeout", "stopped"};
    const bool ok = done.status == decomp::Decompiled::Status::Ok;
    return nlohmann::json{{"t", "decomp"}, {"entry", f.entry.str()}, {"name", (*model)->symbols().name(*f.symbol)},
                          {"status", kStatus[static_cast<std::size_t>(done.status)]}, {ok ? "c" : "error", ok ? text : done.error}}
               .dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n";
  };
  for (std::size_t i = 0; i < functions.size(); ++i) {
    (*pool)->submit(*functions[i], decomp::DecompilerPool::Priority::Batch, [&, i](const program::Function& f, Result<decomp::Decompiled> done) {
      Result<std::string> text = done ? text_of(f, *done) : std::unexpected(done.error());
      const std::lock_guard<std::mutex> lock(answers);
      if (!text) {
        failed = text.error();
        return;
      }
      finished.emplace(i, std::move(*text));
      for (auto it = finished.find(next); it != finished.end(); it = finished.find(++next)) {
        std::fputs(it->second.c_str(), out);
        finished.erase(it);
      }
    });
  }
  (*pool)->wait();
  if (out != stdout) std::fclose(out);
  if (failed) return report(*failed);
  for (const auto& [query, count] : asked) std::fprintf(stderr, "%6d %s\n", count, query.c_str());
  return 0;
}

}  // namespace geryon::cli
