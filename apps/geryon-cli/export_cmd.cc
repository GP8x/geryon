#include "export_cmd.hh"

#include <cstdio>

#include "dump_cmd.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/packed.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/export/export.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.message.c_str());
  return 1;
}

}  // namespace

int run_export(const settings::Store& store, const ExportArgs& args) {
  if (args.list) {
    for (const exporting::Format& f : exporting::formats()) {
      std::printf("%-9s %s%s: %s\n", std::string(f.id).c_str(), std::string(f.name).c_str(), f.ghidra_reads ? " (Ghidra reads it)" : "", std::string(f.about).c_str());
    }
    return 0;
  }
  if (args.format.empty() || args.output.empty()) return report(Error{Errc::InvalidArgument, "--format and -o are wanted (--list for the formats)"});
  DumpArgs where_args;
  where_args.target = args.target;
  where_args.program = args.program;
  auto where = locate_program(where_args);
  if (!where) return report(where.error());
  auto database = db::Database::open(where->first, db::unpack_options(store));
  if (!database) return report(database.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  if (install.selected->profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto program = program::Program::open(std::move(*database), where->second, *languages, *install.selected->profile);
  if (!program) return report(program.error());
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  auto config = listing::ListingModel::default_config(**program);
  config.guids = &*guids;  // the names the decompiler sees, as decompile's
  auto model = listing::ListingModel::open(**program, std::move(config));
  if (!model) return report(model.error());

  exporting::Source source;
  source.program = program->get();
  source.model = model->get();
  const std::filesystem::path item = where->first;
  // A saved program's buffer file is packed as it is (DomainFile.packFile).
  source.buffer_file = [item]() -> Result<std::filesystem::path> {
    std::error_code ec;
    if (std::filesystem::is_directory(item, ec)) return db::current_buffer_file(item);
    return fail(Errc::Unsupported, "A packed file is exported by copying it");
  };
  // C: the decompiler as decompile runs it, and an editor the types are written through.
  std::unique_ptr<edit::Editor> editor;
  std::unique_ptr<decomp::DecompilerPool> pool;
  source.decompiler = [&]() -> Result<decomp::DecompilerPool*> {
    if (pool != nullptr) return pool.get();
    std::filesystem::path binary;
    for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
      if (tool.name == "decompile") binary = ghidra_env::find_native(*install.selected, tool).path.value_or(std::filesystem::path());
    }
    if (binary.empty()) return fail(Errc::NotFound, "the install has no decompile");
    decomp::DecompilerPool::Options options = decomp::pool_options(store);
    options.binary = binary;
    options.syntax_tree = true;
    if (!options.confine) std::fprintf(stderr, "warning: security.sandbox is off: the decompiler runs unconfined\n");
    auto opened = decomp::DecompilerPool::open(**model, std::move(options));
    if (!opened) return std::unexpected(opened.error());
    pool = std::move(*opened);
    return pool.get();
  };
  source.editor = [&]() -> Result<edit::Editor*> {
    if (editor != nullptr) return editor.get();
    auto opened = edit::Editor::open(**program, where->first);
    if (!opened) return std::unexpected(opened.error());
    editor = std::move(*opened);
    return editor.get();
  };
  exporting::Request request;
  request.format = args.format;
  request.out = args.output;
  for (const std::string& kv : args.set) {
    const std::size_t eq = kv.find('=');
    if (eq == std::string::npos) return report(Error{Errc::InvalidArgument, "--set takes key=value: " + kv});
    request.options[kv.substr(0, eq)] = kv.substr(eq + 1);
  }
  for (const std::string& w : args.within) {
    const std::size_t dots = w.find("..");
    const auto first = (*program)->addresses().parse(dots == std::string::npos ? w : w.substr(0, dots));
    const auto last = (*program)->addresses().parse(dots == std::string::npos ? w : w.substr(dots + 2));
    if (!first || !last || *last < *first) return report(Error{Errc::Parse, "not an address or a range of them: " + w});
    if (!request.within) request.within.emplace();
    request.within->add(*first, *last);
  }
  auto done = exporting::run(source, request);
  if (!done) return report(done.error());
  for (const std::string& note : done->notes) std::fprintf(stderr, "note: %s\n", note.c_str());
  std::printf("%llu bytes written to %s\n", static_cast<unsigned long long>(done->bytes), args.output.c_str());
  return 0;
}

}  // namespace geryon::cli
