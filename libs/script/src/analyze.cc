// p.analyze(): the native analyzers over a program a script opened, set up from the settings as
// `geryon-cli analyze` sets them up; for one of the application's, the application's own analysis.

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <nanobind/nanobind.h>

#include "errors.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/edit/editor.hh"
#include "geryon/importer/importer.hh"
#include "geryon/project/filesystem.hh"
#include "host.hh"
#include "view.hh"

namespace nb = nanobind;

namespace geryon::script::detail {

namespace {

/// What the application says of its analysis, once it's over.
[[nodiscard]] Analyzed from_value(const changeset::Value& value) {
  Analyzed out;
  if (const changeset::Value* completed = value.find("completed"); completed != nullptr && completed->as_bool() != nullptr) out.completed = *completed->as_bool();
  if (const changeset::Value* messages = value.find("messages"); messages != nullptr && messages->as_list() != nullptr) {
    for (const changeset::Value& message : *messages->as_list()) {
      if (message.as_text() != nullptr) out.messages.push_back(*message.as_text());
    }
  }
  if (const changeset::Value* times = value.find("times"); times != nullptr && times->as_object() != nullptr) {
    for (const auto& [task, ms] : *times->as_object()) out.times.emplace_back(task, ms.as_real().value_or(0));
  }
  return out;
}

}  // namespace

Analyzed ProgramView::analyze(const std::vector<std::string>& only, const std::vector<std::string>& disable,
                              std::function<Result<void>(analysis::Manager&)> work) {
  (void)live();
  refuse_in_analysis("another analysis");
  if (block) throw nb::value_error("a program is analyzed outside a transaction or a dry run");
  // A name that isn't an analyzer's is the caller's mistake, wherever the program is.
  auto enabled = analysis::enabled_by(only, disable);
  if (!enabled) throw nb::value_error(enabled.error().message.c_str());
  if (inbox != nullptr) {
    if (auto why = why_read_only()) raise_error("ReadOnly", "the program " + path + " can't be changed: " + *why);
    SharedProgram::Request request;
    request.kind = SharedProgram::Request::Kind::Analyze;
    request.analyzers = std::move(*enabled);
    request.worker = std::move(work);
    return from_value(ask(std::move(request)));
  }

  edit::Editor& e = writer();
  before_change();
  applier.reset();  // what the run writes after it is a step of its own
  const Host::Ghidra* ghidra = unwrap(Host::get().ghidra());
  const settings::Store& store = *unwrap(Host::get().store());
  const lang::OpinionService* opinions = unwrap(Host::get().opinions());

  analysis::Manager manager(e, *model, ghidra->install.root);
  decomp::DecompilerPool::Options decompiler = decomp::pool_options(store);
  decompiler.binary = ghidra->decompiler;
  manager.set_decompiler(std::move(decompiler));
  manager.set_overwrite_policy(analysis::overwrite_policy(store));
  manager.set_debug_file_search(store.get(analysis::keys::debug_file_search), store.get(analysis::keys::debug_file_storage));
  std::vector<std::string> servers = store.get(analysis::keys::pdb_symbol_search);
  std::erase(servers, std::string());
  manager.set_pdb_symbol_search(store.get(analysis::keys::pdb_symbol_storage), std::move(servers));
  manager.set_function_id_files(store.get(analysis::keys::fid_added), store.get(analysis::keys::fid_inactive));
  // An external debug file is loaded as the program was; the project's other programs are what
  // External Symbol Resolver reads.
  const importer::Importer importer(ghidra->languages, *opinions, *ghidra->profile, db::store_options(store), ghidra->install.root);
  manager.set_file_loader([&](const program::Program& like, const std::filesystem::path& external) -> Result<analysis::Manager::LoadedFile> {
    auto loaded = importer.load_like(like, external, std::filesystem::temp_directory_path() / "geryon-external-debug");
    if (!loaded) return std::unexpected(loaded.error());
    return analysis::Manager::LoadedFile{*loaded, &importer::Importer::model_of(**loaded)};
  });
  project::Project* in = project != nullptr && !project->closed() ? project->project.get() : nullptr;
  if (in != nullptr) {
    manager.set_project_files(analysis::Manager::ProjectFiles{path, [&, in](const std::string& other) -> Result<std::set<std::string>> {
                                                                auto library = importer::open_library_program(in->real_file(other), other, ghidra->languages, *ghidra->profile);
                                                                if (!library) return std::unexpected(library.error());
                                                                return importer::exported_names(**library);
                                                              }});
  }
  const bool developer = store.get(analysis::keys::developer_options);
  for (auto& analyzer : analysis::native_analyzers()) {
    if (developer) analyzer->show_developer_options();
    manager.add(std::move(analyzer));
  }
  manager.set_default_off(store.get(analysis::keys::default_off));
  manager.read_options();
  for (const auto& [name, on] : *enabled) manager.set_enabled(name, on);

  // It runs on a thread of its own, while this one, without Python's lock, looks for an
  // interrupt. Nothing else may read the program meanwhile: analysis is writing it.
  struct Run {
    std::mutex mutex;
    std::condition_variable changed;
    std::optional<Result<void>> result;
  } run;
  analysis::Monitor monitor;
  busy = true;
  std::thread worker([&] {
    Result<void> r;
    if (work) {
      // AutoAnalysisManager.scheduleWorker: the worker, then what it changed and scheduled.
      r = work(manager);
      if (r) r = manager.run(monitor, true);  // one step of undo with the worker's
    } else {
      manager.re_analyze_all();
      r = manager.run(monitor);
    }
    // GhidraProgramUtilities.markProgramAnalyzed: an analysis's, not a worker's.
    if (r && !monitor.canceled() && !work) {
      constexpr int kBoolean = 4;
      r = manager.step("Mark Analyzed", [&]() -> Result<void> { return e.set_option("Program Information", "Analyzed", kBoolean, "true"); });
    }
    const std::lock_guard lock(run.mutex);
    run.result = std::move(r);
    run.changed.notify_all();
  });
  bool interrupted = false, by_signal = false;
  {
    const NoSync holding;  // looking for signals can run Python
    for (;;) {
      {
        nb::gil_scoped_release release;
        std::unique_lock lock(run.mutex);
        if (run.changed.wait_for(lock, std::chrono::milliseconds(100), [&] { return run.result.has_value(); })) break;
      }
      if (interrupted) continue;  // it's winding down
      if (PyErr_CheckSignals() != 0) {
        interrupted = by_signal = true;
      } else if (Host::get().cancel_requested()) {
        interrupted = true;
      }
      if (interrupted) monitor.cancel();
    }
    nb::gil_scoped_release release;
    worker.join();
  }
  busy = false;
  // What it replaced and kept under the overwrite policy is recorded with the program, when saved.
  for (edit::Overwritten& o : manager.take_overwritten()) overwritten.push_back(std::move(o));
  if (interrupted) {
    // What it did until then stays, as steps of undo.
    if (!by_signal) PyErr_SetNone(PyExc_KeyboardInterrupt);
    throw nb::python_error();
  }
  unwrap(std::move(*run.result));
  Analyzed out;
  out.messages = manager.messages();
  for (const auto& [task, ms] : manager.times()) out.times.emplace_back(task, ms);
  return out;
}

}  // namespace geryon::script::detail
