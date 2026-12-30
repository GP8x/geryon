// gy.fid: Function ID databases made, searched, flagged and populated from a script, and
// a function's hash and explanation. python/geryon/fid.py wraps these.

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <nanobind/stl/map.h>
#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/analysis/analyzer.hh"
#include "geryon/analysis/fid.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/packed.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/formats/fid/fid.hh"
#include "geryon/formats/fid/fid_writer.hh"
#include "geryon/importer/fid_populate.hh"
#include "geryon/importer/importer.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "host.hh"
#include "view.hh"

namespace geryon::script::detail {

namespace {

namespace fid = formats::fid;

/// A database open to read and change: a packed .fidb, or a raw .fidbf.
struct PyFidDatabase {
  std::filesystem::path path;
  bool packed = true;
  std::shared_ptr<fid::Writer> writer;
};

[[nodiscard]] fid::Writer& writer_of(PyFidDatabase& db) {
  if (!db.writer) raise_error("Error", "the database is closed");
  return *db.writer;
}

[[nodiscard]] std::vector<std::string> flag_names(int flags) {
  std::vector<std::string> out;
  if ((flags & fid::FunctionRecord::kHasTerminator) != 0) out.emplace_back("terminator");
  if ((flags & fid::FunctionRecord::kAutoPass) != 0) out.emplace_back("auto_pass");
  if ((flags & fid::FunctionRecord::kAutoFail) != 0) out.emplace_back("auto_fail");
  if ((flags & fid::FunctionRecord::kForceSpecific) != 0) out.emplace_back("force_specific");
  if ((flags & fid::FunctionRecord::kForceRelation) != 0) out.emplace_back("force_relation");
  return out;
}

[[nodiscard]] nb::dict hash_dict(const fid::HashQuad& h) {
  nb::dict d;
  d["code_units"] = h.code_unit_size;
  d["full_hash"] = h.full_hash;
  d["specific_additional"] = h.specific_hash_additional_size;
  d["specific_hash"] = h.specific_hash;
  return d;
}

[[nodiscard]] nb::dict library_dict(const fid::LibraryRecord& l) {
  nb::dict d;
  d["id"] = l.id;
  d["family"] = l.family.value_or("");
  d["version"] = l.version.value_or("");
  d["variant"] = l.variant.value_or("");
  d["ghidra_version"] = l.ghidra_version.value_or("");
  d["language"] = l.language_id.value_or("");
  d["language_version"] = std::to_string(l.language_version) + "." + std::to_string(l.language_minor_version);
  d["compiler_specs"] = l.compiler_specs().value_or("");
  d["source_languages"] = l.source_languages().value_or("");
  d["name"] = l.str();
  return d;
}

[[nodiscard]] nb::dict function_dict(fid::Writer& w, const fid::FunctionRecord& r, const std::map<std::int64_t, std::string>& libraries) {
  nb::dict d = hash_dict(r.hash);
  d["id"] = r.id;
  const auto library = libraries.find(r.library_id);
  d["library"] = library != libraries.end() ? library->second : std::string();
  d["name"] = unwrap(w.string(r.name_id)).value_or("");
  d["path"] = unwrap(w.string(r.domain_path_id)).value_or("");
  d["entry"] = r.entry_point;
  d["flags"] = flag_names(r.flags);
  return d;
}

[[nodiscard]] std::map<std::int64_t, std::string> library_names(fid::Writer& w) {
  std::map<std::int64_t, std::string> out;
  for (const fid::LibraryRecord& l : unwrap(w.libraries())) out[l.id] = l.str();
  return out;
}

[[nodiscard]] int flag_bit(const std::string& name) {
  if (name == "auto_pass") return fid::FunctionRecord::kAutoPass;
  if (name == "auto_fail") return fid::FunctionRecord::kAutoFail;
  if (name == "force_specific") return fid::FunctionRecord::kForceSpecific;
  if (name == "force_relation") return fid::FunctionRecord::kForceRelation;
  throw nb::value_error(("no flag " + name + " (auto_pass, auto_fail, force_specific, force_relation)").c_str());
}

/// A function of a script's program, and a Manager that only reads it, with the settings'
/// Function ID databases.
struct FunctionAt {
  const program::Function* function = nullptr;
  std::unique_ptr<analysis::Manager> manager;
};
/// `databases`: exactly these files, in place of the settings' (the install's left out too).
[[nodiscard]] FunctionAt function_at(const PyFunction& f, const std::optional<std::vector<std::string>>& databases = std::nullopt) {
  listing::ListingModel& model = f.view->live();
  FunctionAt out;
  out.function = model.functions().find(f.id);
  if (out.function == nullptr || out.function->symbol == nullptr) raise_error("NotFound", "the function is gone");
  const Host::Ghidra* ghidra = unwrap(Host::get().ghidra());
  const settings::Store& store = *unwrap(f.view->settings_store());
  out.manager = std::make_unique<analysis::Manager>(model, ghidra->install.root);
  if (databases) {
    std::vector<std::string> added, inactive;
    for (const std::string& d : *databases) added.push_back(std::filesystem::absolute(d).lexically_normal().string());
    for (const analysis::FidFileInfo& i : analysis::fid_files(ghidra->install.root, {}, {})) {
      if (i.installed) inactive.push_back(i.file);
    }
    out.manager->set_function_id_files(std::move(added), std::move(inactive));
  } else {
    out.manager->set_function_id_files(store.get(analysis::keys::fid_added), store.get(analysis::keys::fid_inactive));
  }
  return out;
}

/// Runs `work` on a thread of its own while this one, without Python's lock, looks for an
/// interrupt (Ctrl+C, or the application's Cancel), which cancels `monitor`.
template <typename T>
T run_cancellable(analysis::Monitor& monitor, const std::function<T()>& work) {
  std::mutex mutex;
  std::condition_variable changed;
  std::optional<T> result;
  std::thread worker([&] {
    T r = work();
    const std::lock_guard lock(mutex);
    result = std::move(r);
    changed.notify_all();
  });
  bool interrupted = false;
  {
    const NoSync holding;
    for (;;) {
      {
        nb::gil_scoped_release release;
        std::unique_lock lock(mutex);
        if (changed.wait_for(lock, std::chrono::milliseconds(100), [&] { return result.has_value(); })) break;
      }
      if (interrupted) continue;
      if (PyErr_CheckSignals() != 0 || Host::get().cancel_requested()) {
        interrupted = true;
        monitor.cancel();
      }
    }
    nb::gil_scoped_release release;
    worker.join();
  }
  if (interrupted && PyErr_Occurred() != nullptr) throw nb::python_error();
  return std::move(*result);
}

}  // namespace

void bind_fid(nb::module_& m) {
  nb::class_<PyFidDatabase>(m, "_FidDatabase")
      .def_prop_ro("path", [](const PyFidDatabase& db) { return db.path.string(); })
      .def_prop_ro("packed", [](const PyFidDatabase& db) { return db.packed; })
      .def("libraries",
           [](PyFidDatabase& db) {
             nb::list out;
             for (const fid::LibraryRecord& l : unwrap(writer_of(db).libraries())) out.append(library_dict(l));
             return out;
           })
      .def(
          "find",
          [](PyFidDatabase& db, std::optional<std::string> name, std::optional<std::string> regex, std::optional<std::string> path,
             std::optional<std::int64_t> full_hash, std::optional<std::int64_t> specific_hash, std::optional<std::int64_t> id) {
            fid::Writer& w = writer_of(db);
            std::optional<std::regex> re;
            if (regex) {
              try {
                re.emplace(*regex);
              } catch (const std::regex_error&) {
                throw nb::value_error(("not a regular expression: " + *regex).c_str());
              }
            }
            std::vector<fid::FunctionRecord> records = full_hash ? unwrap(w.functions_by_full_hash(*full_hash)) : unwrap(w.functions());
            const std::map<std::int64_t, std::string> libraries = library_names(w);
            nb::list out;
            for (const fid::FunctionRecord& r : records) {
              if (id && r.id != *id) continue;
              if (specific_hash && r.hash.specific_hash != *specific_hash) continue;
              const std::string n = unwrap(w.string(r.name_id)).value_or("");
              if (name && n.find(*name) == std::string::npos) continue;
              if (re && !std::regex_match(n, *re)) continue;
              if (path && unwrap(w.string(r.domain_path_id)).value_or("").find(*path) == std::string::npos) continue;
              out.append(function_dict(w, r, libraries));
            }
            return out;
          },
          nb::arg("name").none() = nb::none(), nb::arg("regex").none() = nb::none(), nb::arg("path").none() = nb::none(), nb::arg("full_hash").none() = nb::none(),
          nb::arg("specific_hash").none() = nb::none(), nb::arg("id").none() = nb::none())
      .def(
          "set_flags",
          [](PyFidDatabase& db, std::int64_t id, const std::map<std::string, bool>& flags) {
            fid::Writer& w = writer_of(db);
            for (const auto& [name, on] : flags) (void)unwrap(w.set_flags(id, flag_bit(name), on));
            auto found = unwrap(w.functions());
            for (const fid::FunctionRecord& r : found) {
              if (r.id == id) return function_dict(w, r, library_names(w));
            }
            raise_error("NotFound", "Function record does not exist");
          },
          nb::arg("id"), nb::arg("flags"))
      .def(
          "populate",
          [](PyFidDatabase& db, const std::string& family, const std::string& version, const std::string& variant, const std::string& language,
             const std::string& compiler_specs, const std::string& source_languages, const std::vector<std::string>& common_symbols,
             std::optional<std::string> base_library, const std::vector<std::string>& files, nb::handle project, const std::string& folder) {
            fid::Writer& w = writer_of(db);
            const Host::Ghidra* ghidra = unwrap(Host::get().ghidra());
            const settings::Store& store = *unwrap(Host::get().store());
            std::vector<fid::LibraryRecord> link;
            if (base_library) {
              for (const fid::LibraryRecord& l : unwrap(w.libraries())) {
                if (l.str() == *base_library) link.push_back(l);
              }
              if (link.empty()) raise_error("NotFound", "no library \"" + *base_library + "\" in the database");
            }
            if (ghidra->languages.find(language) == nullptr) raise_error("NotFound", "no language " + language);
            analysis::FidLibrary library{family, version, variant, language, compiler_specs, source_languages, ghidra->install.version};
            auto ingest = analysis::FidIngest::create(w, library, link, common_symbols);
            if (!ingest) throw nb::value_error(ingest.error().message.c_str());
            const project::Project* in = nullptr;
            if (!project.is_none()) {
              const auto& handle = nb::cast<const PyProject&>(project).handle;
              if (handle->closed()) raise_error("Error", "the project is closed");
              in = handle->project.get();
            }
            const lang::OpinionService* opinions = unwrap(Host::get().opinions());
            analysis::Monitor monitor;
            using Outcome = Result<std::pair<importer::FidPopulateRun, std::vector<std::string>>>;
            Outcome done = run_cancellable<Outcome>(monitor, [&]() -> Outcome {
              std::vector<std::string> problems;
              Result<importer::FidPopulateRun> run = fail(Errc::Internal, "not run");
              if (in != nullptr) {
                run = importer::fid_populate_project(*in, folder, ghidra->languages, *ghidra->profile, ghidra->install.root, **ingest, monitor);
              } else {
                const importer::Importer importer(ghidra->languages, *opinions, *ghidra->profile, db::store_options(store), ghidra->install.root);
                std::vector<std::filesystem::path> inputs(files.begin(), files.end());
                const std::vector<importer::FidSource> sources = importer::fid_sources(inputs, problems);
                importer::FidAnalysis analysis;
                analysis.install = ghidra->install.root;
                analysis.default_off = store.get(analysis::keys::default_off);
                analysis.off = store.get(analysis::keys::fid_populate_off);
                analysis.on = store.get(analysis::keys::fid_populate_on);
                analysis.configure = [&](analysis::Manager& manager) {
                  decomp::DecompilerPool::Options decompiler = decomp::pool_options(store);
                  decompiler.binary = ghidra->decompiler;
                  manager.set_decompiler(std::move(decompiler));
                  manager.set_overwrite_policy(analysis::overwrite_policy(store));
                };
                run = importer::fid_populate_files(importer, **ingest, sources, analysis, monitor);
              }
              if (!run) return std::unexpected(run.error());
              return std::pair{std::move(*run), std::move(problems)};
            });
            if (!done) {
              if (done.error().code == Errc::Canceled) raise_error("Canceled", "the populate was canceled; the database has what it took in so far");
              raise(done.error());
            }
            const analysis::FidPopulateResult result = unwrap((*ingest)->finish());
            nb::dict out;
            out["library"] = result.library ? nb::cast(library_dict(*result.library)) : nb::none();
            out["programs"] = result.programs;
            out["programs_filtered"] = result.programs_filtered;
            nb::dict counts;
            for (std::size_t d = 0; d < analysis::kFidDispositions; ++d) {
              counts[std::string(analysis::fid_disposition_name(static_cast<analysis::FidDisposition>(d))).c_str()] = result.counts[d];
            }
            out["counts"] = counts;
            nb::list failures;
            for (const auto& f : result.failures) {
              nb::dict e;
              e["path"] = f.domain_path;
              e["name"] = f.name;
              e["entry"] = f.entry;
              e["disposition"] = std::string(analysis::fid_disposition_name(f.disposition));
              failures.append(e);
            }
            out["failures"] = failures;
            out["unresolved"] = result.unresolved;
            nb::list called;
            for (const auto& c : result.most_called) {
              nb::dict e;
              e["name"] = c.name;
              e["count"] = c.count;
              e["very_common"] = c.very_common;
              called.append(e);
            }
            out["most_called"] = called;
            nb::list skipped;
            for (const importer::FidSkipped& s : done->first.skipped) {
              nb::dict e;
              e["path"] = s.domain_path;
              e["reason"] = s.reason;
              skipped.append(e);
            }
            out["skipped"] = skipped;
            out["unread"] = done->second;
            return out;
          },
          nb::arg("family"), nb::arg("version"), nb::arg("variant"), nb::arg("language"), nb::arg("compiler_specs"), nb::arg("source_languages"),
          nb::arg("common_symbols"), nb::arg("base_library").none(), nb::arg("files"), nb::arg("project").none(), nb::arg("folder"))
      .def(
          "save",
          [](PyFidDatabase& db, std::optional<std::string> to) {
            fid::Writer& w = writer_of(db);
            const std::filesystem::path file = to ? std::filesystem::path(*to) : db.path;
            if (db.packed || to) {
              unwrap(w.save_packed(file));
            } else {
              const std::filesystem::path next = file.string() + ".new";
              unwrap(w.save_raw(next));
              std::error_code ec;
              std::filesystem::rename(next, file, ec);
              if (ec) raise_error("Error", "can't replace " + file.string() + ": " + ec.message());
            }
            if (to) {
              db.path = file;
              db.packed = true;
            }
          },
          nb::arg("path").none() = nb::none())
      .def(
          "save_read_only", [](PyFidDatabase& db, const std::string& to) { unwrap(writer_of(db).save_raw(to)); }, nb::arg("path"))
      .def("close", [](PyFidDatabase& db) { db.writer.reset(); });

  m.def(
      "_fid_create",
      [](const std::string& path) {
        std::error_code ec;
        if (std::filesystem::exists(path, ec)) raise_error("Error", path + " already exists");
        PyFidDatabase db;
        db.path = path;
        db.packed = std::filesystem::path(path).extension() != ".fidbf";
        db.writer = std::make_shared<fid::Writer>(unwrap(fid::Writer::create()));
        if (db.packed) {
          unwrap(db.writer->save_packed(path));
        } else {
          unwrap(db.writer->save_raw(path));
        }
        return db;
      },
      nb::arg("path"));
  m.def(
      "_fid_open",
      [](const std::string& path) {
        PyFidDatabase db;
        db.path = path;
        db.packed = db::read_packed_header(path).has_value();
        db.writer = std::make_shared<fid::Writer>(unwrap(fid::Writer::open(path)));
        return db;
      },
      nb::arg("path"));
  m.def(
      "_fid_hash",
      [](const PyFunction& f) -> nb::object {
        FunctionAt at = function_at(f);
        analysis::FidHasher hasher(*at.manager);
        const auto hash = hasher.hash(*at.function);
        if (!hash) return nb::none();
        return hash_dict(*hash);
      },
      nb::arg("function"));
  m.def(
      "_fid_explain",
      [](const PyFunction& f, std::optional<std::vector<std::string>> databases) {
        FunctionAt at = function_at(f, databases);
        const analysis::FidExplanation e = unwrap(analysis::explain_function_id(*at.manager, *at.function));
        nb::dict out;
        out["hash"] = e.hash ? nb::cast(hash_dict(*e.hash)) : nb::none();
        out["problem"] = e.problem;
        out["children"] = e.children;
        out["parents"] = e.parents;
        out["threshold"] = e.threshold;
        out["multi_threshold"] = e.multi_threshold;
        nb::list candidates;
        for (const auto& c : e.candidates) {
          nb::dict d = hash_dict(c.record.hash);
          d["library"] = c.library;
          d["name"] = c.name;
          d["path"] = c.domain_path;
          d["entry"] = c.record.entry_point;
          d["flags"] = flag_names(c.record.flags);
          d["specific"] = c.specific;
          d["function_score"] = c.function_score;
          d["child_score"] = c.child_score;
          d["parent_score"] = c.parent_score;
          d["score"] = c.overall();
          d["verdict"] = c.verdict;
          candidates.append(d);
        }
        out["candidates"] = candidates;
        out["names"] = e.names;
        out["outcome"] = e.outcome;
        return out;
      },
      nb::arg("function"), nb::arg("databases").none() = nb::none());
}

}  // namespace geryon::script::detail
