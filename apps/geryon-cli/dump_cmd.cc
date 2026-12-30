#include "dump_cmd.hh"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/analysis/dwarf_dump.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/base/json_line.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/packed.hh"
#include "geryon/edit/editor.hh"
#include "geryon/formats/pdb/dbi.hh"
#include "geryon/formats/pdb/lines.hh"
#include "geryon/formats/pdb/pdb.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/dump.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/dump.hh"
#include "geryon/program/markup.hh"
#include "geryon/program/program.hh"
#include "geryon/project/project.hh"
#include "geryon/project/properties.hh"

namespace geryon::cli {

namespace fs = std::filesystem;

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

}  // namespace

Result<std::pair<fs::path, std::string>> locate_program(const DumpArgs& args) {
  if (!args.program.empty()) {
    auto loc = project::Locator::from_path(args.target);
    if (!loc) return std::unexpected(loc.error());
    auto p = project::Project::open(*loc);
    if (!p) return std::unexpected(p.error());
    const auto [folder, name] = project::split_path(args.program);
    const auto* idata = (*p)->file_system("idata");
    auto item = idata->item(folder, name);
    if (!item) return std::unexpected(item.error());
    return std::pair{item->data_dir, name};
  }
  const fs::path t(args.target);
  std::error_code ec;
  if (fs::is_directory(t, ec)) {
    std::string stem = t.filename().string();  // ~00000000.db
    std::string name = stem;
    if (stem.starts_with('~') && stem.ends_with(".db")) {
      auto props = project::PropertyFile::read(t.parent_path() / (stem.substr(1, stem.size() - 4) + ".prp"));
      if (props) name = props->get_string("NAME", stem);
    }
    return std::pair{t, name};
  }
  auto header = db::read_packed_header(t);
  if (header) return std::pair{t, header->item_name};
  return std::pair{t, t.stem().string()};
}

int run_dump(const settings::Store& store, const DumpArgs& args) {
  auto where = locate_program(args);
  if (!where) return report(where.error());
  auto database = db::Database::open(where->first, db::unpack_options(store));
  if (!database) return report(database.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) {
    return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  }
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  const compat::Profile* profile = install.selected->profile;
  if (profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto program = program::Program::open(std::move(*database), where->second, *languages, *profile);
  if (!program) return report(program.error());

  std::FILE* out = stdout;
  if (!args.output.empty() && (out = std::fopen(args.output.c_str(), "wb")) == nullptr) {
    std::perror(args.output.c_str());
    return 1;
  }
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  program::DumpOptions options;
  options.phase = args.phase;
  options.guid_names = &*guids;
  options.kinds.insert(args.kinds.begin(), args.kinds.end());
  options.label_history = args.label_history || options.kinds.contains("labelhist");
  // Listing layouts only when asked for: they're the listing's, not the program's.
  const bool layouts = options.kinds.erase("layout") > 0;
  int errors = 0;
  if (!layouts || !options.kinds.empty()) errors = program::dump_jsonl(**program, out, options);
  if (layouts) {
    auto config = listing::ListingModel::default_config(**program);
    config.guids = &*guids;
    for (const std::string& o : args.listing_options) {
      if (!config.options.assign(o)) {
        std::fprintf(stderr, "error: no listing option %s\n", o.c_str());
        return 2;
      }
    }
    auto model = listing::ListingModel::open(**program, std::move(config));
    if (!model) {
      JsonLine l(out);
      l.raw("{").key("t").str("error").key("section").str("listing").key("message").str(model.error().message).raw("}");
      l.end();
      ++errors;
    } else {
      (*model)->set_stack_depths([m = model->get(), root = install.selected->root](const program::Function& f) { return analysis::stack_depths(*m, f, root); });
      listing::dump_layouts(**model, out, args.extended);
    }
  }
  if (out != stdout) std::fclose(out);
  return errors == 0 ? 0 : 1;
}

namespace {

/// `dwarf --what types`: the types imported into the program, saved with --save.
int run_dwarf_types(const settings::Store& store, const DumpArgs& args) {
  auto locator = project::Locator::from_path(args.target);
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
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  const compat::Profile* profile = install.selected->profile;
  if (profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto database = db::Database::open(file->item.data_dir, db::unpack_options(store));
  if (!database) return report(database.error());
  auto program = program::Program::open(std::move(*database), name, *languages, *profile);
  if (!program) return report(program.error());
  auto editor = edit::Editor::open(**program, file->item.data_dir, db::store_options(store));
  if (!editor) return report(editor.error());
  std::FILE* out = stdout;
  if (!args.output.empty() && (out = std::fopen(args.output.c_str(), "wb")) == nullptr) {
    std::perror(args.output.c_str());
    return 1;
  }
  int status = 0;
  if (args.dwarf == "import") {
    auto opened = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
    if (!opened) return report(opened.error());
    (*editor)->use_model(&**opened);
    analysis::Manager manager(**editor, **opened, install.selected->root);
    status = analysis::import_dwarf(manager, out, stderr);
  } else {
    status = analysis::import_dwarf_types(**editor, **program, out, stderr);
  }
  if (out != stdout) std::fclose(out);
  if (status == 0 && args.save) {
    const db::SaveOptions save{.backup_dir = (*project)->backup_dir(*file), .backups_kept = 0};
    if (auto r = (*editor)->save(save); !r) return report(r.error());
  }
  return status;
}

}  // namespace

namespace {

/// What OraclePdb.java writes of an exception a read lets out: a PdbException's message, any other
/// exception's class.
template <class F>
std::optional<std::string> pdb_guarded(F&& f) {
  try {
    f();
    return std::nullopt;
  } catch (const formats::pdb::PdbError& e) {
    return std::string("PdbException: ") + e.what();
  } catch (const formats::pdb::PdbRuntimeError& e) {
    return e.type;
  } catch (const formats::IoError& e) {
    return formats::java_simple_name(e);
  }
}

}  // namespace

int run_pdb(const std::string& file, const std::string& output) {
  namespace pdb = formats::pdb;
  auto provider = formats::ByteProvider::open(file);
  if (!provider) {
    std::fprintf(stderr, "error: %s\n", provider.error().message.c_str());
    return 1;
  }
  std::FILE* out = output.empty() ? stdout : std::fopen(output.c_str(), "w");
  if (out == nullptr) {
    std::fprintf(stderr, "error: can't write %s\n", output.c_str());
    return 1;
  }
  const auto line = [&](const nlohmann::ordered_json& j) { std::fprintf(out, "%s\n", j.dump().c_str()); };
  int status = 0;
  try {
    auto p = pdb::Pdb::parse(std::move(*provider));
    p->deserialize_directory();
    nlohmann::ordered_json h = {{"t", "header"}, {"class", p->pdb_class()}, {"version", p->version()}, {"signature", p->signature()}, {"age", p->age()}};
    if (p->guid()) h["guid"] = p->guid()->str();
    h["parameters"] = p->parameters();
    h["id_stream"] = p->has_id_stream();
    line(h);
    for (int s = 0; s < p->msf().num_streams(); ++s) {
      const pdb::MsfStream* stream = p->msf().stream(s);
      line({{"t", "stream"}, {"number", s}, {"length", stream != nullptr ? stream->length : -1}});
    }
    for (const auto& [name, stream] : p->names().pairs) line({{"t", "name"}, {"name", name}, {"stream", stream}});
    for (const auto& [stream, strings] : p->names().strings) {
      for (const auto& [offset, text] : strings) line({{"t", "string"}, {"stream", stream}, {"offset", offset}, {"text", text}});
    }
    // deserializeSubstreams: the type streams, then the DBI (which sets the target processor and
    // checks the symbol parts) before any record is read, as Java's deserialize does.
    p->deserialize_type_streams();
    const std::unique_ptr<pdb::DebugInfo> dbi = pdb::DebugInfo::parse(*p);
    for (const pdb::TypeProgramInterface* tpi : {p->tpi(), p->ipi()}) {
      if (tpi == nullptr) continue;
      const bool item = tpi == p->ipi();
      line({{"t", item ? "ipi" : "tpi"}, {"version", tpi->version()}, {"header", tpi->header_length()}, {"min", tpi->type_index_min()},
            {"max", tpi->type_index_max_exclusive()}, {"data", tpi->data_length()}, {"records", tpi->record_count()}});
      for (std::int32_t n = tpi->type_index_min(); n < tpi->type_index_max_exclusive(); ++n) {
        const pdb::RecordNumber number = pdb::RecordNumber::make(item ? pdb::RecordCategory::Item : pdb::RecordCategory::Type, n);
        nlohmann::ordered_json j = {{"t", "type"}, {"n", number.str()}};
        try {
          const pdb::MsTypePtr record = p->type_record(number);
          j["class"] = record->class_name();
          j["text"] = record->str();
        } catch (const pdb::PdbRuntimeError& e) {
          j["error"] = e.type;
        }
        line(j);
      }
    }
    if (dbi) {
      line({{"t", "dbi"}, {"new", dbi->is_new()}, {"version", dbi->version()}, {"age", dbi->age()}, {"globals", dbi->global_symbols_stream()},
            {"publics", dbi->public_symbols_stream()}, {"symbols", dbi->symbol_records_stream()}, {"machine", dbi->machine()}, {"flags", dbi->flags()}});
      for (const pdb::ModuleInformation& m : dbi->modules()) {
        line({{"t", "module"}, {"name", m.module_name}, {"object", m.object_file_name}, {"stream", m.stream}, {"symbols", m.symbols_size},
              {"c11", m.c11_lines_size}, {"c13", m.c13_lines_size}, {"section", m.contribution.section}, {"offset", m.contribution.offset},
              {"length", m.contribution.length}, {"files", m.filenames}});
      }
      for (const pdb::SectionContribution& c : dbi->contributions()) {
        line({{"t", "contribution"}, {"section", c.section}, {"offset", c.offset}, {"length", c.length}, {"module", c.module}, {"characteristics", c.characteristics}});
      }
      for (const pdb::SegmentMapDescription& s : dbi->segment_map()) {
        line({{"t", "segment"}, {"flags", s.flags}, {"frame", s.frame}, {"offset", s.offset}, {"length", s.length}});
      }
      nlohmann::ordered_json streams = nlohmann::ordered_json::array();
      for (int i = 0; i <= static_cast<int>(pdb::DebugType::SectionHeaderOrig); ++i) streams.push_back(dbi->debug_stream(static_cast<pdb::DebugType>(i)));
      line({{"t", "debug_streams"}, {"streams", streams}});

      // The symbols: the symbol records stream's, then each module's (getSymbolsByOffset,
      // getModuleSymbolsByOffset); a stream that fails is an error line.
      const auto symbols = [&](std::int32_t stream, const auto& read) {
        pdb::SymbolsByOffset records;
        if (const auto error = pdb_guarded([&] { records = read(); })) {
          line({{"t", "symbol_error"}, {"stream", stream}, {"error", *error}});
          return;
        }
        for (const auto& [offset, symbol] : records) {
          nlohmann::ordered_json j = {{"t", "symbol"}, {"stream", stream}, {"offset", offset}};
          try {
            j["class"] = symbol->class_name();
            j["text"] = symbol->str();
          } catch (const pdb::PdbRuntimeError& e) {
            j["error"] = e.type;
          }
          line(j);
        }
      };
      symbols(dbi->symbol_records_stream(), [&] { return dbi->symbol_records().symbols_by_offset(); });
      for (int i = 0; i < dbi->num_modules(); ++i) {
        symbols(dbi->modules()[static_cast<std::size_t>(i)].stream, [&] { return dbi->symbol_records().module_symbols_by_offset(i); });
      }
      // MsSymbolIterator over the symbol records stream (module 0) and each module (from 1): the
      // offset getCurrentOffset gives after each next, and the symbol's class.
      const auto iterate = [&](int module, const auto& make) {
        nlohmann::ordered_json j = {{"t", "iter"}, {"module", module}};
        nlohmann::ordered_json offsets = nlohmann::ordered_json::array(), classes = nlohmann::ordered_json::array();
        const auto error = pdb_guarded([&] {
          pdb::MsSymbolIterator it = make();
          while (it.has_next()) {
            classes.push_back(it.next()->class_name());
            offsets.push_back(it.current_offset());
          }
        });
        j["offsets"] = offsets;
        j["classes"] = classes;
        if (error) j["error"] = *error;
        line(j);
      };
      iterate(0, [&] { return dbi->symbol_iterator(); });
      for (int m = 1; m <= dbi->num_modules(); ++m) iterate(m, [&] { return dbi->symbol_iterator(m); });
      // The hash records' symbol offsets of the globals and the publics, in order, and the
      // publics' address map, thunk map and section map.
      const auto offsets = [&](const std::string& tag, const auto& read) {
        std::vector<std::int64_t> values;
        if (const auto error = pdb_guarded([&] { values = read(); })) {
          line({{"t", tag + "_error"}, {"error", *error}});
          return;
        }
        for (const std::int64_t v : values) line({{"t", tag}, {"offset", v}});
      };
      const pdb::GlobalSymbolInformation& gsi = dbi->global_symbol_information();
      const pdb::PublicSymbolInformation& psi = dbi->public_symbol_information();
      offsets("global", [&] { return gsi.modified_hash_record_symbol_offsets(); });
      offsets("public", [&] { return psi.modified_hash_record_symbol_offsets(); });
      offsets("address", [&] { return psi.address_map_symbol_offsets(); });
      nlohmann::ordered_json maps = {{"t", "psi"},
                                     {"thunks", psi.num_thunks()},
                                     {"thunk_size", psi.thunk_size()},
                                     {"thunk_section", psi.thunk_table_section()},
                                     {"thunk_offset", psi.thunk_table_offset()},
                                     {"thunk_length", psi.thunk_table_length()},
                                     {"sections", psi.num_sections()}};
      const auto pairs = [&](const char* key, const auto& read) {
        nlohmann::ordered_json list = nlohmann::ordered_json::array();
        if (const auto error = pdb_guarded([&] {
              for (const auto& [k, v] : read()) list.push_back({k, v});
            })) {
          maps[std::string(key) + "_error"] = *error;
          return;
        }
        maps[key] = list;
      };
      pairs("thunk_map", [&] { return psi.thunk_target_offsets_by_table_offset(); });
      pairs("section_map", [&] { return psi.absolute_offsets_by_section_number(); });
      line(maps);

      // Each module's line information (from 1): its C11 lines where it has some; each C13 section
      // in order (findAndParse over all of them, so one that can't be parsed is the walk's error),
      // with the file checksums' offsets; and how many sections each kind's iterator finds.
      for (int m = 1; m <= dbi->num_modules(); ++m) {
        const pdb::Module& module = dbi->module(m);
        nlohmann::ordered_json c11 = {{"t", "c11"}, {"module", m}};
        bool any = false;
        if (const auto error = pdb_guarded([&] {
              if (const std::optional<pdb::C11Lines> lines = module.line_information()) {
                any = true;
                c11["class"] = "C11Lines";
                c11["text"] = lines->str();
                c11["dump"] = lines->dump();
              }
            })) {
          any = true;
          c11["error"] = *error;
        }
        if (any) line(c11);
        int count = 0;
        const auto error = pdb_guarded([&] {
          pdb::C13SectionIterator it = module.c13_section_iterator();
          while (const pdb::C13SectionPtr section = it.find_and_parse()) {
            nlohmann::ordered_json j = {{"t", "c13"}, {"module", m}, {"n", count++}, {"class", section->class_name()}};
            try {
              j["text"] = section->str();
            } catch (const pdb::PdbRuntimeError& e) {
              j["text_error"] = e.type;
            }
            j["dump"] = section->dump();
            if (const auto* checksums = dynamic_cast<const pdb::FileChecksumsC13Section*>(section.get())) j["offsets"] = checksums->offsets();
            line(j);
          }
        });
        nlohmann::ordered_json end = {{"t", "c13_end"}, {"module", m}, {"count", count}};
        if (error) end["error"] = *error;
        line(end);
        for (const pdb::C13Type type : {pdb::C13Type::FileChecksums, pdb::C13Type::Lines, pdb::C13Type::IlLines, pdb::C13Type::InlineeLines}) {
          int found = 0;
          const auto filter_error = pdb_guarded([&] {
            pdb::C13SectionIterator it = module.c13_section_iterator(type);
            for (; it.has_next(); ++found) (void)it.next();
          });
          nlohmann::ordered_json j = {{"t", "c13_filter"}, {"module", m}, {"class", pdb::c13_class_name(type)}, {"count", found}};
          if (filter_error) j["error"] = *filter_error;
          line(j);
        }
      }
    }
  } catch (const pdb::PdbError& e) {
    std::fprintf(stderr, "error: PdbException: %s\n", e.what());
    status = 1;
  } catch (const pdb::PdbRuntimeError& e) {
    std::fprintf(stderr, "error: %s: %s\n", e.type.c_str(), e.what());
    status = 1;
  } catch (const formats::IoError& e) {
    std::fprintf(stderr, "error: %s\n", formats::java_text(e).c_str());
    status = 1;
  }
  if (out != stdout) std::fclose(out);
  return status;
}

int run_dwarf(const settings::Store& store, const DumpArgs& args) {
  if (args.dwarf == "types" || args.dwarf == "import") return run_dwarf_types(store, args);
  auto where = locate_program(args);
  if (!where) return report(where.error());
  auto database = db::Database::open(where->first, db::unpack_options(store));
  if (!database) return report(database.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  const compat::Profile* profile = install.selected->profile;
  if (profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto program = program::Program::open(std::move(*database), where->second, *languages, *profile);
  if (!program) return report(program.error());
  std::FILE* out = stdout;
  if (!args.output.empty() && (out = std::fopen(args.output.c_str(), "wb")) == nullptr) {
    std::perror(args.output.c_str());
    return 1;
  }
  const int status = analysis::dump_dwarf(**program, args.dwarf, out);
  if (out != stdout) std::fclose(out);
  return status;
}

int run_bench_listing(const settings::Store& store, const DumpArgs& args) {
  using clock = std::chrono::steady_clock;
  const auto ms = [](clock::duration d) { return std::chrono::duration<double, std::milli>(d).count(); };
  const auto t0 = clock::now();
  auto where = locate_program(args);
  if (!where) return report(where.error());
  auto database = db::Database::open(where->first, db::unpack_options(store));
  if (!database) return report(database.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  const auto t_languages = clock::now();
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  const auto t_program = clock::now();
  auto program = program::Program::open(std::move(*database), where->second, *languages, *install.selected->profile);
  if (!program) return report(program.error());
  const auto t_model = clock::now();
  auto config = listing::ListingModel::default_config(**program);
  config.guids = &*guids;
  config.trace = [](std::string_view stage, double t) {
    std::printf("  %-42s %8.1f ms\n", std::string(stage).c_str(), t);
    std::fflush(stdout);
  };
  auto model = listing::ListingModel::open(**program, std::move(config));
  if (!model) return report(model.error());
  const auto t_first = clock::now();
  // A first screen: 60 layouts from the start.
  int n = 0;
  for (auto a = (*model)->first(); a && n < 60; a = (*model)->after(*a), ++n) (void)(*model)->layout(*a);
  const auto t_all = clock::now();
  long total = 0;
  if (!args.first_screen_only) {
    for (auto a = (*model)->first(); a; a = (*model)->after(*a), ++total) (void)(*model)->layout(*a);
  }
  const auto t_end = clock::now();
  std::printf("languages %.1f ms (once per install)\nprogram open %.1f ms\nlisting open %.1f ms\n", ms(t_program - t_languages),
              ms(t_model - t_program), ms(t_first - t_model));
  std::printf("first screen (60 layouts) %.1f ms\nfirst paint (open + screen) %.1f ms\n", ms(t_all - t_first),
              ms(t_all - t0) - ms(t_program - t_languages));
  if (!args.first_screen_only) {
    std::printf("every layout: %ld in %.0f ms, %.1f us each\n", total, ms(t_end - t_all), 1000.0 * ms(t_end - t_all) / std::max(1L, total));
  }
  return 0;
}

int run_check_flows(const settings::Store& store, const DumpArgs& args, const std::string& cases) {
  auto where = locate_program(args);
  if (!where) return report(where.error());
  auto database = db::Database::open(where->first, db::unpack_options(store));
  if (!database) return report(database.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto program = program::Program::open(std::move(*database), where->second, *languages, *install.selected->profile);
  if (!program) return report(program.error());
  auto model = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
  if (!model) return report(model.error());

  std::ifstream in(cases);
  if (!in) {
    std::fprintf(stderr, "error: cannot read %s\n", cases.c_str());
    return 1;
  }
  FILE* out = std::fopen(args.output.c_str(), "w");
  if (out == nullptr) {
    std::fprintf(stderr, "error: cannot write %s\n", args.output.c_str());
    return 1;
  }
  // Select by Flow's default options: conditional and unconditional jumps only.
  listing::ListingModel::FlowFilter limited;
  limited.computed_call = limited.conditional_call = limited.unconditional_call = limited.computed_jump = limited.pointers = false;
  const listing::ListingModel::FlowFilter all;
  for (std::string line; std::getline(in, line);) {
    if (line.empty()) continue;
    const auto c = nlohmann::json::parse(line);
    const std::string kind = c.at("kind").get<std::string>();
    const std::string text = c.at("a").get<std::string>();
    const auto colon = text.find(':');
    const program::AddressSpace* space = (*program)->addresses().find(text.substr(0, colon));
    if (space == nullptr) return report(Error{Errc::Parse, "no space in " + text});
    program::AddressSet start;
    start.add(program::Address{space, std::stoull(text.substr(colon + 1), nullptr, 16)});
    program::AddressSet set;
    if (kind == "all_from") set = (*model)->flows_from(start, all);
    if (kind == "all_to") set = (*model)->flows_to(start, all);
    if (kind == "limited_from") set = (*model)->flows_from(start, limited);
    if (kind == "limited_to") set = (*model)->flows_to(start, limited);
    if (kind == "forward_refs") set = (*model)->forward_references(start);
    if (kind == "back_refs") set = (*model)->back_references(start);
    nlohmann::json ranges = nlohmann::json::array();
    for (const program::AddressSet::Range& r : set.ranges()) ranges.push_back(r.first.str() + "-" + r.last.str());
    const std::string record = nlohmann::json{{"a", text}, {"kind", kind}, {"ranges", ranges}}.dump();
    std::fprintf(out, "%s\n", record.c_str());
  }
  std::fclose(out);
  return 0;
}

int run_check_values(const std::string& input, const std::string& output) {
  std::ifstream in(input);
  if (!in) {
    std::fprintf(stderr, "error: cannot read %s\n", input.c_str());
    return 1;
  }
  std::ofstream out(output);
  std::string line;
  while (std::getline(in, line)) {
    if (line.empty()) continue;
    const nlohmann::json c = nlohmann::json::parse(line);
    std::vector<std::uint8_t> bytes;
    const std::string hex = c.at("hex").get<std::string>();
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) bytes.push_back(static_cast<std::uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    std::map<std::string, program::DataSettings::Value, std::less<>> settings;
    for (const auto& [name, v] : c.at("settings").items()) {
      program::DataSettings::Value value;
      if (v.is_number()) {
        value.number = v.get<std::int64_t>();
      } else {
        value.text = v.get<std::string>();
      }
      settings.emplace(name, std::move(value));
    }
    nlohmann::json res;
    res["id"] = c.at("id");
    nlohmann::json results = nlohmann::json::array();
    for (const auto& t : c.at("texts")) {
      auto r = program::encode_value_bytes(c.at("type").get<std::string>(), c.at("type_length").get<int>(), c.at("length").get<int>(), settings, bytes,
                                           c.at("big_endian").get<bool>(), c.at("char_size").get<int>(), t.get<std::string>());
      nlohmann::json one;
      if (r) {
        std::string h;
        for (const std::uint8_t b : *r) {
          static constexpr char kHex[] = "0123456789abcdef";
          h += kHex[b >> 4];
          h += kHex[b & 15];
        }
        one["hex"] = h;
      } else {
        one["error"] = r.error().message;
        one["unsupported"] = r.error().code == geryon::Errc::Unsupported;
      }
      results.push_back(std::move(one));
    }
    res["results"] = std::move(results);
    // A float's representation, to hold against Java's.
    const std::string type = c.at("type").get<std::string>();
    if (type.starts_with("float") || type == "double" || type == "longdouble") {
      const auto n = static_cast<std::size_t>(c.at("type_length").get<int>());
      if (n > 0 && n <= bytes.size()) {
        auto r = program::float_representation(std::span(bytes).first(n), c.at("big_endian").get<bool>());
        res["repr"] = r ? nlohmann::json(*r) : nlohmann::json("error: " + r.error().message);
      }
    }
    out << res.dump() << "\n";
  }
  return 0;
}

int run_check_strings(const std::string& input, const std::string& output) {
  std::ifstream in(input);
  if (!in) {
    std::fprintf(stderr, "error: cannot read %s\n", input.c_str());
    return 1;
  }
  std::ofstream out(output);
  std::string line;
  while (std::getline(in, line)) {
    if (line.empty()) continue;
    const nlohmann::json c = nlohmann::json::parse(line);
    std::vector<std::uint8_t> bytes;
    const std::string hex = c.at("hex").get<std::string>();
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) bytes.push_back(static_cast<std::uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    nlohmann::json res;
    res["id"] = c.at("id");
    auto r = program::render_string_bytes(bytes, c.at("charset").get<std::string>(), c.at("layout").get<std::string>(),
                                          c.at("big_endian").get<bool>());
    if (!r) {
      res["error"] = r.error().message;
    } else {
      res["repr"] = r->representation;
      if (r->value) {
        nlohmann::json units = nlohmann::json::array();  // UTF-16 units, as Java's String holds them
        for (char32_t cp : *r->value) {
          if (cp >= 0x10000) {
            units.push_back(0xd800 + ((cp - 0x10000) >> 10));
            units.push_back(0xdc00 + ((cp - 0x10000) & 0x3ff));
          } else {
            units.push_back(static_cast<int>(cp));
          }
        }
        res["value"] = units;
        res["label"] = program::make_string_label("s_", *r->value);
      } else {
        res["value"] = nullptr;
        res["label"] = nullptr;
      }
    }
    out << res.dump() << "\n";
  }
  return 0;
}

}  // namespace geryon::cli
