#pragma once

// What the scripting tests share: the process's one Python interpreter, what scripts wrote, and
// a small project to read.

#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <doctest/doctest.h>

#include "geryon/app/settings_registry.hh"
#include "geryon/changeset/apply.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/db/database.hh"
#include "geryon/edit/editor.hh"
#include "geryon/importer/importer.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/project/project.hh"
#include "geryon/script/runtime.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"
#include "ghidra_fixture.hh"
#include "minimal_elf.hh"
#include "test_support.hh"

namespace geryon::test {

/// What scripts wrote, since the runtime's output comes here.
struct Captured {
  std::mutex mutex;
  std::string out, err;
  /// Called with what a script prints, on the script's thread as it prints it: how a test's
  /// "application" does something at a point of the script's choosing.
  std::function<void(std::string_view)> on_out;
  void when_printed(std::function<void(std::string_view)> hook) {
    std::lock_guard lock(mutex);
    on_out = std::move(hook);
  }
  void clear() {
    std::lock_guard lock(mutex);
    out.clear();
    err.clear();
  }
  std::string take_out() {
    std::lock_guard lock(mutex);
    return std::exchange(out, {});
  }
  std::string take_err() {
    std::lock_guard lock(mutex);
    return std::exchange(err, {});
  }
};

inline Captured& captured() {
  static Captured c;
  return c;
}

/// Every module's settings, for a store of a test's own.
inline settings::Registry& settings_registry() {
  static settings::Registry registry = [] {
    settings::Registry r;
    REQUIRE(app::register_all_settings(r).has_value());
    return r;
  }();
  return registry;
}

/// The settings the runtime reads: every module's at their defaults, never the developer's own.
/// A test that gives a scope something of its own takes it back when it is done.
inline settings::Store& settings_store() {
  static settings::Store store(settings_registry());
  return store;
}

inline const settings::Store& default_settings() { return settings_store(); }

/// What the tests' "application" says is in front, for gy.program, gy.here and gy.selection.
struct AmbientState {
  std::mutex mutex;
  script::Ambient::State state;
  void set(script::Ambient::State s) {
    std::lock_guard lock(mutex);
    state = std::move(s);
  }
  script::Ambient::State get() {
    std::lock_guard lock(mutex);
    return state;
  }
};

inline AmbientState& ambient() {
  static AmbientState a;
  return a;
}

/// The process's one interpreter, started by the first test that needs it.
inline script::Runtime& runtime() {
  static std::unique_ptr<script::Runtime> rt = [] {
    auto started = script::Runtime::start({.program_name = "script_test",
                                           .signal_handlers = false,
                                           .settings = &default_settings(),
                                           .ambient = {.state = [] { return ambient().get(); }},
                                           .output = [](std::string_view text, bool error) {
                                             Captured& c = captured();
                                             std::function<void(std::string_view)> hook;
                                             {
                                               std::lock_guard lock(c.mutex);
                                               (error ? c.err : c.out).append(text);
                                               if (!error) hook = c.on_out;
                                             }
                                             if (hook) hook(text);
                                           }});
    REQUIRE_MESSAGE(started.has_value(), (started ? std::string() : started.error().message));
    (*started)->set_declarable(&settings_store());  // scripts' own settings are declared here
    return std::move(*started);
  }();
  return *rt;
}

/// A project with one program, `/sample`, imported natively from a small x86-64 ELF and then
/// edited as a person might:
///
///   00401000 main:    PUSH RBP / MOV RBP,RSP / CALL helper / POP RBP / RET   (11 bytes)
///   00401010 helper:  MOV EAX,0x2a / RET                                     (6 bytes)
///   00402000 greeting: "hello", then at 00402008 util::magic: 44 33 22 11
///
/// with a label `dup` at both 00401010 and 00402008, an EOL comment on the call, a plate comment,
/// a bookmark and a tag on main, a repeatable comment on helper, the greeting a string and the
/// magic a dword, and a data reference from helper's MOV to the greeting. The loader makes the entry point a function of one byte, as Ghidra's does before
/// analysis; it's made again here with its body. None without a Ghidra install, whose languages
/// the import needs: tests skip.
struct SampleProject {
  TempDir dir;
  std::filesystem::path gpr;
};

inline const SampleProject* sample_project() {
  static const std::unique_ptr<SampleProject> made = []() -> std::unique_ptr<SampleProject> {
    const auto& ghidra = real_ghidra();
    if (!ghidra || ghidra->profile == nullptr) return nullptr;
    auto languages = lang::LanguageRegistry::scan(ghidra->root / "Ghidra" / "Processors");
    auto opinion_files = lang::read_opinions(ghidra->root / "Ghidra");
    REQUIRE(languages.has_value());
    REQUIRE(opinion_files.has_value());
    const lang::OpinionService opinions = lang::OpinionService::build(*opinion_files, *languages);

    std::vector<std::byte> elf = minimal_elf_x86_64(0x401000, 0x40, 0x402000, 0x20);
    const auto put = [&](std::size_t at, std::initializer_list<unsigned> bytes) {
      for (unsigned b : bytes) elf[at++] = static_cast<std::byte>(b);
    };
    put(0x1000, {0x55, 0x48, 0x89, 0xe5, 0xe8, 0x07, 0x00, 0x00, 0x00, 0x5d, 0xc3});  // main
    put(0x1010, {0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3});                                // helper
    put(0x2000, {'h', 'e', 'l', 'l', 'o', 0, 0, 0, 0x44, 0x33, 0x22, 0x11});

    auto sample = std::make_unique<SampleProject>();
    const std::filesystem::path file = sample->dir.path() / "sample";
    {
      std::ofstream out(file, std::ios::binary);
      out.write(reinterpret_cast<const char*>(elf.data()), static_cast<std::streamsize>(elf.size()));
    }
    auto project = project::Project::create({sample->dir.path(), "fixture"});
    REQUIRE_MESSAGE(project.has_value(), (project ? std::string() : project.error().message));
    const importer::Importer importer(*languages, opinions, *ghidra->profile);
    importer::ImportRequest request;
    request.file = file;
    auto imported = importer.import(**project, request);
    REQUIRE_MESSAGE(imported.has_value(), (imported ? std::string() : imported.error().message));
    REQUIRE(imported->programs.size() == 1);
    REQUIRE(imported->programs[0].path == "/sample");

    auto entry = (*project)->real_file("/sample");
    REQUIRE(entry.has_value());
    auto database = db::Database::open(entry->item.data_dir);
    REQUIRE(database.has_value());
    auto program = program::Program::open(std::move(*database), "sample", *languages, *ghidra->profile);
    REQUIRE_MESSAGE(program.has_value(), (program ? std::string() : program.error().message));
    auto editor = edit::Editor::open(**program, entry->item.data_dir);
    REQUIRE_MESSAGE(editor.has_value(), (editor ? std::string() : editor.error().message));
    auto model = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
    REQUIRE_MESSAGE(model.has_value(), (model ? std::string() : model.error().message));
    (*editor)->use_model(model->get());

    auto changes = changeset::from_json(R"json({"changeset": 1, "label": "the scripting tests' sample", "items": [
      {"op": "disassemble", "address": "ram:00401000"},
      {"op": "function_remove", "entry": "ram:00401000"},
      {"op": "function_create_at", "entry": "ram:00401000"},
      {"op": "function_create_at", "entry": "ram:00401010"},
      {"op": "rename", "address": "ram:00401000", "name": "entry", "new_name": "main"},
      {"op": "rename", "address": "ram:00401010", "name": "FUN_00401010", "new_name": "helper"},
      {"op": "create_label", "address": "ram:00402000", "name": "greeting"},
      {"op": "create_namespace", "name": "util"},
      {"op": "create_label", "address": "ram:00402008", "name": "magic", "namespace": "util"},
      {"op": "create_label", "address": "ram:00401010", "name": "dup"},
      {"op": "create_label", "address": "ram:00402008", "name": "dup"},
      {"op": "comment", "address": "ram:00401004", "kind": "EOL", "text": "calls the helper"},
      {"op": "bookmark", "address": "ram:00401000", "type": "Note", "category": "test", "comment": "where it starts"},
      {"op": "function_tag", "entry": "ram:00401000", "tag": "START", "on": true},
      {"op": "create_data", "address": "ram:00402000", "type": "string"},
      {"op": "create_data", "address": "ram:00402008", "type": "dword"},
      {"op": "ref_memory", "from": "ram:00401010", "to": "ram:00402000", "op_index": 1, "type": "DATA"},
      {"op": "comment", "address": "ram:00401000", "kind": "PLATE", "text": "Where it all starts."},
      {"op": "comment", "address": "ram:00401010", "kind": "REPEATABLE", "text": "gives 42"}
    ]})json");
    REQUIRE_MESSAGE(changes.has_value(), (changes ? std::string() : changes.error().message));
    changeset::Target target{**editor, **program, model->get(), {}, {}, {}, {}};
    changeset::ApplyOptions options;
    options.steps = changeset::ApplyOptions::Steps::Each;
    auto applied = changeset::apply(target, *changes, options);
    REQUIRE_MESSAGE(applied.has_value(), (applied ? std::string() : applied.error().message));
    auto saved = (*editor)->save({});
    REQUIRE_MESSAGE(saved.has_value(), (saved ? std::string() : saved.error().message));

    sample->gpr = sample->dir.path() / "fixture.gpr";
    return sample;  // the project closes here, and gives up its lock
  }();
  return made.get();
}

/// A copy of the sample project to write to, in a directory of its own: the sample stays as it is
/// for whatever reads it next.
struct SampleCopy {
  TempDir dir;
  std::filesystem::path gpr;
  explicit SampleCopy(const SampleProject& sample) {
    std::filesystem::copy(sample.dir.path() / "fixture.gpr", dir.path() / "fixture.gpr");
    std::filesystem::copy(sample.dir.path() / "fixture.rep", dir.path() / "fixture.rep", std::filesystem::copy_options::recursive);
    gpr = dir.path() / "fixture.gpr";
  }
  /// Python source with `{project}` replaced by the copy's path, as a string literal.
  [[nodiscard]] std::string with(std::string source) const {
    const std::string literal = "r\"" + gpr.string() + "\"";
    for (std::size_t at = source.find("{project}"); at != std::string::npos; at = source.find("{project}", at + literal.size())) {
      source.replace(at, std::strlen("{project}"), literal);
    }
    return source;
  }
};

/// Python source with `{project}` replaced by the sample project's path, as a string literal.
inline std::string with_project(std::string source, const SampleProject& sample) {
  const std::string literal = "r\"" + sample.gpr.string() + "\"";
  for (std::size_t at = source.find("{project}"); at != std::string::npos; at = source.find("{project}", at + literal.size())) {
    source.replace(at, std::strlen("{project}"), literal);
  }
  return source;
}

}  // namespace geryon::test
