#pragma once

// A program imported into memory once, for the fuzzers that analyze over one (the DWARF, PDB
// applicator and GCC exception fuzzers'): Importer::trial_base, whose editor and listing model a
// Manager is given for each input, its steps its own (each in the model before the next, as an
// analyzer's are), then every one of them undone, so the program is as it was for the next.
//
// The languages come from the Ghidra install the app would find; with none, or a program that
// won't load, there's no program and every input is let through untouched.

#include <optional>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "geryon/analysis/manager.hh"
#include "geryon/edit/editor.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/importer.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/settings/builtin.hh"
#include "geryon/settings/store.hh"

namespace geryon::test {

class TrialProgram {
 public:
  /// `bytes` loaded by `loader` with its preferred spec (or its first), or in `language_id` (an id
  /// and a compiler spec) at 0; none where that fails.
  static std::unique_ptr<TrialProgram> load(std::vector<std::byte> bytes, const std::string& name, const std::string& loader,
                                            std::optional<std::pair<std::string, std::string>> language_id = std::nullopt) {
    settings::Registry reg;
    (void)settings::register_builtin_settings(reg);
    (void)ghidra_env::register_settings(reg);
    const settings::Store store(reg);
    const auto discovery = ghidra_env::discover(store);
    if (!discovery.selected || discovery.selected->profile == nullptr) return none("no Ghidra install");
    auto languages = lang::LanguageRegistry::scan(discovery.selected->root / "Ghidra" / "Processors");
    auto opinions = lang::read_opinions(discovery.selected->root / "Ghidra");
    if (!languages || !opinions) return none("the install's languages don't read");
    std::unique_ptr<TrialProgram> p(new TrialProgram);
    p->root_ = discovery.selected->root;
    p->languages_ = std::move(*languages);
    p->opinions_ = lang::OpinionService::build(*opinions, p->languages_);
    p->importer_ = std::make_unique<importer::Importer>(p->languages_, p->opinions_, *discovery.selected->profile, db::StoreOptions{}, p->root_);
    const loaders::ByteProvider provider = loaders::ByteProvider::from_bytes(std::move(bytes), name);
    const loaders::Loader* found = loaders::find_loader(loader);
    if (found == nullptr) return none("no loader " + loader);
    loaders::LoadSpec spec;
    if (language_id) {
      spec = loaders::LoadSpec{std::string(found->name()), 0, language_id->first, language_id->second, true, true};
    } else {
      const std::vector<loaders::LoadSpec> specs = found->find_load_specs(provider, p->importer_->environment());
      if (specs.empty()) return none("no load spec for " + name);
      spec = specs.front();
      for (const loaders::LoadSpec& s : specs) {
        if (s.preferred) {
          spec = s;
          break;
        }
      }
    }
    const lang::LanguageDescription* d = p->languages_.find(spec.language);
    if (d == nullptr) return none("no language " + spec.language);
    auto language = loaders::Language::open(*d, spec.compiler_spec);
    if (!language) return none(language.error().to_string());
    p->language_ = std::move(*language);
    auto base = p->importer_->trial_base(provider, spec, *p->language_, std::filesystem::temp_directory_path() / ("geryon-fuzz-" + name));
    if (!base) return none(base.error().to_string());
    p->base_ = std::move(*base);
    // The base's editor and model live as long as it does: an edit that changes nothing hands them over.
    (void)p->importer_->trial_edit(
        *p->base_,
        [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
          p->editor_ = &editor;
          p->model_ = &model;
          return {};
        },
        true);
    if (p->editor_ == nullptr) return none("no editor");
    // Room for every step an input makes, so that all of them can be undone.
    p->editor_->set_max_undos(static_cast<int>(p->editor_->undo_names().size()) + 64);
    return p;
  }

  /// `body` with a Manager over the program, then what its steps did undone.
  void analyze(const std::function<void(analysis::Manager&)>& body) {
    const std::size_t steps = editor_->undo_names().size();
    const std::uint64_t commits = editor_->commits();
    {
      analysis::Manager manager(*editor_, *model_, root_);
      body(manager);
    }
    if (editor_->commits() == commits) return;
    if (editor_->undo_names().size() <= steps) abandon("a step can't be undone");
    while (editor_->undo_names().size() > steps) {
      auto undone = editor_->undo();
      if (!undone || !*undone) abandon(undone ? "nothing to undo" : undone.error().to_string());
      model_->apply(editor_->changes());
    }
    editor_->discard_undone();
  }

  /// `body` with the editor as one step, kept: for a test that wants the program changed.
  [[nodiscard]] bool edit(const std::function<Result<void>(edit::Editor&)>& body) {
    if (!editor_->step("Test", [&] { return body(*editor_); })) return false;
    model_->apply(editor_->changes());
    return true;
  }

  [[nodiscard]] const program::Program& program() const { return model_->program(); }
  [[nodiscard]] listing::ListingModel& model() { return *model_; }

 private:
  TrialProgram() = default;

  static std::unique_ptr<TrialProgram> none(const std::string& why) {
    std::fprintf(stderr, "no trial program: %s\n", why.c_str());
    return nullptr;
  }
  /// The program can't be put back as it was: what follows would fuzz another program.
  [[noreturn]] static void abandon(const std::string& why) {
    std::fprintf(stderr, "the trial program can't be restored: %s\n", why.c_str());
    std::abort();
  }

  lang::LanguageRegistry languages_;
  lang::OpinionService opinions_;
  std::unique_ptr<importer::Importer> importer_;
  std::unique_ptr<loaders::Language> language_;
  std::shared_ptr<importer::Importer::TrialBase> base_;
  std::filesystem::path root_;
  edit::Editor* editor_ = nullptr;
  listing::ListingModel* model_ = nullptr;
};

}  // namespace geryon::test
