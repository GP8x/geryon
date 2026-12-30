// libFuzzer harness for a C prototype parsed and applied as an XML import's TYPEINFO_CMT is:
// CParser's prototype subset, then ApplyFunctionSignatureCmd, on a function of a small PE DLL kept
// in memory. Each input is the prototype's text, applied in one step, then undone. Whatever the
// text, the parse may refuse it and the apply may fail, but neither may crash, hang or leak.
//
// The languages come from the Ghidra install the app would find; with none, every input is let
// through untouched.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string_view>
#include <vector>

#include "geryon/edit/editor.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/importer.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/builtin.hh"
#include "geryon/settings/store.hh"
#include "../minimal_pe.hh"

using namespace geryon;

namespace {

struct Install {
  lang::LanguageRegistry languages;
  lang::OpinionService opinions;
  std::unique_ptr<importer::Importer> importer;
  std::unique_ptr<loaders::Language> language;
  std::shared_ptr<importer::Importer::TrialBase> base;
  std::int64_t function = 0;
  int source = 0;
};

Install* install() {
  static const std::unique_ptr<Install> found = []() -> std::unique_ptr<Install> {
    settings::Registry reg;
    (void)settings::register_builtin_settings(reg);
    (void)ghidra_env::register_settings(reg);
    const settings::Store store(reg);
    const auto discovery = ghidra_env::discover(store);
    if (!discovery.selected || discovery.selected->profile == nullptr) return nullptr;
    auto languages = lang::LanguageRegistry::scan(discovery.selected->root / "Ghidra" / "Processors");
    auto opinions = lang::read_opinions(discovery.selected->root / "Ghidra");
    if (!languages || !opinions) return nullptr;
    auto in = std::make_unique<Install>();
    in->languages = std::move(*languages);
    in->opinions = lang::OpinionService::build(*opinions, in->languages);
    in->importer = std::make_unique<importer::Importer>(in->languages, in->opinions, *discovery.selected->profile, db::StoreOptions{}, discovery.selected->root);
    const loaders::ByteProvider dll = loaders::ByteProvider::from_bytes(test::minimal_pe_dll(), "base.dll");
    const loaders::Loader* pe = loaders::find_loader("Portable Executable (PE)");
    if (pe == nullptr) return nullptr;
    const std::vector<loaders::LoadSpec> specs = pe->find_load_specs(dll, in->importer->environment());
    if (specs.empty()) return nullptr;
    loaders::LoadSpec spec = specs.front();
    for (const loaders::LoadSpec& s : specs) {
      if (s.preferred) {
        spec = s;
        break;
      }
    }
    const lang::LanguageDescription* d = in->languages.find(spec.language);
    if (d == nullptr) return nullptr;
    auto language = loaders::Language::open(*d, spec.compiler_spec);
    if (!language) return nullptr;
    in->language = std::move(*language);
    auto base = in->importer->trial_base(dll, spec, *in->language, std::filesystem::temp_directory_path() / "geryon-prototype-fuzz");
    if (!base) return nullptr;
    in->base = std::move(*base);
    // A function to apply to, kept: the first export's, made if the load made none.
    auto made = in->importer->trial_edit(
        *in->base,
        [&](edit::Editor& editor, listing::ListingModel& model) -> Result<void> {
          for (const program::Function& f : model.functions().all()) {
            if (!f.external) return {};
          }
          const std::vector<program::Address> entries = model.entry_points();
          if (entries.empty()) return fail(Errc::NotFound, "the DLL has no exports");
          auto id = editor.create_function_at(entries.front(), model);
          if (!id) return std::unexpected(id.error());
          return {};
        },
        true);
    if (!made) return nullptr;
    (void)in->importer->trial_edit(
        *in->base,
        [&](edit::Editor&, listing::ListingModel& model) -> Result<void> {
          for (const program::Function& f : model.functions().all()) {
            if (!f.external && f.symbol != nullptr) {
              in->function = f.symbol->id;
              break;
            }
          }
          in->source = model.symbols().imported_source;
          return {};
        },
        true);
    if (in->function == 0) return nullptr;
    return in;
  }();
  return found.get();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  Install* in = install();
  if (in == nullptr) return 0;
  const std::string_view text(reinterpret_cast<const char*>(data), size);
  (void)in->importer->trial_edit(*in->base, [&](edit::Editor& editor, listing::ListingModel&) -> Result<void> {
    auto applied = editor.apply_prototype(in->function, text, in->source);
    if (!applied) return std::unexpected(applied.error());
    return {};
  });
  return 0;
}
