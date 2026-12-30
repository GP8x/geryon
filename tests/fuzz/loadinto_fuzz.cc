// libFuzzer harness for a native Add To Program loader's whole load into a program, built
// once per loader with GERYON_FUZZ_LOADER naming it: a small PE DLL is imported into memory once,
// and each input is loaded into it as Add To Program loads a file (Importer::trial_load_into), every
// item applied, then undone. Whatever the input, the load may fail but mustn't crash, hang or leak.
//
// The languages come from the Ghidra install the app would find; with none, every input is let
// through untouched.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/importer.hh"
#include "geryon/lang/language.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/settings/builtin.hh"
#include "geryon/settings/store.hh"
#include "../minimal_pe.hh"

using namespace geryon;

namespace {

struct Install {
  lang::LanguageRegistry languages;
  lang::OpinionService opinions;
  const compat::Profile* profile = nullptr;
  std::unique_ptr<importer::Importer> importer;
  std::unique_ptr<loaders::Language> language;
  std::shared_ptr<importer::Importer::TrialBase> base;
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
    in->profile = discovery.selected->profile;
    in->importer = std::make_unique<importer::Importer>(in->languages, in->opinions, *in->profile, db::StoreOptions{}, discovery.selected->root);
    // The base, imported as headless would: the PE loader's first preferred spec.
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
    auto base = in->importer->trial_base(dll, spec, *in->language, std::filesystem::temp_directory_path() / "geryon-loadinto-fuzz");
    if (!base) return nullptr;
    in->base = std::move(*base);
    return in;
  }();
  return found.get();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  Install* in = install();
  if (in == nullptr) return 0;
  std::vector<std::byte> bytes(size);
  if (size != 0) std::memcpy(bytes.data(), data, size);
  // Named so the loader takes it (MapLoader and DefLoader look at the extension).
  const loaders::ByteProvider provider = loaders::ByteProvider::from_bytes(std::move(bytes), GERYON_FUZZ_NAME);
  (void)in->importer->trial_load_into(*in->base, provider, GERYON_FUZZ_LOADER);
  return 0;
}
