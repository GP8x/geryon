// libFuzzer harness for a native loader's whole load, built once per loader with
// GERYON_FUZZ_LOADER naming it: the load specs it finds in the input, then a load with its
// default options into programs that stay in memory, every item applied (Importer::trial_load).
// Whatever the input, the load may fail but mustn't crash, hang or leak.
//
// The languages come from the Ghidra install the app would find (ghidra.install_dir, then
// GHIDRA_INSTALL_DIR and the usual places); with none, every input is let through untouched.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/importer.hh"
#include "geryon/lang/language.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/settings/builtin.hh"
#include "geryon/settings/store.hh"

using namespace geryon;

namespace {

/// A loader that takes any language (Raw Binary, the hex loaders) is given this one.
constexpr std::string_view kAnyLanguage = "x86:LE:32:default";
/// Languages kept open between inputs: each is a sleigh file read, and some are large.
constexpr std::size_t kOpenLanguages = 4;

struct Install {
  lang::LanguageRegistry languages;
  lang::OpinionService opinions;
  const compat::Profile* profile = nullptr;
  std::unique_ptr<importer::Importer> importer;
  std::map<std::pair<std::string, std::string>, std::unique_ptr<loaders::Language>> open;
  std::filesystem::path scratch;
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
    in->importer = std::make_unique<importer::Importer>(in->languages, in->opinions, *in->profile);
    in->scratch = std::filesystem::temp_directory_path() / "geryon-loader-fuzz";
    return in;
  }();
  return found.get();
}

const loaders::Language* language(Install& in, const std::string& id, const std::string& compiler_spec) {
  const auto key = std::pair{id, compiler_spec};
  if (auto it = in.open.find(key); it != in.open.end()) return it->second.get();
  const lang::LanguageDescription* d = in.languages.find(id);
  if (d == nullptr) return nullptr;
  auto opened = loaders::Language::open(*d, compiler_spec);
  if (!opened) return nullptr;
  if (in.open.size() >= kOpenLanguages) in.open.clear();
  return in.open.emplace(key, std::move(*opened)).first->second.get();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  Install* in = install();
  if (in == nullptr) return 0;
  const loaders::Loader* loader = loaders::find_loader(GERYON_FUZZ_LOADER);
  if (loader == nullptr) return 0;
  std::vector<std::byte> bytes(size);
  if (size != 0) std::memcpy(bytes.data(), data, size);
  const loaders::ByteProvider provider = loaders::ByteProvider::from_bytes(std::move(bytes), "fuzz");
  std::vector<loaders::LoadSpec> specs;
  try {
    specs = loader->find_load_specs(provider, in->importer->environment());
  } catch (const loaders::IoError&) {
    return 0;
  }
  if (specs.empty()) return 0;
  // The spec headless would take: the first preferred, else the first.
  loaders::LoadSpec spec = specs.front();
  for (const loaders::LoadSpec& s : specs) {
    if (s.preferred) {
      spec = s;
      break;
    }
  }
  if (spec.language.empty()) {
    const lang::LanguageDescription* d = in->languages.find(kAnyLanguage);
    if (d == nullptr || d->compiler_specs.empty()) return 0;
    spec.language = d->id;
    spec.compiler_spec = d->compiler_specs.front().id;
  }
  const loaders::Language* l = language(*in, spec.language, spec.compiler_spec);
  if (l == nullptr) return 0;
  (void)in->importer->trial_load(provider, spec, *l, in->scratch);
  return 0;
}
