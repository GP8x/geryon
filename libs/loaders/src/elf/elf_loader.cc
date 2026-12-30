// ElfLoader: the load specs the .opinion files give an ELF, its options, and the load.

#include <algorithm>

#include "../items.hh"
#include "../java_hash.hh"
#include "../registry.hh"
#include "elf_builder.hh"
#include "elf_extension.hh"

namespace geryon::loaders {

namespace {

using elf::Header;

constexpr std::string_view kElfName = "Executable and Linking Format (ELF)";

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// getBaseAddressOffsetString: shifted down until the space holds it, padded to its nibbles.
std::string base_offset_string(std::uint64_t base, const program::AddressSpace& space) {
  const std::uint64_t max = space.max_offset() / space.word_size;
  while (base > max) base >>= 4;
  std::string text = hex(base);
  const std::size_t nibbles = static_cast<std::size_t>(std::min(8, space.bits / 4));
  if (text.size() < nibbles) text.insert(0, nibbles - text.size(), '0');
  return text;
}

/// Language.getDefaultDataSpace.
const program::AddressSpace& data_space(const Language& language) {
  const std::string& name = language.processor_spec().data_space;
  if (!name.empty()) {
    if (const program::AddressSpace* s = language.addresses().find(name)) return *s;
  }
  return language.default_space();
}

/// getRecommendedMinimumDataImageBase: the language's minimumDataImageBase, else past the
/// registers mapped into the data space, aligned to 16 words (a whole 16 more if already so).
std::uint64_t minimum_data_image_base(const Language& language, const program::AddressSpace& data) {
  const std::string given = language.property("minimumDataImageBase");
  if (!given.empty()) return std::strtoull(given.c_str(), nullptr, 16);
  const auto unit = static_cast<std::int64_t>(data.word_size);
  std::int64_t min = 0;
  for (const program::Register& r : language.registers().all()) {
    if (r.space != &data) continue;
    const auto offset = static_cast<std::int64_t>(r.offset);
    if (offset < 0) continue;
    min = std::max(min, offset + r.min_bytes());
  }
  const std::int64_t align = 16 * unit;
  min += align - (min % align);
  return static_cast<std::uint64_t>(min / unit);
}

class ElfLoader final : public Loader {
 public:
  std::string_view name() const override { return kElfName; }
  Tier tier() const override { return Tier::GenericTarget; }
  int tier_priority() const override { return 50; }
  bool supports_libraries() const override { return true; }
  bool resolves_external_symbols() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    std::vector<LoadSpec> specs;
    std::unique_ptr<Header> h;
    try {
      h = std::make_unique<Header>(provider, environment.profile, nullptr);
    } catch (const IoError&) {
      return specs;  // not an ELF
    }
    const std::string machine = std::to_string(h->e_machine);
    // A HashSet<QueryResult>: one per language and compiler spec, the first query's first, in
    // the order the set iterates in (which is the order headless picks the first preferred by).
    detail::JavaHashMap<std::pair<std::string, std::string>, bool> results;
    const auto add = [&](const std::vector<lang::OpinionResult>& found) {
      for (const lang::OpinionResult& r : found) results.add({r.language, r.compiler_spec}, r.preferred, detail::query_result_hash(r.language, r.compiler_spec));
    };
    // detectCompilerName: Go's sections give "golang".
    try {
      h->parse_section_headers();
      bool go = false;
      for (const elf::SectionHeader& s : h->sections()) go = go || s.name == ".go.buildinfo" || s.name == ".gopclntab" || s.name == ".note.go.buildid";
      if (go) add(environment.opinions.query(name(), machine, "golang"));
    } catch (const IoError&) {
    }
    add(environment.opinions.query(name(), machine, std::to_string(h->e_flags)));
    for (const auto& [pair, preferred] : results.ordered()) {
      const lang::OpinionResult r{pair.first, pair.second, preferred};
      const lang::LanguageDescription* d = environment.languages.find(r.language);
      if (d == nullptr) continue;
      if (h->is_32bit() && d->size > 32) continue;
      if (h->is_64bit() && d->size <= 32) continue;
      if (h->little_endian() && d->endian != "little") continue;
      if (h->big_endian() && d->endian != "big") continue;
      specs.push_back(LoadSpec{std::string(name()), 0, r.language, r.compiler_spec, r.preferred, true});
    }
    if (specs.empty()) specs.push_back(LoadSpec{std::string(name()), 0, "", "", false, true});
    return specs;
  }

  std::vector<Option> default_options(const ByteProvider& provider, const LoadSpec& spec, const Language* language,
                                      const ExistingProgram* into) const override {
    std::vector<Option> options = Loader::default_options(provider, spec, language, into);
    for (Option& o : library_options()) options.push_back(std::move(o));
    options.push_back(Option::boolean("Perform Symbol Relocations", true, "-loader-applyRelocations"));
    options.push_back(Option::boolean("Apply Undefined Symbol Data", true, "-loader-applyUndefinedData"));
    if (language != nullptr) {
      try {
        Header h(provider, *profile_of(language), nullptr);
        auto extension = elf::find_extension(h);
        std::int64_t base = h.find_image_base();
        if (base == 0 && (h.is_relocatable() || h.is_shared_object())) {
          base = extension ? extension->default_image_base(h) : (h.is_64bit() ? 0x00100000LL : 0x00010000LL);
        }
        options.push_back(Option::string("Image Base", base_offset_string(static_cast<std::uint64_t>(base), language->default_space()), "-loader-imagebase"));
        // Only for a relocatable file with nothing placed, whose language has a data space of its own.
        const program::AddressSpace& data = data_space(*language);
        if (&data != &language->default_space() && h.is_relocatable() && h.image_base() == 0) {
          options.push_back(Option::string("Data Image Base", base_offset_string(minimum_data_image_base(*language, data), data), "-loader-dataImageBase"));
        }
        options.push_back(Option::boolean("Import Non-Loaded Data", true, "-loader-includeOtherBlocks"));
        options.push_back(Option::integer("Max Zero-Segment Discard Size", 0xff, "-loader-maxSegmentDiscardSize"));
        if (extension) extension->add_load_options(h, options);
      } catch (const IoError&) {
      }
    }
    return options;
  }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    Header h(request.provider, request.environment.profile, [&](const std::string& m) { request.log.append(m); });
    // The plain adapter is the loader's own too, as its builder asks it what to do.
    auto extension = elf::find_extension(h);
    h.parse(extension ? std::move(extension) : std::make_unique<elf::Extension>());
    ProgramIdentity identity;
    identity.name = request.program_name;
    identity.language = request.spec.language;
    identity.compiler_spec = request.spec.compiler_spec;
    identity.format = std::string(kElfName);
    // ElfProgramBuilder.setImageBase: the option's, in the default space.
    const std::string base = option_string(request.options, "Image Base", "");
    const program::AddressSpace& space = request.language.default_space();
    const std::uint64_t word = base.empty() ? static_cast<std::uint64_t>(h.image_base()) : std::strtoull(base.c_str(), nullptr, 16);
    const std::uint64_t max_word = space.max_offset() / space.word_size;
    identity.image_base = (max_word == ~std::uint64_t{0} ? word : word & max_word) * space.word_size;
    auto sink = programs.create(identity);
    if (!sink) return std::unexpected(sink.error());
    elf::Builder builder(h, **sink, request.language, request.options, request.log);
    builder.load(request);
    // AbstractLibrarySupportLoader.doLoad: the processor's own blocks after the file's.
    if (auto r = (*sink)->apply(detail::item("language_blocks", {})); !r) return std::unexpected(r.error());
    return {};
  }

 private:
  static const compat::Profile* profile_of(const Language*) { return &compat::newest_profile(); }
};

}  // namespace

const Loader& detail::elf_loader() {
  static const ElfLoader loader;
  return loader;
}

}  // namespace geryon::loaders
