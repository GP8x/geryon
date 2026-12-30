// XmlLoader: Ghidra's XML Input Format, the programs its exporter writes.

#include <algorithm>
#include <regex>

#include "../items.hh"
#include "../registry.hh"
#include "program_xml.hh"
#include "xml_values.hh"

namespace geryon::loaders {

namespace {

using changeset::Value;
using xml::JavaError;

constexpr std::string_view kName = "XML Input Format";

/// Endian.toEndian: big/BE or little/LE, in any case.
std::optional<bool> big_endian(const std::optional<std::string>& e) {
  if (!e) return std::nullopt;
  if (xml::equals_ignore_case(*e, "big") || xml::equals_ignore_case(*e, "BE")) return true;
  if (xml::equals_ignore_case(*e, "little") || xml::equals_ignore_case(*e, "LE")) return false;
  return std::nullopt;
}

class XmlLoader final : public Loader {
 public:
  std::string_view name() const override { return kName; }
  Tier tier() const override { return Tier::SpecializedTarget; }
  int tier_priority() const override { return 50; }
  bool supports_load_into() const override { return true; }
  bool processor_labels_by_default() const override { return true; }
  /// The name without a trailing ".xml", in any case.
  std::string preferred_file_name(std::string_view file_name) const override {
    return xml::to_lower(file_name).ends_with(".xml") ? std::string(file_name.substr(0, file_name.size() - 4)) : std::string(file_name);
  }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& env) const override {
    // parse(): any Throwable (the file isn't this XML) offers nothing.
    std::optional<xml::ProgramInfo> info;
    try {
      info = xml::probe(xml::parse(provider.bytes()), env.languages);
    } catch (const JavaError&) {
      return {};
    }
    if (!info) return {};
    std::vector<LoadSpec> out;
    const auto spec = [&](const std::string& language, const std::string& cspec, bool preferred) {
      out.push_back({std::string(kName), 0, language, cspec, preferred, true});
    };
    if (info->language) {
      const lang::LanguageDescription* d = env.languages.find(*info->language);
      if (d != nullptr && info->compiler_spec &&
          std::ranges::any_of(d->compiler_specs, [&](const lang::CompilerSpecRef& c) { return c.id == *info->compiler_spec; })) {
        spec(*info->language, *info->compiler_spec, true);
      }
    } else if (info->processor_name) {
      // An external tool's description: its processor's external name for the tool, filtered by
      // endian and size. A Ghidra export names no tool, so finds none here.
      static const std::regex kBits(R"((\d+)-bit)");
      std::smatch m;
      if (info->address_model && std::regex_search(*info->address_model, m, kBits)) {
        if (!xml::java_parse_int(m[1].str())) return {};  // the NumberFormatException ends the loader's specs
      }
    }
    if (out.empty()) {
      // Every language of the endian (all, without one), none preferred.
      const std::optional<bool> big = big_endian(info->endian);
      for (const lang::LanguageDescription* d : env.languages.in_load_order()) {
        if (d->deprecated) continue;
        if (big && (*big != (d->endian == "big"))) continue;
        for (const lang::CompilerSpecRef& c : d->compiler_specs) spec(d->id, c.id, false);
      }
    }
    return out;
  }

  std::vector<Option> default_options(const ByteProvider&, const LoadSpec&, const Language*, const ExistingProgram* into) const override {
    return xml::xml_options(into != nullptr);
  }

  std::optional<std::string> validate_options(const ByteProvider&, const LoadSpec&, const std::vector<Option>& options, const Language&,
                                              const ExistingProgram*) const override {
    auto o = xml::read_options(options);
    if (!o) return o.error().message;
    return std::nullopt;
  }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    auto doc = xml::parse(request.provider.bytes());
    std::optional<xml::ProgramInfo> info;
    try {
      info = xml::probe(doc, request.environment.languages);
    } catch (const JavaError&) {
    }
    if (!info) return fail(Errc::Parse, "The loaded list must not be empty");
    ProgramIdentity identity;
    identity.name = request.program_name;
    identity.language = request.spec.language;
    identity.compiler_spec = request.spec.compiler_spec;
    identity.format = std::string(kName);
    if (info->image_base) {
      // DefaultAddressFactory.getAddress, then setImageBase only in the default space.
      const xml::Addresses addresses(request.language.addresses());
      if (const auto a = addresses.get(*info->image_base); a && a->space == &addresses.default_space()) identity.image_base = a->offset;
    }
    auto sink = programs.create(identity);
    if (!sink) return std::unexpected(sink.error());
    if (auto r = import(request, **sink, doc, *info, false); !r) return r;
    // createDefaultMemoryBlocks, after the XML's.
    if (auto r = (*sink)->apply(detail::item("language_blocks", {})); !r) return std::unexpected(r.error());
    return {};
  }

  Result<void> load_into(const LoadRequest& request, ProgramSink& sink) const override {
    auto doc = xml::parse(request.provider.bytes());
    std::optional<xml::ProgramInfo> info;
    try {
      info = xml::probe(doc, request.environment.languages);
    } catch (const JavaError& e) {
      return fail(Errc::Parse, e.what());
    }
    if (!info) return fail(Errc::Parse, "Unsupported XML Format!");
    return import(request, sink, doc, *info, true);
  }

 private:
  /// doImport / doImportWork: the read, its log into the import's; what it throws, the
  /// LoadException's message.
  Result<void> import(const LoadRequest& request, ProgramSink& sink, std::shared_ptr<const xml::Document> doc, const xml::ProgramInfo& info, bool add_to) const {
    auto options = xml::read_options(request.options);
    if (!options) return std::unexpected(options.error());
    options->add_to = add_to;
    xml::XmlLog log;
    const std::string directory = request.provider.path().parent_path().string();
    xml::Addresses addresses(request.language.addresses());
    // Overlays a program loaded into already has aren't read: none of the XML's addresses lands in one.
    std::uint64_t image_base = 0;
    if (request.into != nullptr) {
      image_base = request.into->image_base;
    } else if (info.image_base) {
      if (const auto a = addresses.get(*info.image_base); a && a->space == &addresses.default_space()) image_base = a->offset;
    }
    // The program is named for its file (getProgramNameFromSourceData), or is the one added to.
    std::string program_name = request.provider.fsrl().empty() ? request.program_name : request.provider.name();
    if (request.into != nullptr) program_name = request.into->name;
    xml::Context ctx{sink, request.language, request, *options, log, nullptr, directory, info, addresses, image_base, std::move(program_name)};
    try {
      xml::read_program(ctx, doc, [&] { return xml::parse(request.provider.bytes()); });
    } catch (const JavaError& e) {
      return fail(Errc::Parse, e.what());
    }
    for (const std::string& line : log.log().lines()) request.log.append(line);
    return {};
  }
};

}  // namespace

namespace detail {
const Loader& xml_loader() {
  static const XmlLoader loader;
  return loader;
}
}  // namespace detail

}  // namespace geryon::loaders
