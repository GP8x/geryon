// BinaryLoader: a file's bytes as one block, wherever the options put it.

#include <algorithm>

#include "geryon/loaders/loader.hh"
#include "items.hh"
#include "registry.hh"

namespace geryon::loaders {

namespace {

constexpr std::string_view kName = "Raw Binary";
constexpr std::string_view kLength = "Length", kFileOffset = "File Offset", kBaseAddress = "Base Address", kBlockName = "Block Name",
                           kOverlay = "Overlay";

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

class BinaryLoader final : public Loader {
 public:
  std::string_view name() const override { return kName; }
  Tier tier() const override { return Tier::Untargeted; }
  int tier_priority() const override { return 100; }
  bool supports_load_into() const override { return true; }
  bool processor_labels_by_default() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider&, const Environment& environment) const override {
    std::vector<LoadSpec> specs;
    for (const lang::LanguageDescription* d : environment.languages.in_load_order()) {
      if (d->deprecated) continue;
      for (const lang::CompilerSpecRef& cs : d->compiler_specs) {
        specs.push_back(LoadSpec{std::string(kName), 0, d->id, cs.id, false, true});
      }
    }
    return specs;
  }

  std::vector<Option> default_options(const ByteProvider& provider, const LoadSpec& spec, const Language* language,
                                      const ExistingProgram* into) const override {
    std::vector<Option> list;
    std::optional<AddressValue> base;
    // A program to load into gives the base its default space; a new one leaves it to the load.
    if (into != nullptr && language != nullptr) base = AddressValue{language->default_space().name, 0};
    if (into != nullptr) list.push_back(Option::boolean(std::string(kOverlay), false));
    list.push_back(Option::string(std::string(kBlockName), "", argument("blockName")));
    list.push_back(Option::address(std::string(kBaseAddress), base, argument("baseAddr")));
    list.push_back(Option::hex_long(std::string(kFileOffset), 0, argument("fileOffset")));
    list.push_back(Option::hex_long(std::string(kLength), static_cast<std::int64_t>(provider.length()), argument("length")));
    for (Option& o : Loader::default_options(provider, spec, language, into)) list.push_back(std::move(o));
    return list;
  }

  std::optional<std::string> validate_options(const ByteProvider& provider, const LoadSpec& spec, const std::vector<Option>& options,
                                              const Language& language, const ExistingProgram* into) const override {
    const auto base = option_address(options, kBaseAddress);
    if (!base) return "Invalid base address";
    const std::int64_t file_length = static_cast<std::int64_t>(provider.length());
    const std::int64_t offset = option_long(options, kFileOffset, 0);
    const std::int64_t length = option_long(options, kLength, 0);
    if (offset < 0 || offset >= file_length) {
      return "File Offset must be greater than or equal to 0 and less than file length " + std::to_string(file_length) + " (0x" +
             hex(static_cast<std::uint64_t>(file_length)) + ")";
    }
    if (length < 0 || length > file_length) {
      return "Length must be greater than or equal to 0 and less than or equal to file length " + std::to_string(file_length) + " (0x" +
             hex(static_cast<std::uint64_t>(file_length)) + ")";
    }
    const program::AddressSpace* space = language.addresses().find(base->space);
    if (space == nullptr) return "Invalid base address";
    constexpr std::int64_t kMaxBinary = 1LL << 34;  // Memory.MAX_BINARY_SIZE: 16 GB
    std::int64_t max_length = kMaxBinary;
    const auto base_offset = static_cast<std::int64_t>(base->offset);
    if (space->bits < 64) {
      max_length = std::min<std::int64_t>(max_length, static_cast<std::int64_t>(space->max_offset()) + 1 - base_offset);
    } else if (base_offset < 0 && base_offset > -kMaxBinary) {
      max_length = -base_offset;
    }
    if (length > max_length) {
      return "Length must not exceed maximum allowed size of " + std::to_string(max_length) + " (0x" + hex(static_cast<std::uint64_t>(max_length)) +
             ") bytes";
    }
    if (offset + length > file_length) {
      return "File Offset + Length (0x" + hex(static_cast<std::uint64_t>(offset + length)) + ") too large; set length to 0x" +
             hex(static_cast<std::uint64_t>(file_length - offset));
    }
    if (into != nullptr && !option_bool(options, kOverlay, false) && length > 0) {
      const std::uint64_t last = base->offset + static_cast<std::uint64_t>(length) - 1;
      for (const ExistingProgram::Block& b : into->blocks) {
        if (b.space == base->space && b.start <= last && base->offset <= b.end) return "Memory Conflict: Use <Options...> to change the base address!";
      }
    }
    return Loader::validate_options(provider, spec, options, language, into);
  }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    auto loaded = into(request);
    if (!loaded) return std::unexpected(loaded.error());
    // BinaryLoader.loadProgram: the processor's own blocks after the file's.
    loaded->changes.items.push_back(detail::item("language_blocks", {}));
    return detail::hand_over(std::move(*loaded), programs);
  }

  Result<void> load_into(const LoadRequest& request, ProgramSink& sink) const override {
    auto loaded = into(request);
    if (!loaded) return std::unexpected(loaded.error());
    return apply_all(sink, loaded->changes, std::move(loaded->attachments));
  }

 private:
  Result<detail::Built> into(const LoadRequest& request) const {
    using changeset::Value;
    const ByteProvider& provider = request.provider;
    const Language& language = request.language;
    detail::Built p;
    p.identity.name = request.program_name;
    p.identity.language = request.spec.language;
    p.identity.compiler_spec = request.spec.compiler_spec;
    p.identity.image_base = 0;
    p.identity.format = std::string(kName);
    std::uint64_t length = static_cast<std::uint64_t>(std::max<std::int64_t>(option_long(request.options, kLength, 0), 0));
    const std::uint64_t offset = static_cast<std::uint64_t>(std::max<std::int64_t>(option_long(request.options, kFileOffset, 0), 0));
    const bool overlay = option_bool(request.options, kOverlay, false);
    std::string block_name = option_string(request.options, kBlockName, "");
    AddressValue base = option_address(request.options, kBaseAddress).value_or(AddressValue{language.default_space().name, 0});
    if (length == 0) length = provider.length();
    // clipToMemorySpace.
    const std::uint64_t max_length = language.default_space().max_offset() + 1;
    if (max_length > 0 && length > max_length) {
      request.log.append("Clipped file to fit into memory space");
      length = max_length;
    }
    if (offset > provider.length() || length > provider.length() - offset) {
      return fail(Errc::InvalidArgument, "File Offset + Length (0x" + hex(offset + length) + ") too large");
    }
    const program::AddressSpace* space = language.addresses().find(base.space);
    if (space == nullptr) return fail(Errc::InvalidArgument, "no address space " + base.space);
    if (block_name.empty()) block_name = generated_block_name(overlay, *space, request.into);
    if (length > 0 && space->max_offset() - base.offset < length - 1) {
      return fail(Errc::InvalidArgument, "Invalid address range specified: start:" + base.space + ":" + hex(base.offset) + ", length:" +
                                             std::to_string(length) + " - end address exceeds address space boundary!");
    }
    if (request.into != nullptr && !overlay && length > 0) {
      for (const ExistingProgram::Block& b : request.into->blocks) {
        if (b.space == base.space && b.start <= base.offset + length - 1 && base.offset <= b.end) {
          return fail(Errc::InvalidArgument, "Can't load " + std::to_string(length) + " bytes at address " + base.space + ":" + hex(base.offset) +
                                                 " since it conflicts with existing memory blocks!");
        }
      }
    }
    p.attachments["file"] = Attachment{provider.owner(), provider.bytes()};
    p.changes.items.push_back(detail::item("file_bytes", {{"name", Value::text(provider.name())},
                                                          {"attachment", Value::text("file")},
                                                          {"offset", Value::integer(static_cast<std::int64_t>(offset))},
                                                          {"size", Value::integer(static_cast<std::int64_t>(length))}}));
    // MemoryBlockUtils.createInitializedBlock: read, and write and execute unless an overlay.
    const int flags = detail::kRead | (overlay ? 0 : detail::kWrite | detail::kExecute);
    p.changes.items.push_back(detail::item("block_from_file", {{"name", Value::text(block_name)},
                                                               {"address", Value::text(base.space + ":" + hex(base.offset))},
                                                               {"file_bytes", Value::integer(0)},
                                                               {"offset", Value::integer(0)},
                                                               {"length", Value::integer(static_cast<std::int64_t>(length))},
                                                               {"overlay", Value::boolean(overlay)},
                                                               {"flags", Value::integer(flags)},
                                                               {"source", Value::text("Binary Loader")}}));
    return p;
  }

  /// AbstractProgramLoader.generateBlockName.
  static std::string generated_block_name(bool overlay, const program::AddressSpace& space, const ExistingProgram* into) {
    if (!overlay) return space.name;
    for (int count = 1; count <= 1000; ++count) {
      std::string name = "ov" + std::to_string(count);
      if (into == nullptr || std::ranges::find(into->spaces, name) == into->spaces.end()) return name;
    }
    return "ov1000";
  }
};

}  // namespace

const Loader& detail::binary_loader() {
  static const BinaryLoader loader;
  return loader;
}

}  // namespace geryon::loaders
