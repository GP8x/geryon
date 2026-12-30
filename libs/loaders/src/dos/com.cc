// ComLoader: a DOS .COM file, which has no header: its bytes load at 0000:0100 after a PSP, and
// whether a file is one is a guess from how its code calls DOS.

#include <algorithm>
#include <cctype>

#include "geryon/loaders/loader.hh"
#include "items.hh"
#include "registry.hh"

namespace geryon::loaders {

namespace {

constexpr std::string_view kName = "Old-style DOS Executable (COM)";
constexpr std::uint64_t kPspStart = 0x0, kComStart = 0x100;
constexpr std::uint64_t kComMaxLength = 0xff00;  // 0xFFFF - 0xFF (PSP size)
constexpr int kScoreThreshold = 12;

bool printable(int b) { return b >= 0x20 && b <= 0x7e; }

/// countDollarStrings: printable runs of four or more followed by '$', what INT 21h AH=09h
/// prints, up to three.
int dollar_strings(const std::vector<int>& data) {
  constexpr int kMinLength = 4;
  const int size = static_cast<int>(data.size());
  int count = 0;
  for (int i = 0; i < size - kMinLength && count < 3; i++) {
    int length = 0;
    while (i + length < size && printable(data[i + length])) {
      length++;
      if (i + length < size && data[i + length] == '$' && length >= kMinLength) {
        count++;
        i += length;
        break;
      }
    }
  }
  return count;
}

/// calculateScore: INT 21h and INT 20h, with the register loads before them, then '$' strings.
int score_of(const std::vector<int>& data) {
  const int size = static_cast<int>(data.size());
  int score = 0;
  for (int i = 0; i < size - 2 && score < kScoreThreshold; i++) {
    if (data[i] != 0xcd) continue;
    if (data[i + 1] == 0x21) {
      score += 2;
      if (i >= 2 && (data[i - 2] == 0xb4 || data[i - 2] == 0xb0)) score += 3;  // MOV AH/AL, imm8
      if (i >= 3 && data[i - 3] == 0xb8) score += 2;                           // MOV AX, imm16
      if (score >= kScoreThreshold) return score;
    } else if (data[i + 1] == 0x20) {
      score += 2;
      if (score >= kScoreThreshold) return score;
    }
    // Any INT after a register load, INT 21h and INT 20h too.
    if (i > 1 && (data[i - 2] == 0xb4 || data[i - 2] == 0xb0)) score += 2;
    if (i > 2 && data[i - 3] == 0xb8) score += 2;
    if (score >= kScoreThreshold) return score;
  }
  const int strings = dollar_strings(data);
  if (strings > 0) score += 3;
  if (strings > 2) score += 2;
  return score;
}

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

class ComLoader final : public Loader {
 public:
  std::string_view name() const override { return kName; }
  Tier tier() const override { return Tier::GenericTarget; }
  int tier_priority() const override { return 50; }
  bool supports_libraries() const override { return true; }
  bool is_fallback() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    (void)environment;
    std::vector<LoadSpec> specs;
    std::string lower = provider.name();
    std::ranges::transform(lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (!lower.ends_with(".com")) return specs;
    const std::uint64_t length = provider.length();
    if (length == 0 || length > kComMaxLength) return specs;
    std::vector<int> data;
    data.reserve(length);
    for (std::byte b : provider.bytes()) data.push_back(std::to_integer<int>(b));
    if (data.size() > 1 && data[0] == 'M' && data[1] == 'Z') return specs;  // an MZ executable
    if (score_of(data) >= kScoreThreshold) specs.push_back(LoadSpec{std::string(kName), 0, "x86:LE:16:Real Mode", "default", true, true});
    return specs;
  }

  std::vector<Option> default_options(const ByteProvider& provider, const LoadSpec& spec, const Language* language,
                                      const ExistingProgram* into) const override {
    std::vector<Option> options = Loader::default_options(provider, spec, language, into);
    for (Option& o : library_options()) options.push_back(std::move(o));
    return options;
  }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    using changeset::Value;
    const ByteProvider& provider = request.provider;
    const std::string space = request.language.default_space().name;
    const auto at = [&](std::uint64_t offset) { return space + ":" + hex(offset); };
    detail::Built p;
    p.identity.name = request.program_name;
    p.identity.language = request.spec.language;
    p.identity.compiler_spec = request.spec.compiler_spec;
    p.identity.format = std::string(kName);
    // MemoryBlockUtils.createInitializedBlock: the PSP zero-filled, then the file after it, read
    // and write, no source.
    const int flags = detail::kRead | detail::kWrite;
    p.changes.items.push_back(detail::item("block_from_runs", {{"name", Value::text("PSP")},
                                                               {"address", Value::text(at(kPspStart))},
                                                               {"length", Value::integer(0x100)},
                                                               {"fill", Value::integer(0)},
                                                               {"flags", Value::integer(flags)},
                                                               {"comment", Value::text("PSP")}}));
    p.attachments["file"] = Attachment{provider.owner(), provider.bytes()};
    p.changes.items.push_back(detail::item("file_bytes", {{"name", Value::text(provider.name())},
                                                          {"attachment", Value::text("file")},
                                                          {"offset", Value::integer(0)},
                                                          {"size", Value::integer(static_cast<std::int64_t>(provider.length()))}}));
    p.changes.items.push_back(detail::item("block_from_file", {{"name", Value::text("CODE")},
                                                               {"address", Value::text(at(kComStart))},
                                                               {"file_bytes", Value::integer(0)},
                                                               {"offset", Value::integer(0)},
                                                               {"length", Value::integer(static_cast<std::int64_t>(provider.length()))},
                                                               {"flags", Value::integer(flags)},
                                                               {"comment", Value::text("COM Code")}}));
    p.changes.items.push_back(detail::item("create_label", {{"address", Value::text(at(kComStart))}, {"name", Value::text("entry")}}));
    p.changes.items.push_back(detail::item("entry_point", {{"address", Value::text(at(kComStart))}}));
    // AbstractLibrarySupportLoader.doLoad: the processor's own blocks after the load.
    p.changes.items.push_back(detail::item("language_blocks", {}));
    return detail::hand_over(std::move(p), programs);
  }
};

}  // namespace

const Loader& detail::com_loader() {
  static const ComLoader loader;
  return loader;
}

}  // namespace geryon::loaders
