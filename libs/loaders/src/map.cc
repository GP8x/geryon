// The Program Mapfile (MAP) loader, ported from Ghidra's MapLoader: a linker map's
// "Publics by Value" and "Static symbols" sections, each line's name and address, become labels.
// Only Add to Program can use it: a new program isn't a PE, so its load fails as Java's does.

#include <cctype>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

#include "geryon/loaders/loader.hh"
#include "items.hh"
#include "java_hash.hh"
#include "registry.hh"
#include "text.hh"

namespace geryon::loaders {

namespace {

using changeset::Value;

constexpr std::string_view kMapName = "Program Mapfile (MAP)";
constexpr std::string_view kPeName = "Portable Executable (PE)";

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// MapSymbol.
struct MapSymbol {
  std::u16string name;
  std::int64_t address = 0;
};

/// line.split("\\s+", 4) of a trimmed line: three splits at most, the rest the fourth part.
std::vector<std::u16string> split4(std::u16string_view s) {
  const auto space = [](char16_t c) { return c == u' ' || c == u'\t' || c == u'\n' || c == 0x0B || c == u'\f' || c == u'\r'; };
  std::vector<std::u16string> parts;
  std::size_t i = 0;
  while (parts.size() < 3) {
    std::size_t j = i;
    while (j < s.size() && !space(s[j])) ++j;
    if (j >= s.size()) break;
    parts.emplace_back(s.substr(i, j - i));
    while (j < s.size() && space(s[j])) ++j;
    i = j;
  }
  parts.emplace_back(s.substr(i));
  return parts;
}

/// MapLoader.parseMapFile: the sections' symbols, and with `log`, why a line isn't one.
std::vector<MapSymbol> parse_map(const ByteProvider& provider, MessageLog* log) {
  std::vector<MapSymbol> out;
  const std::vector<std::u16string> lines = detail::java_lines(detail::java_chars(provider.bytes()));
  std::size_t at = 0;
  int number = 0;
  // parseMapFileSection: to the first blank line after a symbol.
  const auto section = [&] {
    bool added = false;
    while (at < lines.size()) {
      const std::u16string line = detail::java_trim(lines[at++]);
      ++number;
      if (line.starts_with(u';')) continue;
      if (line.empty()) {
        if (added) break;
        continue;
      }
      const std::vector<std::u16string> parts = split4(line);
      if (parts.size() < 3) {
        if (log != nullptr) log->append("Line " + std::to_string(number) + " has less than 3 fields (" + std::to_string(parts.size()) + ")");
        continue;
      }
      const auto address = detail::java_parse(parts[2], 16, true);
      if (!address) {
        if (log != nullptr) log->append("Line " + std::to_string(number) + " address '" + detail::utf8(parts[2]) + "' could not be converted to a number");
        continue;
      }
      out.push_back({parts[1], *address});
      added = true;
    }
  };
  while (at < lines.size()) {
    const std::u16string line = detail::java_trim(lines[at++]);
    ++number;
    if (line.starts_with(u';')) continue;
    if (line.find(u"Publics by Value") != std::u16string::npos || line.starts_with(u"Static symbols")) section();
  }
  return out;
}

class MapLoader final : public Loader {
 public:
  std::string_view name() const override { return kMapName; }
  Tier tier() const override { return Tier::GenericTarget; }  // AbstractProgramWrapperLoader's
  int tier_priority() const override { return 50; }
  bool supports_load_into() const override { return true; }
  bool adds_only() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    std::vector<LoadSpec> specs;
    std::string lower(provider.name());
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (!lower.ends_with(".map") || parse_map(provider, nullptr).empty()) return specs;
    for (const lang::OpinionResult& r : environment.opinions.query(name(), "0", "")) {
      if (environment.languages.find(r.language) == nullptr) continue;
      specs.push_back(LoadSpec{std::string(name()), 0, r.language, r.compiler_spec, r.preferred, true});
    }
    if (specs.empty()) specs.push_back(LoadSpec{std::string(name()), 0, "", "", false, true});
    return specs;
  }

  /// A new program is the loader's own format, never a PE.
  Result<void> load(const LoadRequest&, ProgramFactory&) const override {
    return fail(Errc::Unsupported, "Program must be a " + std::string(kPeName));
  }

  Result<void> load_into(const LoadRequest& request, ProgramSink& sink) const override {
    const ExistingProgram& program = *request.into;
    // AbstractProgramWrapperLoader.loadProgramInto: the spec's language must be the program's.
    if (request.spec.language != program.language || request.spec.compiler_spec != program.compiler_spec) {
      const std::string message = request.provider.location() + " does not have the same language/compiler spec as program " + program.name;
      request.log.append(message);
      return fail(Errc::InvalidArgument, message);
    }
    if (program.executable_format != kPeName) return fail(Errc::Unsupported, "Program must be a " + std::string(kPeName));
    const program::AddressSpace& space = request.language.default_space();
    int added = 0;
    for (const MapSymbol& symbol : parse_map(request.provider, &request.log)) {
      // space.getAddress: AbstractAddressSpace.makeValidOffset, whose AddressOutOfBoundsException
      // nothing catches.
      std::uint64_t offset = static_cast<std::uint64_t>(symbol.address);
      if (space.bits < 64) {
        const std::uint64_t most = space.max_offset();
        if (symbol.address < 0 && symbol.address >= -static_cast<std::int64_t>(most) - 1) {
          offset = static_cast<std::uint64_t>(symbol.address) + most + 1;  // recovered from a sign extension
        } else if (symbol.address < 0 || static_cast<std::uint64_t>(symbol.address) > most) {
          return fail(Errc::InvalidArgument, "Offset must be between 0x0 and 0x" + hex(most) + ", got 0x" + hex(static_cast<std::uint64_t>(symbol.address)) + " instead!");
        }
      }
      const std::string at = space.name + ":" + hex(offset);
      const std::string name = detail::utf8(symbol.name);
      // createLabel(..., IMPORTED).setPrimary(), whose result goes unread.
      if (auto made = sink.apply(detail::item("create_label", {{"address", Value::text(at)}, {"name", Value::text(name)}})); !made) {
        request.log.append("Error creating symbol '" + name + "': " + made.error().message);
        continue;
      }
      (void)sink.apply(detail::item("set_primary", {{"address", Value::text(at)}, {"name", Value::text(name)}}));
      ++added;
    }
    request.log.append("Added " + std::to_string(added) + " symbols.");
    return {};
  }
};

}  // namespace

const Loader& detail::map_loader() {
  static const MapLoader loader;
  return loader;
}

}  // namespace geryon::loaders
