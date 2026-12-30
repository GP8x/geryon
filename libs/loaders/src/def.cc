// The Module Definition (DEF) loader, ported from Ghidra's DefLoader and DefExportLine:
// a .def file's EXPORTS lines, whose ordinals name the PE's Ordinal_N symbols, become labels at
// them. Only Add to Program can use it: a new program isn't a PE, so its load fails as Java's does.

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

constexpr std::string_view kDefName = "Module Definition (DEF)";
constexpr std::string_view kPeName = "Portable Executable (PE)";

std::string at_text(const AddressValue& a) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(a.offset));
  return a.space + ":" + buf;
}

/// DefExportLine: a line of the EXPORTS section, of which the loader uses the name and ordinal.
struct ExportLine {
  std::u16string name;
  std::optional<std::int32_t> ordinal;
};

/// DefExportLine.parseInt: Integer.parseInt, its NumberFormatException an IOException's cause.
std::int32_t parse_int(std::u16string_view text) {
  const auto v = detail::java_parse(text, 10, false);
  if (!v) throw IoError("java.lang.NumberFormatException: " + detail::java_number_format_message(text, 10));
  return static_cast<std::int32_t>(*v);
}

/// new DefExportLine(line): an IoError where Java throws.
ExportLine export_line(std::u16string_view line) {
  const std::vector<std::u16string> tokens = detail::java_tokens(line);
  if (tokens.empty()) throw IoError("Line is empty");
  ExportLine e;
  bool named = false;
  for (std::size_t i = 0; i < tokens.size(); ++i) {
    const std::u16string& token = tokens[i];
    if (!named) {
      // token.split("=", 2): the name, then the internal name or another module's export, which
      // are parsed (an ordinal must read as one) but go unused.
      named = true;
      const std::size_t eq = token.find(u'=');
      e.name = token.substr(0, eq);
      if (eq != std::u16string::npos) {
        const std::u16string rest = token.substr(eq + 1);
        const std::size_t dot = rest.find(u'.');
        if (dot != std::u16string::npos && rest.substr(dot + 1).starts_with(u'#')) (void)parse_int(std::u16string_view(rest).substr(dot + 2));
      }
    } else if (!e.ordinal && token.starts_with(u'@')) {
      if (token != u"@") {
        e.ordinal = parse_int(std::u16string_view(token).substr(1));
      } else if (i + 1 < tokens.size()) {
        e.ordinal = parse_int(tokens[++i]);
      }
    } else if (token != u"NONAME" && token != u"PRIVATE" && token != u"DATA") {
      throw IoError("Invalid type: " + detail::utf8(token));
    }
  }
  return e;
}

/// DefLoader.parseExports: what follows EXPORTS, but comments, blank lines and LIBRARY lines.
std::vector<ExportLine> parse_exports(const ByteProvider& provider) {
  std::vector<ExportLine> out;
  bool exports = false;
  for (const std::u16string& line : detail::java_lines(detail::java_chars(provider.bytes()))) {
    if (line.starts_with(u';') || line.empty()) continue;
    if (line.starts_with(u"LIBRARY")) continue;  // "why skip libraries? Who knows?"
    if (line.starts_with(u"EXPORTS")) {
      exports = true;
    } else if (exports) {
      out.push_back(export_line(line));
    }
  }
  return out;
}

class DefLoader final : public Loader {
 public:
  std::string_view name() const override { return kDefName; }
  Tier tier() const override { return Tier::GenericTarget; }  // AbstractProgramWrapperLoader's
  int tier_priority() const override { return 50; }
  bool supports_load_into() const override { return true; }
  bool adds_only() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    std::vector<LoadSpec> specs;
    std::string lower(provider.name());
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (!lower.ends_with(".def") || parse_exports(provider).empty()) return specs;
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
    std::vector<ExportLine> exports;
    try {
      exports = parse_exports(request.provider);
    } catch (const IoError& e) {
      return fail(Errc::Parse, e.what());
    }
    for (const ExportLine& def : exports) {
      if (!def.ordinal) continue;
      // SymbolUtilities.getLabelOrFunctionSymbol: the one global label or function so named.
      const std::string ordinal = "Ordinal_" + std::to_string(*def.ordinal);
      const auto found = sink.global_symbols_named(ordinal);
      if (found.size() > 1) request.log.append("DefLoader", "Multiple " + ordinal + " symbols found!");
      if (found.size() != 1) continue;
      const std::string at = at_text(found.front().at);
      const std::string name = detail::utf8(def.name);
      // createLabel(..., IMPORTED).setPrimary(); its InvalidInputException's message is logged.
      if (auto made = sink.apply(detail::item("create_label", {{"address", Value::text(at)}, {"name", Value::text(name)}})); !made) {
        request.log.append(made.error().message);
        continue;
      }
      (void)sink.apply(detail::item("set_primary", {{"address", Value::text(at)}, {"name", Value::text(name)}}));  // setPrimary's result goes unread
    }
    return {};
  }
};

}  // namespace

const Loader& detail::def_loader() {
  static const DefLoader loader;
  return loader;
}

}  // namespace geryon::loaders
