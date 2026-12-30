// SourceLanguageAnalyzer of Ghidra 12.2 (Source Language Support): the program's source languages
// found again and kept, and each language module's specification extensions (its
// data/extensions.json rules) added to the program, as SourceLanguageService and SpecExtension do.

#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>

#include <nlohmann/json.hpp>

#include "analyzers.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/source_languages.hh"

namespace geryon::analysis {

namespace {

constexpr std::string_view kName = "Source Language Support";
constexpr std::string_view kSpecExtensions = "Specification Extensions";  // SpecExtension.SPEC_EXTENSION
constexpr int kFormatVersion = 1;                                       // SpecExtension.FORMAT_VERSION

/// The module whose data holds a language's extensions.
std::string_view module_of(std::string_view id) {
  if (id == "Rust") return "Rust";
  if (id == "Swift") return "Swift";
  if (id == "Objective-C") return "Objective-C";
  return {};
}

/// SpecExtensionRule.
struct Rule {
  std::string processor, endian, size, variant;
  std::vector<std::string> formats;
  std::string contents;
};

/// SpecExtensionUtils.readSpecExtensionJsonConfig: each entry's directory, a rule per file in it.
std::vector<Rule> read_rules(const std::filesystem::path& json_file) {
  std::vector<Rule> out;
  std::ifstream in(json_file);
  if (!in) return out;
  nlohmann::json entries = nlohmann::json::parse(in, nullptr, false);
  if (!entries.is_array()) return out;
  const auto text = [](const nlohmann::json& e, const char* key) { return e.contains(key) && e[key].is_string() ? e[key].get<std::string>() : std::string(); };
  for (const nlohmann::json& e : entries) {
    if (!e.is_object()) continue;
    Rule base{text(e, "processor"), text(e, "endian"), text(e, "size"), text(e, "variant"), {}, {}};
    if (e.contains("formats") && e["formats"].is_array()) {
      for (const nlohmann::json& f : e["formats"]) {
        if (f.is_string()) base.formats.push_back(f.get<std::string>());
      }
    }
    std::error_code ec;
    for (const auto& file : std::filesystem::directory_iterator(json_file.parent_path() / text(e, "directory"), ec)) {
      std::ifstream xml(file.path(), std::ios::binary);
      std::ostringstream contents;
      contents << xml.rdbuf();
      Rule rule = base;
      rule.contents = contents.str();
      out.push_back(std::move(rule));
    }
  }
  return out;
}

/// SpecExtension.DocInfo's option name: the root tag, then the name it gives ("prototype_name").
std::optional<std::string> option_name(const std::string& document) {
  // getExtensionType: the document's first element.
  std::size_t at = 0;
  while ((at = document.find('<', at)) != std::string::npos && (document.compare(at, 2, "<?") == 0 || document.compare(at, 4, "<!--") == 0)) ++at;
  if (at == std::string::npos) return std::nullopt;
  std::size_t end = document.find_first_of(" \t\r\n/>", at + 1);
  const std::string tag = document.substr(at + 1, end - at - 1);
  std::string attribute;
  if (tag == "prototype" || tag == "resolveprototype" || tag == "callfixup") {
    attribute = "name=\"";
  } else if (tag == "callotherfixup") {
    attribute = "targetop=\"";
  } else {
    return std::nullopt;
  }
  const std::size_t from = document.find(attribute);
  if (from == std::string::npos) return std::nullopt;
  const std::size_t start = from + attribute.size(), stop = document.find('"', start);
  if (stop == std::string::npos) return std::nullopt;
  return tag + "_" + document.substr(start, stop - start);
}

class SourceLanguageSupport final : public Analyzer {
 public:
  SourceLanguageSupport() : Analyzer(std::string(kName), "Adds/updates source language-specific support to the program", AnalyzerType::Byte) {
    set_default_enabled(true);
    set_priority(priority::kFormat - 5);  // FORMAT_ANALYSIS.before() five times
    set_one_time();
    add_option({"Add specification extensions", true, "Add any source language-specific specification extensions to the program."});
  }

  void analysis_ended(Manager&) override { started_ = false; }

  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet&) override {
    if (std::exchange(started_, true)) return true;
    const program::Program& p = manager.program();
    // getSourceLanguageIDs: what the import or a run before kept.
    std::set<std::string> current;
    if (const auto kept = p.option("Program Information", "Source Languages")) {
      std::string id;
      for (std::size_t i = 0; i <= kept->size(); ++i) {
        if (i == kept->size() || (*kept)[i] == ',') {
          if (!id.empty()) current.insert(id);
          id.clear();
        } else if ((*kept)[i] != ' ') {
          id += (*kept)[i];
        }
      }
    }
    const std::set<std::string> found = program::find_source_languages(p);
    std::string joined;
    for (const std::string& id : found) joined += (joined.empty() ? "" : ", ") + id;
    const auto string_type = compat::Profile::lookup(p.profile().option_types, "STRING_TYPE");
    const auto int_type = compat::Profile::lookup(p.profile().option_types, "INT_TYPE");
    if (!string_type || !int_type) return fail(Errc::Unsupported, "the profile has no option types");
    if (auto r = manager.step(std::string(kName), [&]() -> Result<void> { return manager.editor().set_option("Program Information", "Source Languages", *string_type, joined); }); !r) {
      return std::unexpected(r.error());
    }
    if (std::ranges::any_of(found, [&](const std::string& id) { return !current.contains(id); })) {
      manager.log(name(), std::string(kName) + "> New source languages were found.\nNew analyzers may be available if the program is reopened and Auto Analysis is run again.");
    }
    if (!option_bool("Add specification extensions")) return true;
    // addSpecExtensions: each found language's rules that fit the program's language and format.
    const lang::LanguageDescription& language = p.language();
    const std::string format = p.option("Program Information", "Executable Format").value_or("");
    for (const std::string& id : found) {
      const std::string_view module = module_of(id);
      if (module.empty()) continue;
      for (const Rule& rule : read_rules(manager.install() / "Ghidra" / "Features" / std::string(module) / "data" / "extensions.json")) {
        if (rule.processor != language.processor) continue;
        if (!rule.endian.empty() && rule.endian != language.endian) continue;
        if (!rule.size.empty() && rule.size != std::to_string(language.size)) continue;
        if (!rule.variant.empty() && rule.variant != language.variant) continue;
        if (!rule.formats.empty() && std::ranges::find(rule.formats, format) == rule.formats.end()) continue;
        const std::optional<std::string> option = option_name(rule.contents);
        if (!option) {
          manager.log(name(), "Failed to process spec extension: Unsupported extension type");
          continue;
        }
        if (manager.program().option(kSpecExtensions, *option)) continue;  // getCompilerSpecExtension: there already
        // addReplaceCompilerSpecExtension: the document, the version counter moved on, the format.
        auto r = manager.step(std::string(kName), [&]() -> Result<void> {
          const std::string counter = manager.program().option(kSpecExtensions, "VersionCounter").value_or("0");
          const int version = static_cast<int>((std::stoll(counter.empty() ? "0" : counter) + 1) % 0x40000000);
          if (auto w = manager.editor().set_option(kSpecExtensions, *option, *string_type, rule.contents); !w) return w;
          if (auto w = manager.editor().set_option(kSpecExtensions, "VersionCounter", *int_type, std::to_string(version)); !w) return w;
          return manager.editor().set_option(kSpecExtensions, "FormatVersion", *int_type, std::to_string(kFormatVersion));
        });
        if (!r) return std::unexpected(r.error());
      }
    }
    return true;
  }

 private:
  bool started_ = false;
};

}  // namespace

void add_source_language_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<SourceLanguageSupport>()); }

}  // namespace geryon::analysis
