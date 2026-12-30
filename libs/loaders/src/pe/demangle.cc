#include "pe/demangle.hh"

#include <algorithm>
#include <cctype>
#include <utility>
#include <vector>

#include "geryon/demangle/microsoft.hh"

namespace geryon::loaders::pe {

SymbolDemangler::SymbolDemangler(std::filesystem::path install, std::string_view compiler_spec, int space_bits)
    : install_(std::move(install)), space_bits_(space_bits) {
  // GnuDemangler.canDemangle: a PE is neither ELF nor Mach-O, and has no compiler yet (PeLoader
  // sets it after the symbols), so its compiler spec decides.
  std::string id(compiler_spec);
  std::ranges::transform(id, id.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  gnu_applies_ = id.find("windows") == std::string::npos;
  // DemanglerUtil asks for each demangler's default options: GnuDemanglerOptions(), whose
  // demangleOnlyKnownPatterns is DemanglerOptions' true.
  gnu_options_.only_known_patterns = true;
}

std::string SymbolDemangler::plate(const std::string& name, bool function_exists) {
  std::string text;
  const auto add = [&](const demangle::NodePtr& d) {
    if (d == nullptr) return;
    if (!text.empty()) text += '\t';
    text += d->signature(true);
  };
  // A ParseError is one of Java's unchecked exceptions, which DemanglerUtil doesn't catch:
  // demangle's catch drops what any demangler made. (Java's StackOverflowError and
  // OutOfMemoryError would end the import instead; their bounds are the JVM's.)
  try {
    if (gnu_applies_) add(gnu(name));
    demangle::MicrosoftOptions ms;  // MicrosoftDemanglerOptions(): FUNCTION_IF_EXISTS
    ms.architecture_size = space_bits_;
    ms.interpret_as_function = function_exists;
    add(demangle::parse_microsoft(name, ms));
  } catch (const demangle::ParseError&) {
    return {};
  }
  return text;
}

demangle::NodePtr SymbolDemangler::gnu(const std::string& name) {
  const std::string request = demangle::gnu_request(name, gnu_options_);
  if (request.empty()) return nullptr;  // skip
  if (!process_) {
    process_ = std::make_unique<demangle::GnuProcess>(install_, gnu_options_);
    replacements_ = demangle::load_replacements(install_);
  }
  // The process not starting (an IOException) or not answering in time is a DemangledException,
  // which DemanglerUtil ignores.
  auto answers = process_->demangle(std::vector<std::string>{request});
  if (!answers || answers->empty() || !answers->front()) return nullptr;
  return demangle::finish_gnu(name, std::move(*answers->front()), gnu_options_, replacements_);
}

}  // namespace geryon::loaders::pe
