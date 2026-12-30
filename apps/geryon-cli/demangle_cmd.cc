#include "demangle_cmd.hh"

#include <cstdio>
#include <fstream>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include "geryon/demangle/gnu.hh"
#include "geryon/demangle/microsoft.hh"
#include "geryon/demangle/rust.hh"
#include "geryon/ghidra_env/ghidra_env.hh"

namespace geryon::cli {

namespace {

std::string_view class_name(demangle::Kind kind) {
  using demangle::Kind;
  switch (kind) {
    case Kind::Function: return "DemangledFunction";
    case Kind::Lambda: return "DemangledLambda";
    case Kind::Variable: return "DemangledVariable";
    case Kind::AddressTable: return "DemangledAddressTable";
    case Kind::String: return "DemangledString";
    case Kind::Label: return "DemangledLabel";
    case Kind::Thunk: return "DemangledThunk";
    case Kind::Unknown: return "DemangledUnknown";
    default: return "?";
  }
}

nlohmann::json described(const std::string& name, const demangle::NodePtr& d) {
  nlohmann::ordered_json r;
  r["m"] = name;
  if (d == nullptr) return r;
  r["k"] = class_name(d->kind);
  r["name"] = d->name();
  r["ns"] = d->ns == nullptr ? nullptr : nlohmann::ordered_json(d->ns->namespace_string());
  r["nsname"] = d->namespace_name();
  r["orig"] = d->original.value_or("");
  r["raw"] = d->raw_demangled;
  r["sig"] = d->signature();
  r["const"] = d->is_const;
  if (d->is_function()) {
    r["ret"] = d->return_type == nullptr ? nullptr : nlohmann::ordered_json(d->return_type->signature());
    std::vector<std::string> params;
    for (const demangle::NodePtr& p : d->parameters) params.push_back(p->signature());
    r["params"] = params;
  }
  if (d->kind == demangle::Kind::String) r["text"] = d->text;
  if (d->kind == demangle::Kind::Variable && d->datatype != nullptr) r["type"] = d->datatype->signature();
  return r;
}

/// A Java String as OracleDemangle prints the Rust demanglers' text: printable ASCII as it is,
/// every other UTF-16 unit (and the backslash) as \uXXXX, so a lone surrogate shows.
std::string escaped(std::u16string_view s) {
  std::string out;
  for (const char16_t c : s) {
    if (c >= 0x20 && c < 0x7f && c != u'\\') {
      out += static_cast<char>(c);
    } else {
      char buffer[8];
      std::snprintf(buffer, sizeof buffer, "\\u%04x", static_cast<unsigned>(c));
      out += buffer;
    }
  }
  return out;
}

/// The Rust demangler, as OracleDemangle's rust mode describes each name: the legacy and v0
/// demanglers' own text (or the message of what they throw), then RustDemangler.demangle's object.
int run_rust(const DemangleArgs& args, const std::vector<std::string>& names) {
  const std::optional<demangle::RustFormat> format = demangle::rust_format(args.rust_format);
  if (!format) {
    std::fputs("error: --rust takes AUTO, LEGACY or V0\n", stderr);
    return 2;
  }
  demangle::RustOptions options;
  options.format = *format;
  options.only_known_patterns = !args.rust_all;
  for (const std::string& name : names) {
    demangle::NodePtr object;
    std::optional<std::string> failure;
    try {
      object = demangle::demangle_rust(name, options);
    } catch (const demangle::ParseError& e) {
      failure = e.what();
    }
    if (!args.json) {
      std::puts((object != nullptr ? object->signature() : name).c_str());
      continue;
    }
    nlohmann::json line = described(name, object);
    if (object != nullptr) line["cc"] = object->convention ? nlohmann::json(*object->convention) : nlohmann::json(nullptr);
    if (failure) line["e"] = *failure;
    const auto raw = [&](const std::string& key, const auto& demangler) {
      try {
        const std::optional<std::u16string> text = demangler();
        line[key] = text ? nlohmann::json(escaped(*text)) : nlohmann::json(nullptr);
      } catch (const demangle::ParseError& e) {
        line[key + "_x"] = e.what();
      }
    };
    raw("legacy", [&] { return demangle::rust_legacy(name); });
    raw("v0", [&] { return demangle::rust_v0(name, false); });
    raw("v0alt", [&] { return demangle::rust_v0(name, true); });
    std::puts(line.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str());
  }
  return 0;
}

}  // namespace

int run_demangle(const settings::Store& store, const DemangleArgs& args) {
  std::vector<std::string> names = args.names;
  if (!args.file.empty()) {
    std::ifstream in(args.file);
    for (std::string line; std::getline(in, line);) names.push_back(line);
  }
  if (!args.rust_format.empty()) return run_rust(args, names);
  if (args.microsoft_bits != 0) {
    demangle::MicrosoftOptions options;
    options.architecture_size = args.microsoft_bits;
    options.interpret_as_function = args.as_function;
    for (const std::string& name : names) {
      demangle::NodePtr object;
      bool failed = false;
      try {
        object = demangle::parse_microsoft(name, options);
      } catch (const demangle::ParseError&) {
        failed = true;
      }
      if (args.json) {
        nlohmann::json line = described(name, object);
        if (failed) line["e"] = true;
        std::puts(line.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str());
      } else {
        std::puts((object != nullptr ? object->plate_comment() : name).c_str());
      }
    }
    return 0;
  }
  const auto found = ghidra_env::discover(store);
  if (!found.selected) {
    std::fputs("error: no Ghidra install, whose demangler this runs\n", stderr);
    return 1;
  }
  const std::filesystem::path install = found.selected->root;
  const demangle::GnuOptions options;
  const demangle::Replacements replacements = demangle::load_replacements(install);
  std::vector<std::string> requests;
  for (const std::string& name : names) requests.push_back(demangle::gnu_request(name, options));
  demangle::GnuProcess process(install, options);
  auto answers = process.demangle(requests);
  if (!answers) {
    std::fprintf(stderr, "error: %s\n", answers.error().to_string().c_str());
    return 1;
  }
  for (std::size_t i = 0; i < names.size(); ++i) {
    demangle::NodePtr object;
    bool failed = false;
    try {
      if (!requests[i].empty() && (*answers)[i]) object = demangle::finish_gnu(names[i], *(*answers)[i], options, replacements);
    } catch (const demangle::ParseError&) {
      failed = true;
    }
    if (args.json) {
      nlohmann::json line = described(names[i], object);
      if (failed) line["e"] = true;
      std::puts(line.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str());
    } else {
      std::puts((object != nullptr ? object->plate_comment() : names[i]).c_str());
    }
  }
  return 0;
}

}  // namespace geryon::cli
