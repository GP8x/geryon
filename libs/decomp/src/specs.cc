#include "geryon/decomp/specs.hh"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <map>
#include <ranges>
#include <sstream>
#include <vector>

#include "geryon/lang/language.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"

namespace geryon::decomp {

namespace {

Result<std::string> read_file(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return fail(Errc::Io, "can't read " + path.string());
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

std::string escape(std::string_view text) {
  std::string out;
  for (const char c : text) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      default: out += c;
    }
  }
  return out;
}

const char* yes_no(bool v) { return v ? "true" : "false"; }

/// SleighLanguage.encodeTranslator.
std::string translator(const program::Program& program, const lang::SleighDisassembler& sleigh) {
  const program::AddressFactory& factory = program.addresses();
  const bool big = program.big_endian();
  std::ostringstream out;
  char hex[32];
  std::snprintf(hex, sizeof hex, "0x%llx", static_cast<unsigned long long>(sleigh.unique_base()));
  out << "<sleigh bigendian=\"" << yes_no(big) << "\" uniqbase=\"" << hex << "\">";
  out << "<spaces defaultspace=\"" << escape(factory.default_space()->name) << "\">";
  for (const auto& s : factory.spaces()) {
    if (s->is_overlay()) {
      out << "<space_overlay name=\"" << escape(s->name) << "\" index=\"" << s->unique << "\" base=\"" << escape(s->overlay_base->name) << "\"/>";
      continue;
    }
    const char* tag = nullptr;
    int delay = 0;
    switch (s->type) {
      case program::SpaceType::Ram:
        tag = "space";
        delay = 1;
        break;
      case program::SpaceType::Register: tag = "space"; break;
      case program::SpaceType::Unique: tag = "space_unique"; break;
      case program::SpaceType::Other: tag = "space_other"; break;
      default: continue;
    }
    int bits = s->segmented ? 32 : std::min(s->bits, 64);
    out << '<' << tag << " name=\"" << escape(s->name) << "\" index=\"" << s->unique << "\" size=\"" << (bits + 7) / 8 << '"';
    if (s->word_size > 1) {
      std::snprintf(hex, sizeof hex, "0x%x", s->word_size);
      out << " wordsize=\"" << hex << '"';
    }
    out << " bigendian=\"" << yes_no(big) << "\" delay=\"" << delay << "\" physical=\"true\"/>";
  }
  out << "</spaces>";
  for (const auto& [name, size] : program.language().truncated_spaces) {
    out << "<truncate_space space=\"" << escape(name) << "\" size=\"" << size << "\"/>";
  }
  out << "</sleigh>";
  return out.str();
}

/// PcodeDataTypeManager.generateCoreTypes and encodeCoreTypes.
std::string core_types(const compat::Profile& profile, const compat::DataOrganization& org, bool java) {
  std::ostringstream out;
  out << "<coretypes>";
  const auto type = [&](std::string_view name, int size, std::string_view meta, bool is_char, bool utf, std::optional<std::uint64_t> id = std::nullopt) {
    out << "<type name=\"" << (java ? java_type_name(name) : name) << "\" size=\"" << size << "\" metatype=\"" << meta << '"';
    if (is_char) out << " char=\"true\"";
    if (utf) out << " utf=\"true\"";
    char hex[32];
    std::snprintf(hex, sizeof hex, "0x%llx", static_cast<unsigned long long>(id.value_or(core_type_id(profile, name))));
    out << " id=\"" << hex << "\"/>";
  };
  type("void", 1, "void", false, false);
  for (int size = 1; size <= 8; ++size) type("undefined" + std::to_string(size), size, "unknown", false, false);
  // AbstractIntegerDataType.getSignedDataTypes and its unsigned twin: the C names at the
  // sizes the data organization gives them, and Ghidra's own at the others.
  const auto name_for = [&](int size, bool is_signed) -> std::string {
    if (size == org.int_size) return is_signed ? "int" : "uint";
    if (size == org.short_size) return is_signed ? "short" : "ushort";
    if (size == org.long_size) return is_signed ? "long" : "ulong";
    if (size == org.long_long_size) return is_signed ? "longlong" : "ulonglong";
    switch (size) {
      case 1: return is_signed ? "sbyte" : "byte";
      case 2: return is_signed ? "sword" : "word";
      case 4: return is_signed ? "sdword" : "dword";
      case 8: return is_signed ? "sqword" : "qword";
      default: return (is_signed ? "int" : "uint") + std::to_string(size);
    }
  };
  for (const bool is_signed : {true, false}) {
    for (int size = 1; size <= 8; ++size) type(name_for(size, is_signed), size, is_signed ? "int" : "uint", false, false);
    type(is_signed ? "int16" : "uint16", 16, is_signed ? "int" : "uint", false, false);
  }
  // AbstractFloatDataType.getFloatDataTypes.
  std::map<int, std::string> floats = {{2, "float2"}, {4, "float4"}, {8, "float8"}, {10, "float10"}, {16, "float16"}};
  for (const auto& [size, name] : {std::pair{org.long_double_size, "longdouble"}, std::pair{org.double_size, "double"}, std::pair{org.float_size, "float"}}) {
    floats[size] = name;
  }
  for (const auto& [size, name] : floats) type(name, size, "float", false, false);
  type("code", 1, "code", false, false, std::uint64_t{0xE000000000000001ULL});  // lint:allow(ghidra-constant): CODE_DECOMPILER_ID, not a version
  type("char", org.char_size, org.signed_char ? "int" : "uint", org.char_size == 1, org.char_size != 1);
  type("wchar_t", org.wchar_size, "int", false, true);
  if (org.wchar_size != 2) type("wchar16", 2, "int", false, true);
  if (org.wchar_size != 4) type("wchar32", 4, "int", false, true);
  type("bool", 1, "bool", false, false);
  out << "</coretypes>";
  return out.str();
}

}  // namespace

namespace {

void write_escaped(std::string& out, std::string_view text) {
  for (const char c : text) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&apos;"; break;
      default: out += c;
    }
  }
}

void write_xml(std::string& out, const lang::XmlNode& node) {
  out += '<' + node.name;
  for (const auto& [key, value] : node.attributes) {
    out += ' ' + key + "=\"";
    write_escaped(out, value);
    out += '"';
  }
  out += '>';
  write_escaped(out, node.text);
  for (const lang::XmlNode& child : node.children) write_xml(out, child);
  out += "</" + node.name + '>';
}

/// DataOrganizationImpl.encode leaves out what's as its defaults, which isn't the decompiler's:
/// it takes a long left unsaid for 8 bytes, and prints constants by that.
void drop_defaults(lang::XmlNode& organization) {
  static const std::map<std::string, int, std::less<>> kDefaults = {
      {"absolute_max_alignment", 0}, {"machine_alignment", 8}, {"default_alignment", 1}, {"default_pointer_alignment", 4},
      {"pointer_shift", 0}, {"char_size", 1}, {"wchar_size", 2}, {"short_size", 2}, {"integer_size", 4}, {"long_size", 4},
      {"long_long_size", 8}, {"float_size", 4}, {"double_size", 8}, {"long_double_size", 8}, {"zero_length_boundary", 0}};
  const auto value = [](const lang::XmlNode& n) {
    const std::string* text = n.attr("value");
    return text != nullptr ? *text : std::string();
  };
  const auto is_true = [&](const lang::XmlNode& n, std::string_view key) {
    const std::string* text = n.attr(key);
    return text != nullptr && !text->empty() && std::string_view("tTyY1").find(text->front()) != std::string_view::npos;
  };
  std::erase_if(organization.children, [&](lang::XmlNode& n) {
    if (n.name == "char_type") return is_true(n, "signed");
    if (n.name == "bitfield_packing") {
      drop_defaults(n);
      return n.children.empty();
    }
    if (n.name == "use_MS_convention") return !is_true(n, "value");
    if (n.name == "type_alignment_enabled") return is_true(n, "value");
    auto it = kDefaults.find(n.name);
    return it != kDefaults.end() && std::strtol(value(n).c_str(), nullptr, 0) == it->second;
  });
}

/// BasicCompilerSpec.encode, as far as the difference shows: its data organization.
std::string encoded_compiler_spec(lang::XmlNode spec, const compat::DataOrganization& organization, std::vector<lang::XmlNode> extensions) {
  // BasicCompilerSpec.encode: injections ahead of the prototypes, new prototypes after them.
  for (lang::XmlNode& extension : extensions) {
    const bool prototype = extension.name == "prototype" || extension.name == "resolveprototype";
    const auto is_model = [](const lang::XmlNode& n) { return n.name == "default_proto" || n.name == "prototype" || n.name == "resolveprototype" || n.name == "modelalias"; };
    if (prototype) {
      const std::string* name = extension.attr("name");
      const bool known = name != nullptr && std::ranges::any_of(spec.children, [&](const lang::XmlNode& n) {
        const lang::XmlNode& model = n.name == "default_proto" && !n.children.empty() ? n.children.front() : n;
        return is_model(n) && model.attr("name") != nullptr && *model.attr("name") == *name;
      });
      if (known) continue;
      auto last = std::ranges::find_if(spec.children | std::views::reverse, is_model);
      spec.children.insert(last.base(), std::move(extension));
    } else {
      spec.children.insert(std::ranges::find_if(spec.children, is_model), std::move(extension));
    }
  }
  auto found = std::ranges::find_if(spec.children, [](const lang::XmlNode& n) { return n.name == "data_organization"; });
  if (found == spec.children.end()) found = spec.children.insert(spec.children.begin(), lang::XmlNode{.name = "data_organization", .attributes = {}, .children = {}, .text = {}});
  drop_defaults(*found);
  if (std::ranges::none_of(found->children, [](const lang::XmlNode& n) { return n.name == "pointer_size"; })) {
    found->children.insert(found->children.begin(), lang::XmlNode{.name = "pointer_size", .attributes = {{"value", std::to_string(organization.pointer_size)}}, .children = {}, .text = {}});
  }
  std::string out;
  write_xml(out, spec);
  return out;
}

}  // namespace

std::optional<int> built_in_length(const compat::DataOrganization& org, std::string_view name) {
  if (name.starts_with("u") && !name.starts_with("undefined")) name.remove_prefix(1);
  if (name == "intptr_t") return 4;  // the default organization's pointer, and never a core type
  const bool is_short = name == "short", is_long = name == "long", is_long_long = name == "longlong";
  if (is_short && org.short_size == org.int_size) return 2;
  if (is_long && (org.long_size == org.int_size || org.long_size == org.short_size)) return 4;
  if (is_long_long && (org.long_long_size == org.int_size || org.long_long_size == org.short_size || org.long_long_size == org.long_size)) return 8;
  if (name == "double" && org.double_size == org.float_size) return 8;
  if (name == "longdouble" && (org.long_double_size == org.double_size || org.long_double_size == org.float_size)) return 8;
  return std::nullopt;
}

bool java_output(const program::Program& program) {
  const auto language = program.option("Decompiler", "Output Language");
  return language && (language->find("JAVA") != std::string::npos || language->find("java") != std::string::npos);
}

std::string_view java_type_name(std::string_view name) {
  if (name == "bool") return "boolean";
  if (name == "sbyte") return "byte";
  if (name == "byte") return "ubyte";
  return name;
}

std::uint64_t core_type_id(const compat::Profile& profile, std::string_view name) {
  // PcodeDataTypeManager's BUILTIN_ID_HEADER, over its id, or a hash of a name it doesn't have.
  constexpr std::uint64_t kHeader = 0xC000000000000000ULL;
  if (auto id = compat::Profile::lookup(profile.builtin_type_ids, name)) return kHeader | static_cast<std::uint64_t>(*id);
  std::uint64_t hash = 0xcbf29ce484222325ULL;
  for (const char c : name) hash = (hash ^ static_cast<std::uint8_t>(c)) * 0x100000001b3ULL;
  return (hash & 0x3fffffffffffffffULL) | kHeader;
}

Result<Specs> program_specs(const program::Program& program, const program::DataTypeManager& types, const lang::SleighDisassembler& sleigh) {
  Specs out;
  const lang::LanguageDescription& language = program.language();
  auto pspec = read_file(language.processor_spec);
  if (!pspec) return std::unexpected(pspec.error());
  out.pspec = std::move(*pspec);
  const auto spec = std::ranges::find_if(language.compiler_specs, [&](const lang::CompilerSpecRef& c) { return c.id == program.compiler_spec_id(); });
  if (spec == language.compiler_specs.end()) return fail(Errc::NotFound, "no compiler spec " + program.compiler_spec_id());
  auto cspec = lang::read_xml(spec->spec_file);
  if (!cspec) return std::unexpected(cspec.error());
  out.cspec = encoded_compiler_spec(std::move(*cspec), types.organization(), program.compiler_spec_extensions());
  out.tspec = translator(program, sleigh);
  out.core_types = core_types(program.profile(), types.organization(), java_output(program));
  return out;
}

}  // namespace geryon::decomp
