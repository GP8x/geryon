#include "register_mappings.hh"

#include <cctype>
#include <charconv>
#include <filesystem>

#include "geryon/lang/sleigh.hh"

namespace geryon::analysis::dwarf {

namespace {

constexpr std::string_view kMappingFile = "DWARF.register.mapping.file";

/// DWARFUtil.getLanguageExternalNameValue: none, the one, or an error for several.
Result<std::optional<std::string>> external_name(const program::Program& program) {
  const auto& names = program.language().external_names;
  const auto it = names.find(std::string(kMappingFile));
  if (it == names.end() || it->second.empty()) return std::optional<std::string>{};
  if (it->second.size() > 1) {
    return fail(Errc::Parse, "Multiple external name values for " + std::string(kMappingFile) + " found in language " + program.language().id);
  }
  return std::optional<std::string>(it->second.front());
}

/// XmlUtilities.parseLong then parseBoundedInt: decimal or 0x hex, an optional '-', in bounds.
Result<int> bounded_int(const std::string* text, const char* name, std::int64_t min, std::int64_t max) {
  const auto bad = [&](const std::string& why) { return fail(Errc::Parse, std::string("Attribute '") + name + "' bad value: " + why); };
  if (text == nullptr || text->empty()) return bad("Missing value");
  std::string_view s = *text;
  const bool negative = s.starts_with('-');
  if (negative) s.remove_prefix(1);
  int base = 10;
  if (s.starts_with("0x")) {
    s.remove_prefix(2);
    base = 16;
  }
  std::int64_t v = 0;
  const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v, base);
  if (ec != std::errc() || end != s.data() + s.size()) return bad("For input string: \"" + *text + "\"");
  if (negative) v = -v;
  if (v < min || v > max) return bad("Integer value " + std::to_string(v) + " out of range: [" + std::to_string(min) + ".." + std::to_string(max) + "]");
  return static_cast<int>(v);
}

}  // namespace

const program::Register* RegisterMappings::ghidra(int dwarf) const {
  const auto it = registers.find(dwarf);
  return it != registers.end() ? it->second : nullptr;
}

bool has_register_mappings(const program::Program& program) {
  auto name = external_name(program);
  return name && name->has_value();
}

Result<RegisterMappings> read_register_mappings(const program::Program& program) {
  auto name = external_name(program);
  if (!name) return std::unexpected(name.error());
  const std::string& lang_id = program.language().id;
  if (!*name) return fail(Errc::NotFound, "Missing DWARF register mapping file for language " + lang_id);
  const std::filesystem::path file = program.language().ldefs_file.parent_path() / **name;
  std::error_code ec;
  if (!std::filesystem::exists(file, ec)) return fail(Errc::NotFound, "Missing DWARF register mapping file " + file.string() + " for language " + lang_id);
  auto xml = lang::read_xml(file);
  if (!xml) return fail(Errc::Parse, "Failed to read DWARF register mapping file " + file.string());
  const auto child = [](const lang::XmlNode& n, std::string_view tag) -> const lang::XmlNode* {
    for (const lang::XmlNode& c : n.children) {
      if (c.name == tag) return &c;
    }
    return nullptr;
  };
  const lang::XmlNode* mappings = child(*xml, "register_mappings");
  if (mappings == nullptr) return fail(Errc::Parse, "Missing required DWARF <register_mappings> element");
  RegisterMappings out;
  const program::RegisterModel& regs = program.registers();
  for (const lang::XmlNode& m : mappings->children) {
    if (m.name != "register_mapping") continue;
    auto dwarf_num = bounded_int(m.attr("dwarf"), "dwarf", 0, INT32_MAX);
    if (!dwarf_num) return fail(Errc::Parse, "Failed to parse DWARF register mappings: " + dwarf_num.error().message);
    const std::string* ghidra_name = m.attr("ghidra");
    if (ghidra_name == nullptr || ghidra_name->empty()) return fail(Errc::Parse, "Missing required attribute: 'ghidra'");
    const std::string* sp = m.attr("stackpointer");
    bool stack_pointer = false;
    if (sp != nullptr) {
      std::string lower;
      for (const char c : *sp) lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
      if (lower != "y" && lower != "n" && lower != "true" && lower != "false") return fail(Errc::Parse, "Attribute 'stackpointer' bad boolean value: '" + *sp + "'");
      stack_pointer = lower == "y" || lower == "true";
    }
    int auto_count = -1;
    if (const std::string* ac = m.attr("auto_count")) {
      auto n = bounded_int(ac, "auto_count", 0, INT32_MAX);
      if (!n) return fail(Errc::Parse, "Failed to parse DWARF register mappings: " + n.error().message);
      auto_count = *n;
    }
    if (auto_count > 0) {
      // ([a-zA-Z]+)([0-9]+): the base name, then the first number, counted up.
      std::size_t split = 0;
      while (split < ghidra_name->size() && std::isalpha(static_cast<unsigned char>((*ghidra_name)[split])) != 0) ++split;
      const std::string_view digits = std::string_view(*ghidra_name).substr(split);
      int first = 0;
      const auto [end, ec2] = std::from_chars(digits.data(), digits.data() + digits.size(), first);
      if (split == 0 || digits.empty() || ec2 != std::errc() || end != digits.data() + digits.size()) {
        return fail(Errc::Parse, "Unsupported register name for auto-increment: " + *ghidra_name);
      }
      const std::string base = ghidra_name->substr(0, split);
      for (int i = 0; i < auto_count; ++i) {
        const std::string reg_name = base + std::to_string(first + i);
        const program::Register* reg = regs.find(reg_name);
        if (reg == nullptr) return fail(Errc::Parse, "Unknown Ghidra auto-increment register: " + reg_name + " for " + lang_id);
        if (!out.registers.emplace(*dwarf_num + i, reg).second) return fail(Errc::Parse, "Duplicate mapping for DWARF register " + std::to_string(*dwarf_num + i));
      }
    } else {
      const program::Register* reg = regs.find(*ghidra_name);
      if (reg == nullptr) return fail(Errc::Parse, "Unknown Ghidra register: " + *ghidra_name);
      if (!out.registers.emplace(*dwarf_num, reg).second) return fail(Errc::Parse, "Duplicate mapping for DWARF register " + std::to_string(*dwarf_num));
      if (stack_pointer) out.stack_pointer = *dwarf_num;
    }
  }
  if (out.stack_pointer < 0) return fail(Errc::Parse, "Missing stackpointer specification in registermappings");
  if (const lang::XmlNode* cfa = child(*xml, "call_frame_cfa")) {
    if (const std::string* v = cfa->attr("value")) {
      auto n = bounded_int(v, "value", 0, INT32_MAX);
      if (!n) return fail(Errc::Parse, "Failed to parse DWARF register mappings: " + n.error().message);
      out.call_frame_cfa = *n;
    } else {
      out.call_frame_cfa = 0;  // parseOptionalBoundedIntAttr's default
    }
  }
  if (const lang::XmlNode* frame = child(*xml, "stack_frame")) {
    const std::string* reg_name = frame->attr("register");
    out.stack_frame_register = reg_name != nullptr && !reg_name->empty() ? regs.find(*reg_name) : nullptr;
    if (out.stack_frame_register != nullptr) {
      auto n = bounded_int(frame->attr("offset"), "offset", INT32_MIN, INT32_MAX);
      if (!n) return fail(Errc::Parse, "Failed to parse DWARF register mappings: " + n.error().message);
      out.stack_frame_offset = *n;
    }
  }
  out.use_formal_parameter_storage = child(*xml, "use_formal_parameter_storage") != nullptr;
  return out;
}

}  // namespace geryon::analysis::dwarf
