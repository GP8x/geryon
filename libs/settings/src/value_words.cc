#include "geryon/settings/value_words.hh"

#include <algorithm>
#include <array>
#include <cctype>
#include <format>
#include <utility>

namespace geryon::settings {

namespace {

using Pair = std::pair<std::string_view, std::string_view>;

template <std::size_t N>
constexpr std::string_view look_up(const std::array<Pair, N>& table, std::string_view word) {
  for (const auto& [from, to] : table) {
    if (from == word) return to;
  }
  return {};
}

/// Values whose words don't say it: names with a spelling of their own, keys, abbreviations.
constexpr std::array<Pair, 73> kNamed{{
    {"cplusplus", "C++"},
    {"dec", "Decimal"},
    {"alt_click", "Alt+click"},
    {"ctrl_alt_click", "Ctrl+Alt+click"},
    {"module+offset", "Module and offset"},
    {"tsv", "TSV"},
    {"jsonl", "JSON Lines"},
    {"msvc", "MSVC"},
    {"rva", "RVA"},
    {"venv", "Virtual environment"},
    {"builtin", "Built in"},
    {"regex", "Regular expression"},
    {"allow_listed", "Allowed profiles only"},
    {"drcov", "drcov"},
    {"sleigh", "Raw, pure Sleigh"},
    {"firstpass", "First pass"},
    {"jumptable", "Jump table"},
    {"paramid", "Parameter ID"},
    // What a graph's blocks show, as on the graph's switch, and its paths.
    {"disassembly", "Assembly"},
    {"raw-pcode", "P-code"},
    {"high-pcode", "High P-code"},
    {"scoped-forward", "Blocks it dominates"},
    {"scoped-reverse", "Blocks it post-dominates"},
    {"all-loops", "Every loop"},
    {"high-decompile", "High: decompile"},
    {"high-firstpass", "High: firstpass"},
    {"high-normalize", "High: normalize"},
    {"high-paramid", "High: paramid"},
    {"high-register", "High: register"},
    {"flow-chart", "Flow Chart"},
    {"flow-chart-left", "Flow Chart (Left)"},
    {"nested-code", "Nested Code"},
    {"force", "Force-directed"},
    {"force-balanced", "Force-directed, balanced"},
    {"tree-compact", "Tree, compact"},
    {"radial-compact", "Radial, compact"},
    {"in-out", "In and out"},
    {"disk_then_program", "Disk, then program"},
    {"focus_then_hide", "Focus, then hide"},
    {"redisassemble", "Disassemble again"},
    {"replace_empty_structs", "Replace empty structures"},
    {"struct", "Structure"},
    {"superscript", "Raised"},
    {"read_only", "Read-only"},
    // What lists hold.
    {"eol", "End of line"},
    {"eol_comments", "End-of-line comments"},
    {"EOL", "End of line"},
    {"PRE", "Pre"},
    {"POST", "Post"},
    {"PLATE", "Plate"},
    {"REPEATABLE", "Repeatable"},
    {"fsrl", "FSRL"},
    {"ai_unreviewed", "AI · unreviewed"},
    {"ai_reviewed", "AI · reviewed"},
    {"debug_info", "Debug information"},
    {"code_unit", "Code unit"},
    {"checksum8", "Checksum-8"},
    {"checksum16", "Checksum-16"},
    {"checksum32", "Checksum-32"},
    {"adler32", "Adler-32"},
    {"crc16", "CRC-16"},
    {"crc16_ccitt", "CRC-16-CCITT"},
    {"crc32", "CRC-32"},
    {"crc32c", "CRC-32C"},
    {"md2", "MD2"},
    {"md5", "MD5"},
    {"sha1", "SHA-1"},
    {"sha256", "SHA-256"},
    {"sha384", "SHA-384"},
    {"sha512", "SHA-512"},
    {"sha3_256", "SHA3-256"},
    {"blake2b", "BLAKE2b-512"},
    {"crc64", "CRC-64"},
}};

/// Words that keep their capitals.
constexpr std::array<Pair, 22> kCapitals{{
    {"ai", "AI"},       {"mcp", "MCP"},      {"ida", "IDA"},      {"pdb", "PDB"},   {"dwarf", "DWARF"}, {"gdt", "GDT"},
    {"xml", "XML"},     {"html", "HTML"},    {"json", "JSON"},    {"toml", "TOML"}, {"csv", "CSV"},     {"id", "ID"},
    {"url", "URL"},     {"elf", "ELF"},      {"pe", "PE"},        {"sql", "SQL"},   {"c", "C"},         {"ascii", "ASCII"},
    {"utf8", "UTF-8"},  {"utf16", "UTF-16"}, {"utf32", "UTF-32"}, {"rgb", "RGB"},
}};

/// The units of the keys that end in one.
constexpr std::array<Pair, 13> kUnits{{
    {"mb", "MB"}, {"mib", "MiB"}, {"kb", "KB"}, {"kib", "KiB"}, {"gb", "GB"}, {"px", "px"}, {"ms", "ms"},
    {"pct", "%"}, {"percent", "%"}, {"days", "days"}, {"hours", "h"}, {"minutes", "min"}, {"seconds", "s"},
}};

/// And of those that don't, or whose name says another than their description.
constexpr std::array<Pair, 25> kUnitOf{{
    {"appearance.corner_radius", "px"},
    {"appearance.code_font.line_spacing", "×"},
    {"ui.go_to_width", "px"},
    {"graph.view.satellite_size", "px"},
    {"graph.view.edge_width", "px"},
    {"graph.view.max_zoom", "×"},
    {"graph.layout.node_gap", "px"},
    {"graph.layout.layer_gap", "px"},
    {"graph.layout.track_gap", "px"},
    {"decompiler.memory_limit", "MiB"},
    {"decompiler.max_payload", "MiB"},
    {"decompiler.cache.size", "MiB"},
    {"project.max_archive_size", "MiB"},
    {"db.max_unpacked_size", "MiB"},
    {"container.cache.size", "MiB"},
    {"container.preview.whole_mb", "MiB"},
    {"fallback.heap", "MiB"},
    {"hex.commit_idle", "ms"},
    {"ai.mcp.server.draft_idle", "min"},
    {"ai.review.confident", "%"},
    {"overlays.entropy.chunk", "B"},
    {"checksums.auto_limit", "B"},
    {"strings.charset_picker.bytes", "B"},
    {"data_type_preview.max_length", "B"},
    {"selection.ranges_min_length", "B"},
}};

/// What 0 means where it's no number.
constexpr std::array<Pair, 28> kZero{{
    {"appearance.ui_font.size", "The system's"},
    {"decompiler.processes", "Automatic"},
    {"ai.context.max_tokens", "Automatic"},
    {"ai.mcp.server.port", "Automatic"},
    {"import.library_jobs", "Automatic"},
    {"fallback.heap", "Automatic"},
    {"decompiler.memory_limit", "No limit"},
    {"listing.templates.max_depth", "No limit"},
    {"graph.types.max_depth", "No limit"},
    {"graph.program.max_reference_depth", "No limit"},
    {"parser.standard.error_limit", "No limit"},
    {"listing.pcode.max_lines", "All"},
    {"graph.calls.hide_degree", "Never"},
    {"compare.graph.fold_min_blocks", "Never"},
    {"ai.review.tab_threshold", "Never"},
    {"ai.mcp.server.draft_idle", "Never"},
    {"recovery.snapshot_minutes", "Never"},
    {"decompiler.prefetch.functions", "None"},
    {"decompiler.cache.size", "None"},
    {"container.cache.size", "None"},
    {"db.backups_kept", "None"},
    {"log.kept_lines", "None"},
    {"data_type_preview.code_lines", "None"},
    {"data_types.evidence.call_depth", "None"},
    {"data_types.auto_structure.call_depth", "None"},
    {"data_types.recent_count", "None"},
    {"hex.commit_idle", "On Enter"},
    {"checksums.auto_limit", "Never"},
}};

/// Text settings whose values are the names of what there is of them, shown as choices are.
constexpr std::array<std::string_view, 5> kNames{"appearance.theme", "appearance.theme_dark", "appearance.theme_light", "input.keymap", "listing.layout.preset"};

std::string lowered(std::string_view text) {
  std::string out(text);
  std::ranges::transform(out, out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view unit_of(std::string_view key) {
  if (const std::string_view own = look_up(kUnitOf, key); !own.empty()) return own;
  const std::string_view last = key.substr(key.rfind('.') + 1);
  if (last == "size" && key.find("font") != std::string_view::npos) return "pt";
  if (const std::string_view whole = look_up(kUnits, last); !whole.empty()) return whole;
  const std::size_t under = last.rfind('_');
  return under == std::string_view::npos ? std::string_view() : look_up(kUnits, last.substr(under + 1));
}

}  // namespace

std::string_view named_choice(std::string_view value) { return look_up(kNamed, value); }

std::string choice_title(std::string_view value) {
  if (const std::string_view named = named_choice(value); !named.empty()) return std::string(named);
  std::string out;
  for (std::size_t at = 0; at < value.size();) {
    const std::size_t end = std::min(value.find_first_of("_-", at), value.size());
    if (end > at) {
      std::string word(value.substr(at, end - at));
      if (const std::string_view capitals = look_up(kCapitals, lowered(word)); !capitals.empty()) {
        word = capitals;
      } else if (out.empty()) {
        word[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(word[0])));
      }
      out += (out.empty() ? "" : " ") + word;
    }
    at = end + 1;
  }
  return out.empty() ? std::string(value) : out;
}

std::string unit_suffix(std::string_view key) {
  const std::string_view unit = unit_of(key);
  if (unit.empty() || unit == "×" || unit == "%") return std::string(unit);
  return " " + std::string(unit);
}

std::string_view zero_word(std::string_view key) { return look_up(kZero, key); }

int decimals(const Spec& spec) {
  if (spec.type != Type::Float) return 0;
  const double range = spec.max.value_or(1e12) - spec.min.value_or(-1e12);
  return range > 2 && range <= 100 ? 1 : 2;
}

std::string item_title(const Spec& spec, std::string_view item) { return spec.enum_values.empty() ? std::string(item) : choice_title(item); }

std::string value_in_words(const Spec& spec, const Value& value) {
  if (const bool* on = std::get_if<bool>(&value)) return *on ? "On" : "Off";
  const auto* whole = std::get_if<std::int64_t>(&value);
  const auto* real = std::get_if<double>(&value);
  if (whole != nullptr && spec.type == Type::Duration) {
    if (*whole != 0 && *whole % 3'600'000 == 0) return std::format("{} h", *whole / 3'600'000);
    if (*whole != 0 && *whole % 60'000 == 0) return std::format("{} min", *whole / 60'000);
    if (*whole != 0 && *whole % 1000 == 0) return std::format("{} s", *whole / 1000);
    return std::format("{} ms", *whole);
  }
  if ((whole != nullptr && *whole == 0) || (real != nullptr && *real == 0)) {
    if (const std::string_view word = zero_word(spec.key); !word.empty()) return std::string(word);
  }
  if (whole != nullptr) return std::to_string(*whole) + unit_suffix(spec.key);
  if (real != nullptr) return std::format("{:.{}f}", *real, decimals(spec)) + unit_suffix(spec.key);
  if (const auto* list = std::get_if<StringList>(&value)) {
    if (list->empty()) return "None";
    std::string out;
    for (const std::string& item : *list) out += (out.empty() ? "" : ", ") + item_title(spec, item);
    return out;
  }
  const auto* text = std::get_if<std::string>(&value);
  if (text == nullptr) return {};
  if (text->empty()) return "None";
  const bool chosen = spec.type == Type::Enum || std::ranges::find(spec.enum_values, *text) != spec.enum_values.end() ||
                      std::ranges::find(kNames, spec.key) != kNames.end();
  return chosen ? choice_title(*text) : *text;
}

}  // namespace geryon::settings
