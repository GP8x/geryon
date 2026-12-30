#include <algorithm>
#include <array>
#include <string_view>
#include <vector>

#include "geryon/settings/sections.hh"

namespace geryon::settings {

namespace {

// A word people search with, and the words the settings say it with, comma-separated.
constexpr std::array kSynonyms{
    Synonym{"tooltip", "hover,preview"},
    Synonym{"mouseover", "hover"},
    Synonym{"popup", "hover,preview"},
    Synonym{"dark", "theme"},
    Synonym{"light", "theme"},
    Synonym{"scheme", "theme"},
    Synonym{"colour", "color"},
    Synonym{"shortcut", "keymap,keybinding"},
    Synonym{"hotkey", "keymap,keybinding"},
    Synonym{"keybinding", "keymap"},
    Synonym{"typeface", "font"},
    Synonym{"startup", "start-up,starts"},
    Synonym{"launch", "start-up,starts"},
    Synonym{"autosave", "save"},
    Synonym{"llm", "model"},
    Synonym{"gpt", "model"},
    Synonym{"pseudocode", "decompiler"},
    Synonym{"disassembly", "listing,instruction"},
    Synonym{"assembly", "listing,instruction"},
    Synonym{"asm", "listing,instruction"},
    Synonym{"gutter", "margin"},
    Synonym{"minimap", "overview"},
    Synonym{"linewrap", "wrap"},
    Synonym{"indentation", "indent"},
    Synonym{"python", "script"},
    Synonym{"plugin", "extension"},
    Synonym{"signature", "function id"},
    Synonym{"label", "symbol"},
    Synonym{"annotation", "comment"},
    Synonym{"network", "endpoint,http"},
    Synonym{"ram", "memory,cache"},
    Synonym{"temp", "cache"},
    Synonym{"temporary", "cache"},
    Synonym{"crash", "recover"},
    Synonym{"backup", "recover,snapshot"},
    Synonym{"diff", "difference,compare"},
    Synonym{"flowchart", "graph"},
    Synonym{"cfg", "graph"},
    Synonym{"sidebar", "panel"},
    Synonym{"pane", "panel"},
    Synonym{"dock", "panel"},
    Synonym{"verbose", "log"},
    Synonym{"architecture", "processor"},
    Synonym{"cpu", "processor"},
    Synonym{"caret", "cursor"},
    Synonym{"marker", "indicator"},
    Synonym{"animation", "motion,animate"},
};

}  // namespace

std::span<const Synonym> synonyms() { return kSynonyms; }

std::vector<std::string_view> also_finds(std::string_view word) {
  std::vector<std::string_view> out;
  for (const Synonym& s : kSynonyms) {
    if (s.word != word) continue;
    for (std::string_view rest = s.finds; !rest.empty();) {
      const std::size_t comma = rest.find(',');
      out.push_back(rest.substr(0, comma));
      rest = comma == std::string_view::npos ? std::string_view() : rest.substr(comma + 1);
    }
  }
  return out;
}

}  // namespace geryon::settings
