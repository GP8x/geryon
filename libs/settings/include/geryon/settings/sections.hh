#pragma once

#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/settings/spec.hh"

namespace geryon::settings {

/// One of the settings window's sections: an entry of its sidebar.
struct Section {
  std::string_view id;     ///< "appearance"
  std::string_view title;  ///< "Appearance"
};

/// A page of a section.
struct Page {
  std::string_view section;  ///< its section's id
  std::string_view id;       ///< "appearance.look": the section's id, a dot, the page's
  std::string_view title;    ///< "Look"
  std::string_view line;     ///< one sentence under the page's title
};

/// Where a setting shows in the window: a page, a group (a card) on it, a place in the group.
struct Place {
  const Section* section = nullptr;
  const Page* page = nullptr;
  std::string group;  ///< the card's title
  int section_index = 0;
  int page_index = 0;   ///< among all pages, in the sidebar's order
  int group_index = 0;  ///< the card's place on its page; cards with the same place go by title
  int row = 0;          ///< the row's place on its card; rows with the same place go by key
};

/// The sections, in the sidebar's order.
[[nodiscard]] std::span<const Section> sections();
/// Every section's pages, in the sidebar's order.
[[nodiscard]] std::span<const Page> pages();
[[nodiscard]] const Page* find_page(std::string_view id);
[[nodiscard]] const Section& section_of(const Page& page);

/// The keys the map names, and its prefixes ("decompiler.expert.rule.*"), in its order.
[[nodiscard]] std::vector<std::string_view> mapped_keys();
/// Where the map puts `key`; none for a key it doesn't name (a script's own setting).
[[nodiscard]] std::optional<Place> mapped_place(std::string_view key);
/// Where `spec` shows: the map's place, else with the scripts' own settings (Scripting ▸
/// Python), on a card named by its category's last part (a script's name).
[[nodiscard]] Place place(const Spec& spec);
/// `specs` with their places, in the window's order: by section, page, card, then row.
[[nodiscard]] std::vector<std::pair<const Spec*, Place>> arranged(const std::vector<const Spec*>& specs);

/// The title the map gives `key`; empty if it gives none. A decompiler rule's or action group's
/// is its own name, as the decompiler has it.
[[nodiscard]] std::string mapped_title(std::string_view key);
/// The short text the map gives `key`, for a row whose description is too long for it; empty if it
/// gives none: the description's first sentence does.
[[nodiscard]] std::string_view mapped_line(std::string_view key);
/// One made from a key, for a setting with no title: its last two parts ("Hover ▸ Delay").
[[nodiscard]] std::string derived_title(std::string_view key);
/// What a row says for `spec`: its title, else one made from its key.
[[nodiscard]] std::string title(const Spec& spec);

/// A word people search with, and the words the settings say it with ("tooltip" finds hover
/// previews), comma-separated.
struct Synonym {
  std::string_view word;
  std::string_view finds;
};
[[nodiscard]] std::span<const Synonym> synonyms();
/// The words a search for `word` (lowercase) finds besides itself; none for most words.
[[nodiscard]] std::vector<std::string_view> also_finds(std::string_view word);

}  // namespace geryon::settings
