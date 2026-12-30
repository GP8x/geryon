#pragma once

#include <span>
#include <string_view>

#include "geryon/settings/sections.hh"

namespace geryon::settings::map_data {

/// A row of the map: a key, or every key under a prefix ("decompiler.expert.rule.*"), to a
/// page and a card. A page's cards, and a card's rows, show in the order of their rows here.
struct Row {
  std::string_view page;   ///< a Page's id
  std::string_view group;  ///< the card's title
  std::string_view key;
  std::string_view title;  ///< empty: none; "*": the key's last part as it is (a rule's name)
  /// What its row says, where the first sentence of its description is more than two lines hold.
  std::string_view line = {};
};

extern const std::span<const Section> sections;
extern const std::span<const Page> pages;
extern const std::span<const Row> rows;

}  // namespace geryon::settings::map_data
