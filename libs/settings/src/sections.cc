#include "geryon/settings/sections.hh"

#include <algorithm>
#include <climits>
#include <map>
#include <tuple>
#include <unordered_map>

#include "sections_data.hh"

namespace geryon::settings {

namespace {

/// The map, looked up: exact keys, then prefixes, the longest first.
struct Index {
  std::unordered_map<std::string_view, int> exact;
  std::vector<std::pair<std::string_view, int>> prefixes;  // "a.b." and its row
  std::vector<int> group_index;                            // a row's card's place on its page
  std::unordered_map<std::string_view, int> page_index;
  std::unordered_map<std::string_view, int> section_index;
};

const Index& index() {
  static const Index made = [] {
    Index ix;
    for (std::size_t i = 0; i < map_data::sections.size(); ++i) ix.section_index.emplace(map_data::sections[i].id, static_cast<int>(i));
    for (std::size_t i = 0; i < map_data::pages.size(); ++i) ix.page_index.emplace(map_data::pages[i].id, static_cast<int>(i));
    std::unordered_map<std::string_view, std::vector<std::string_view>> cards;  // a page's, in order
    ix.group_index.resize(map_data::rows.size());
    for (std::size_t i = 0; i < map_data::rows.size(); ++i) {
      const map_data::Row& r = map_data::rows[i];
      std::vector<std::string_view>& seen = cards[r.page];
      auto at = std::ranges::find(seen, r.group);
      if (at == seen.end()) at = seen.insert(seen.end(), r.group);
      ix.group_index[i] = static_cast<int>(at - seen.begin());
      if (r.key.ends_with(".*")) {
        ix.prefixes.emplace_back(r.key.substr(0, r.key.size() - 1), static_cast<int>(i));
      } else {
        ix.exact.emplace(r.key, static_cast<int>(i));
      }
    }
    std::ranges::stable_sort(ix.prefixes, std::greater{}, [](const auto& p) { return p.first.size(); });
    return ix;
  }();
  return made;
}

std::optional<int> row_of(std::string_view key) {
  const Index& ix = index();
  if (auto it = ix.exact.find(key); it != ix.exact.end()) return it->second;
  for (const auto& [prefix, row] : ix.prefixes) {
    if (key.starts_with(prefix)) return row;
  }
  return std::nullopt;
}

std::string_view last_part(std::string_view key) {
  const std::size_t dot = key.rfind('.');
  return dot == std::string_view::npos ? key : key.substr(dot + 1);
}

/// "max_steps" → "Max steps".
std::string words(std::string_view part) {
  std::string out(part);
  std::ranges::replace(out, '_', ' ');
  if (!out.empty() && out[0] >= 'a' && out[0] <= 'z') out[0] = static_cast<char>(out[0] - 'a' + 'A');
  return out;
}

}  // namespace

std::span<const Section> sections() { return map_data::sections; }

std::span<const Page> pages() { return map_data::pages; }

const Page* find_page(std::string_view id) {
  const Index& ix = index();
  const auto it = ix.page_index.find(id);
  return it == ix.page_index.end() ? nullptr : &map_data::pages[static_cast<std::size_t>(it->second)];
}

const Section& section_of(const Page& page) {
  return map_data::sections[static_cast<std::size_t>(index().section_index.at(page.section))];
}

std::vector<std::string_view> mapped_keys() {
  std::vector<std::string_view> out;
  out.reserve(map_data::rows.size());
  for (const map_data::Row& r : map_data::rows) out.push_back(r.key);
  return out;
}

std::optional<Place> mapped_place(std::string_view key) {
  const std::optional<int> row = row_of(key);
  if (!row) return std::nullopt;
  const Index& ix = index();
  const map_data::Row& r = map_data::rows[static_cast<std::size_t>(*row)];
  const Page* page = find_page(r.page);
  if (page == nullptr) return std::nullopt;
  const Section& section = section_of(*page);
  return Place{.section = &section,
               .page = page,
               .group = std::string(r.group),
               .section_index = ix.section_index.at(section.id),
               .page_index = ix.page_index.at(page->id),
               .group_index = ix.group_index[static_cast<std::size_t>(*row)],
               .row = *row};
}

Place place(const Spec& spec) {
  if (std::optional<Place> mapped = mapped_place(spec.key)) return *std::move(mapped);
  // A script's own: after the page's own cards, a card for each script ("Scripts/sizes": "sizes").
  const Index& ix = index();
  const Page* page = find_page("scripting.python");
  const Section& section = section_of(*page);
  const std::size_t slash = spec.category.rfind('/');
  return Place{.section = &section,
               .page = page,
               .group = slash == std::string::npos ? spec.category : spec.category.substr(slash + 1),
               .section_index = ix.section_index.at(section.id),
               .page_index = ix.page_index.at(page->id),
               .group_index = INT_MAX / 2,
               .row = 0};
}

std::vector<std::pair<const Spec*, Place>> arranged(const std::vector<const Spec*>& specs) {
  std::vector<std::pair<const Spec*, Place>> out;
  out.reserve(specs.size());
  for (const Spec* spec : specs) out.emplace_back(spec, place(*spec));
  std::ranges::stable_sort(out, [](const auto& a, const auto& b) {
    return std::tie(a.second.page_index, a.second.group_index, a.second.group, a.second.row, a.first->key) <
           std::tie(b.second.page_index, b.second.group_index, b.second.group, b.second.row, b.first->key);
  });
  return out;
}

std::string mapped_title(std::string_view key) {
  const std::optional<int> row = row_of(key);
  if (!row) return {};
  const std::string_view title = map_data::rows[static_cast<std::size_t>(*row)].title;
  if (title == "*") return std::string(last_part(key));
  // A prefix names many keys: a title other than their own names fits none of them.
  if (map_data::rows[static_cast<std::size_t>(*row)].key.ends_with(".*")) return {};
  return std::string(title);
}

std::string_view mapped_line(std::string_view key) {
  const std::optional<int> row = row_of(key);
  return row ? map_data::rows[static_cast<std::size_t>(*row)].line : std::string_view();
}

std::string derived_title(std::string_view key) {
  const std::size_t last = key.rfind('.');
  if (last == std::string_view::npos) return words(key);
  const std::size_t before = key.rfind('.', last - 1);
  const std::string_view parent = key.substr(before == std::string_view::npos ? 0 : before + 1, last - (before == std::string_view::npos ? 0 : before + 1));
  return words(parent) + " ▸ " + words(key.substr(last + 1));
}

std::string title(const Spec& spec) { return spec.title.empty() ? derived_title(spec.key) : spec.title; }

}  // namespace geryon::settings
