// The settings window's map over every setting the application registers.

#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/app/settings_registry.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/sections.hh"
#include "geryon/settings/value_words.hh"

using namespace geryon;

namespace {

settings::Registry& every_setting() {
  static settings::Registry registry = [] {
    settings::Registry r;
    REQUIRE(app::register_all_settings(r));
    return r;
  }();
  return registry;
}

std::string listed(const std::vector<std::string>& keys) {
  std::string out;
  for (const std::string& k : keys) out += "\n  " + k;
  return out;
}

}  // namespace

TEST_CASE("every setting has a place in the settings window, and the map names only settings there are") {
  const settings::Registry& registry = every_setting();
  std::vector<std::string> unplaced;
  for (const settings::Spec* spec : registry.all()) {
    if (!settings::mapped_place(spec->key)) unplaced.push_back(spec->key);
  }
  CHECK_MESSAGE(unplaced.empty(), "not in the map:" << listed(unplaced));

  std::vector<std::string> stale;
  std::set<std::string_view> named;
  for (std::string_view key : settings::mapped_keys()) {
    CHECK_MESSAGE(named.insert(key).second, "named twice: " << key);
    bool found = false;
    if (key.ends_with(".*")) {
      for (const settings::Spec* spec : registry.all()) found = found || spec->key.starts_with(key.substr(0, key.size() - 1));
    } else {
      found = registry.find(key) != nullptr && registry.find(key)->key == key;
    }
    if (!found) stale.emplace_back(key);
  }
  CHECK_MESSAGE(stale.empty(), "in the map but not a setting:" << listed(stale));
}

TEST_CASE("every setting is read by something") {
  // Where the sources name each word and each quoted name, but where a setting is declared or put
  // on a page of the settings window.
  std::map<std::string, std::set<std::string>, std::less<>> constants;  // a key's constants
  std::set<std::string, std::less<>> words, quoted;
  const auto part_of_word = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_'; };
  int files = 0;
  for (const char* part : {"libs", "apps"}) {
    for (const auto& entry : std::filesystem::recursive_directory_iterator(std::filesystem::path(GERYON_SOURCE_DIR) / part)) {
      const std::filesystem::path& path = entry.path();
      if (path.extension() != ".cc" && path.extension() != ".hh") continue;
      if (path.filename() == "sections_map.cc" || path.string().contains("third_party")) continue;
      ++files;
      std::ifstream in(path);
      for (std::string line; std::getline(in, line);) {
        if (line.contains("Key<")) {
          const auto open = line.find('"'), close = line.find('"', open + 1), brace = line.rfind('{', open);
          if (open == std::string::npos || close == std::string::npos || brace == std::string::npos) continue;
          auto from = brace;
          while (from > 0 && part_of_word(line[from - 1])) --from;
          constants[line.substr(open + 1, close - open - 1)].insert(line.substr(from, brace - from));
          continue;
        }
        if (line.contains("spec(") || line.contains(".key = ")) continue;
        for (std::size_t i = 0; i < line.size();) {
          if (line[i] == '"') {
            const auto close = line.find('"', i + 1);
            if (close == std::string::npos) break;
            quoted.insert(line.substr(i + 1, close - i - 1));
            i = close + 1;
          } else if (part_of_word(line[i])) {
            const auto from = i;
            while (i < line.size() && part_of_word(line[i])) ++i;
            words.insert(line.substr(from, i - from));
          } else {
            ++i;
          }
        }
      }
    }
  }
  REQUIRE(files > 500);
  // Families whose keys are put together from a name: the decompiler's options, rules and groups,
  // the indicators' places, the overlays' layers and the panels' columns.
  static constexpr std::array<std::pair<std::string_view, std::string_view>, 5> kPutTogether{
      {{"decompiler.expert.", ""}, {"indicators.", ""}, {"overlays.", ".show"}, {"overlays.", ".order"}, {"panels.", ".columns"}}};
  std::vector<std::string> unread;
  for (const settings::Spec* spec : every_setting().all()) {
    const std::string& key = spec->key;
    if (std::ranges::any_of(kPutTogether, [&](const auto& f) { return key.starts_with(f.first) && key.ends_with(f.second); })) continue;
    const auto names = constants.find(key);
    const bool by_name = names != constants.end() && std::ranges::any_of(names->second, [&](const std::string& name) { return words.contains(name); });
    if (!by_name && !quoted.contains(key)) unread.push_back(key);
  }
  CHECK_MESSAGE(unread.empty(), "a setting nothing reads:" << listed(unread));
}

TEST_CASE("each section has pages, each page a line, and the window's order is the sidebar's") {
  std::set<std::string_view> sections;
  for (const settings::Section& s : settings::sections()) CHECK(sections.insert(s.id).second);
  int last = -1;
  for (const settings::Page& p : settings::pages()) {
    REQUIRE(sections.contains(p.section));
    CHECK(p.id.starts_with(std::string(p.section) + "."));
    CHECK_FALSE(p.line.empty());
    CHECK(settings::find_page(p.id) == &p);
    const int at = static_cast<int>(&settings::section_of(p) - settings::sections().data());
    CHECK(at >= last);  // a section's pages together, sections in order
    last = at;
  }
  const settings::Registry& registry = every_setting();
  const auto in_order = settings::arranged(registry.all());
  REQUIRE(in_order.size() == registry.size());
  for (std::size_t i = 1; i < in_order.size(); ++i) CHECK(in_order[i - 1].second.page_index <= in_order[i].second.page_index);
}

TEST_CASE("every basic setting has a title of its own, none twice on a page") {
  const settings::Registry& registry = every_setting();
  std::vector<std::string> derived;
  std::map<std::string_view, std::map<std::string, std::string>> on_page;  // page -> title -> key
  for (const settings::Spec* spec : registry.all()) {
    if (spec->level == settings::Level::Basic && spec->title.empty()) derived.push_back(spec->key);
    if (spec->title.empty()) continue;
    const settings::Place place = settings::place(*spec);
    const auto [at, added] = on_page[place.page->id].emplace(spec->title, spec->key);
    CHECK_MESSAGE(added, place.page->id << ": \"" << spec->title << "\" for " << at->second << " and " << spec->key);
  }
  CHECK_MESSAGE(derived.empty(), "no title of their own:" << listed(derived));
}

TEST_CASE("a title made from a key, and a rule's own name") {
  CHECK(settings::derived_title("listing.hover.delay") == "Hover ▸ Delay");
  CHECK(settings::derived_title("ai.agent.max_steps") == "Agent ▸ Max steps");
  CHECK(settings::derived_title("ai.enabled") == "Ai ▸ Enabled");
  const settings::Spec* rule = every_setting().find("decompiler.expert.rule.andpiece");
  REQUIRE(rule != nullptr);
  CHECK(rule->title == "andpiece");
  CHECK(settings::place(*rule).section->id == "expert");
}

TEST_CASE("each search synonym finds something: its words are in some setting's title, key or description") {
  std::string all;
  // As the window searches: a row's words, and its card's, page's and section's titles.
  for (const settings::Spec* spec : every_setting().all()) {
    const settings::Place at = settings::place(*spec);
    all += settings::title(*spec) + ' ' + spec->key + ' ' + spec->doc + ' ' + std::string(at.group) + ' ' + std::string(at.page->title) + ' ' +
           std::string(at.section->title) + '\n';
  }
  std::ranges::transform(all, all.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  std::vector<std::string> dead;
  for (const settings::Synonym& s : settings::synonyms()) {
    const std::vector<std::string_view> finds = settings::also_finds(s.word);
    CHECK_FALSE(finds.empty());
    for (std::string_view w : finds) {
      if (all.find(w) == std::string::npos) dead.push_back(std::string(s.word) + " → " + std::string(w));
    }
  }
  CHECK_MESSAGE(dead.empty(), "found nowhere:" << listed(dead));
  CHECK(settings::also_finds("tooltip") == std::vector<std::string_view>{"hover", "preview"});
  CHECK(settings::also_finds("hover").empty());
}

TEST_CASE("each choice reads as words, and a number says its unit") {
  // Words that need nothing. A name, an abbreviation or a key gets its own in value_words.cc.
  static constexpr std::string_view kPlain =
      " a3 a4 about act action actual add address addresses after algorithm all always analysis and any append archive array arrays artificial ask"
      " author auto backups balloon base before best big binary block blocks bookmarks both bottom branch bundled by byte bytes call category center"
      " circle click code color combined comfortable comment comments compact compare compiler contains context control convention copy count"
      " coverage current cursor custom dashed data date debug decimal decompilation decompile decompiler default dialog direction disassembly disk"
      " dotted encoding end entries entry enums equates error exact existing extensions external extracted file first fit flags flash forward found"
      " full function functions fuzzy geryon ghidra glob go graph graphs hash hex hidden hover human identifier ignore image import imported in info"
      " initialized inline instructions isolated keep kind label labels language last layered layout lazy left legal length letter level library"
      " linkage listing little location locations loops lowest made managed many map markdown match matches memory merge message middle minimal mode"
      " move multiple name namespace native never new next none normalize not note octal off offer offset on open operand operands order original other"
      " out overlapped overlay overwritten owner parameter partitioned patched path paths permissions placed plate pointers post pre primary print"
      " program project prompts properties provenance radial references refuse register registers regular rename repeatable replace representation"
      " resolved reuse reverse right rule same scalars scope scoped scripts selected selection settings shown side sidecar signature size skeleton"
      " skip solid source spec specific standard start starts state status stored strict structure structured structures suggest summary symbol"
      " symbols system tab tags tenet theme thunk time toggle tool top trace translation tree type types unions units use user value values variable"
      " volatile warn wavy window windows with ";
  std::vector<std::string> bare;
  for (const settings::Spec* spec : every_setting().all()) {
    for (const std::string& value : spec->enum_values) {
      if (!settings::named_choice(value).empty()) continue;
      std::istringstream words(settings::choice_title(value));
      for (std::string word; words >> word;) {
        // One in capitals has been given them.
        if (std::ranges::all_of(word, [](unsigned char c) { return std::islower(c) == 0; })) continue;
        std::ranges::transform(word, word.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (!kPlain.contains(' ' + word + ' ')) bare.push_back(spec->key + " = " + value);
      }
    }
  }
  CHECK_MESSAGE(bare.empty(), "choices with no words of their own:" << listed(bare));

  struct Unit {
    std::string_view said;
    std::string_view shown;
  };
  static constexpr std::array kUnits{Unit{"MiB", " MiB"},       Unit{"megabytes", " MB"}, Unit{"pixels", " px"},      Unit{"illiseconds", " ms"}, Unit{"inutes", " min"},
                                     Unit{"in points", " pt"}, Unit{"per cent", "%"},   Unit{"ow many days", " days"}, Unit{"in bytes", " B"}};
  std::vector<std::string> unsaid;
  for (const settings::Spec* spec : every_setting().all()) {
    if (spec->type != settings::Type::Int && spec->type != settings::Type::Float) continue;
    const auto unit = std::ranges::find_if(kUnits, [spec](const Unit& u) { return spec->doc.contains(u.said); });
    if (unit != kUnits.end() && settings::unit_suffix(spec->key) != unit->shown) unsaid.push_back(spec->key + ": " + std::string(unit->said));
  }
  CHECK_MESSAGE(unsaid.empty(), "numbers without their unit:" << listed(unsaid));
}

TEST_CASE("a value in words: a choice's name, a number with its unit, what 0 stands for, a list's items") {
  const auto spec_of = [](std::string_view key) -> const settings::Spec& {
    const settings::Spec* spec = every_setting().find(key);
    REQUIRE_MESSAGE(spec != nullptr, "no setting " << key);
    return *spec;
  };
  const auto words = [&](std::string_view key, const settings::Value& value) { return settings::value_in_words(spec_of(key), value); };
  CHECK(words("decompiler.display.comment_style", std::string("cplusplus")) == "C++");
  CHECK(words("appearance.theme", std::string("graphite")) == "Graphite");
  CHECK(words("input.keymap", std::string("ida")) == "IDA");
  CHECK(words("listing.hover.enabled", false) == "Off");
  CHECK(words("appearance.ui_font.size", 11.0) == "11.0 pt");
  CHECK(words("appearance.ui_font.size", 0.0) == "The system's");
  CHECK(words("decompiler.memory_limit", std::int64_t{4096}) == "4096 MiB");
  CHECK(words("decompiler.memory_limit", std::int64_t{0}) == "No limit");
  CHECK(words("ai.review.confident", std::int64_t{0}) == "0%");
  CHECK(words("listing.hover.delay", std::int64_t{500}) == "500 ms");
  CHECK(words("listing.hover.delay", std::int64_t{1500}) == "1500 ms");
  CHECK(words("decompiler.timeout", std::int64_t{30'000}) == "30 s");
  CHECK(words("ai.request.idle_timeout", std::int64_t{120'000}) == "2 min");
  CHECK(words("checksums.algorithms", settings::StringList{"crc16_ccitt", "sha3_256"}) == "CRC-16-CCITT, SHA3-256");
  CHECK(words("appearance.theme_dirs", settings::StringList{"/home/me/my_themes"}) == "/home/me/my_themes");
  CHECK(words("appearance.theme_dirs", settings::StringList{}) == "None");

  // A time is read as it's shown.
  for (const auto& [typed, ms] : {std::pair{"2 min", 120'000}, std::pair{"500 ms", 500}, std::pair{"1.5 s", 1500}, std::pair{"2m", 120'000}}) {
    const auto parsed = settings::parse_text(spec_of("ai.request.idle_timeout"), typed);
    if (ms < 1000) {
      CHECK_FALSE_MESSAGE(parsed, std::string(typed));
    } else {
      REQUIRE_MESSAGE(parsed, std::string(typed));
      CHECK(std::get<std::int64_t>(*parsed) == ms);
    }
  }
}

TEST_CASE("a list of names out of a set says which there are: all it holds by default, each once") {
  int sets = 0;
  for (const settings::Spec* spec : every_setting().all()) {
    if (spec->type != settings::Type::List || spec->enum_values.empty()) continue;
    ++sets;
    CAPTURE(spec->key);
    const std::set<std::string> known(spec->enum_values.begin(), spec->enum_values.end());
    CHECK(known.size() == spec->enum_values.size());
    std::set<std::string> titles;
    for (const std::string& item : known) titles.insert(settings::item_title(*spec, item));
    CHECK(titles.size() == known.size());  // no two with one name
    for (const std::string& item : std::get<settings::StringList>(spec->default_value)) CHECK_MESSAGE(known.contains(item), item);
  }
  CHECK(sets > 12);
  for (const char* key : {"checksums.algorithms", "compare.apply.comment_kinds", "panels.comments.kinds", "panels.functions.columns", "diff.kinds", "copy.mask"}) {
    const settings::Spec* spec = every_setting().find(key);
    REQUIRE_MESSAGE(spec != nullptr, std::string(key));
    CHECK_MESSAGE(!spec->enum_values.empty(), std::string(key));
  }
}
