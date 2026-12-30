// The GUI's Qt-free model: theme files and their tokens, keymaps, fuzzy matching, the tasks, the
// AI's surfaces.

#include <doctest/doctest.h>

#include <filesystem>
#include <fstream>
#include <functional>
#include <algorithm>
#include <cmath>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "geryon/settings/files.hh"
#include "geryon/ui_core/ai_surfaces.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/fuzzy.hh"
#include "geryon/ui_core/plurals.hh"
#include "geryon/ui_core/keymap.hh"
#include "geryon/ui_core/listing_options.hh"
#include "geryon/ui_core/looks.hh"
#include "geryon/ui_core/overlay_settings.hh"
#include "geryon/ui_core/runs.hh"
#include "geryon/ui_core/tasks.hh"
#include "geryon/ui_core/theme.hh"
#include "geryon/ui_core/ui_settings.hh"

using namespace geryon;
using namespace geryon::ui;

namespace {

std::string read_file(const std::filesystem::path& p) {
  std::ifstream in(p);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

constexpr const char* kMinimalTokens = R"(
[ui]
window = "#101010"
)";

/// A theme defining every token as `color`.
std::string full_theme(std::string_view kind, std::string_view color) {
  std::map<std::string, std::string> sections;
  for (const TokenSpec& t : token_specs()) {
    const std::string name(t.name);
    const auto dot = name.find('.');
    sections[name.substr(0, dot)] += name.substr(dot + 1) + " = \"" + std::string(color) + "\"\n";
  }
  std::string out = "[theme]\nname = \"T\"\nkind = \"" + std::string(kind) + "\"\n";
  for (const auto& [section, body] : sections) out += "[" + section + "]\n" + body;
  return out;
}

}  // namespace

TEST_CASE("colors parse as theme files write them") {
  CHECK(parse_rgba("#1a2B3c") == Rgba{0x1a, 0x2b, 0x3c, 255});
  CHECK(parse_rgba("#1a2b3c80") == Rgba{0x1a, 0x2b, 0x3c, 0x80});
  CHECK(!parse_rgba("1a2b3c"));
  CHECK(!parse_rgba("#1a2b3"));
  CHECK(!parse_rgba("#1a2b3g"));
  CHECK(format_rgba({0x1a, 0x2b, 0x3c, 255}) == "#1a2b3c");
  CHECK(format_rgba({0x1a, 0x2b, 0x3c, 0x80}) == "#1a2b3c80");
}

namespace {

/// The built-in themes, each parsed (bases before the themes that inherit them).
std::map<std::string, Theme> builtin_themes() {
  const std::filesystem::path dir = std::filesystem::path(GERYON_RESOURCES_DIR) / "themes";
  std::map<std::string, Theme> themes;
  const auto find = [&](std::string_view id) -> const Theme* {
    auto it = themes.find(std::string(id));
    return it == themes.end() ? nullptr : &it->second;
  };
  for (const char* id : {"graphite", "midnight", "ink", "paper"}) {
    auto t = Theme::parse(read_file(dir / (std::string(id) + ".toml")), id, find);
    if (!t) FAIL(id << ": " << t.error().message);
    themes.emplace(id, std::move(*t));
  }
  return themes;
}

}  // namespace

TEST_CASE("the built-in themes are Graphite, Midnight, Ink and Paper, each with every token") {
  const std::filesystem::path dir = std::filesystem::path(GERYON_RESOURCES_DIR) / "themes";
  std::set<std::string> files;
  for (const auto& e : std::filesystem::directory_iterator(dir)) files.insert(e.path().filename().string());
  CHECK(files == std::set<std::string>{"graphite.toml", "ink.toml", "midnight.toml", "paper.toml"});

  const auto themes = builtin_themes();
  for (const auto& [id, theme] : themes) {
    CAPTURE(id);
    CHECK(theme.warnings().empty());
    auto colors = theme.resolve();
    REQUIRE(colors);
    CHECK(colors->size() == token_specs().size());
  }
  CHECK(themes.at("graphite").name() == "Graphite");
  CHECK(themes.at("graphite").kind() == Theme::Kind::Dark);
  CHECK(themes.at("midnight").kind() == Theme::Kind::Dark);
  CHECK(themes.at("ink").kind() == Theme::Kind::Dark);
  CHECK(themes.at("ink").high_contrast());
  CHECK(themes.at("paper").kind() == Theme::Kind::Light);
}

TEST_CASE("every built-in theme's text and code colors are readable on their backgrounds") {
  struct Pair {
    std::string_view fg, bg;
    double min;
  };
  // Text people read at length: 4.5 (WCAG AA). Quieter text (comments, addresses, placeholders,
  // icons): 3. Bytes are drawn faint on purpose and only need to be there.
  constexpr Pair kPairs[] = {
      {"ui.text", "ui.base", 4.5},           {"ui.window_text", "ui.window", 4.5},
      {"ui.button_text", "ui.button", 4.5},  {"ui.tooltip_text", "ui.tooltip_base", 4.5},
      {"ui.highlighted_text", "ui.highlight", 4.5}, {"ui.accent_text", "ui.accent", 4.5},
      {"ui.text", "ui.raised", 4.5},         {"ui.link", "ui.base", 4.5},
      {"code.text", "code.background", 4.5}, {"code.mnemonic", "code.background", 4.5},
      {"code.register", "code.background", 4.5}, {"code.constant", "code.background", 4.5},
      {"code.label", "code.background", 4.5}, {"code.function", "code.background", 4.5},
      {"code.string", "code.background", 4.5}, {"code.type", "code.background", 4.5},
      {"code.keyword", "code.background", 4.5}, {"code.parameter", "code.background", 4.5},
      {"code.global", "code.background", 4.5}, {"code.error", "code.background", 4.5},
      {"code.text", "code.current_line", 4.5}, {"code.text", "code.selection", 4.5},
      {"ui.ai", "code.background", 4.5},
      {"code.comment", "code.background", 3}, {"code.address", "code.background", 3},
      {"ui.placeholder_text", "ui.base", 3}, {"ui.status_text", "ui.status_bar", 3},
      {"ui.rail_icon", "ui.rail", 3},        {"ui.icon", "ui.panel", 3},
      {"ui.error", "ui.base", 3},            {"ui.warning", "ui.base", 3},
      {"ui.success", "ui.base", 3},          {"ui.accent", "ui.base", 3},
      {"code.bytes", "code.background", 1.8},
  };
  for (const auto& [id, theme] : builtin_themes()) {
    const auto colors = theme.resolve();
    REQUIRE(colors);
    for (const Pair& p : kPairs) {
      const double c = contrast(colors->at(std::string(p.fg)), colors->at(std::string(p.bg)));
      CHECK_MESSAGE(c >= p.min, id << ": " << p.fg << " on " << p.bg << " is " << c << ", under " << p.min);
    }
  }
}

TEST_CASE("in every built-in theme code stays readable on a selection, a match and the current line") {
  for (const auto& [id, theme] : builtin_themes()) {
    const auto colors = theme.resolve();
    REQUIRE(colors);
    for (const std::string_view ground : {"code.selection", "code.current_line", "listing.find_match", "listing.find_current"}) {
      for (const auto& [token, color] : *colors) {
        const bool text = token.starts_with("code.") && token != "code.background" && token != "code.selection" && token != "code.current_line";
        if (!text && !token.starts_with("listing.comment") && token != "listing.address" && token != "listing.bytes" && token != "decompiler.comment") continue;
        const double least = token.ends_with(".bytes") ? 2.5 : 3;
        const double c = contrast(on_ground(color, colors->at(std::string(ground)), colors->at("code.text")), colors->at(std::string(ground)));
        CHECK_MESSAGE(c >= least, id << ": " << token << " on " << ground << " is " << c << ", under " << least);
      }
    }
  }
}

TEST_CASE("in every built-in theme code stays readable under each overlay, and the overlay is seen") {
  settings::Registry registry;
  REQUIRE(register_overlay_settings(registry));
  settings::Store store(registry);
  const double share = store.get(keys::overlays_opacity);
  for (const auto& [id, theme] : builtin_themes()) {
    const auto colors = theme.resolve();
    REQUIRE(colors);
    const Rgba page = colors->at("code.background"), text = colors->at("code.text");
    for (const auto& [layer, over] : *colors) {
      if (!layer.starts_with("overlay.")) continue;
      const Rgba ground = mixed(Rgba{over.r, over.g, over.b, 255}, page, share);
      CHECK_MESSAGE(contrast(ground, page) >= 1.03, id << ": " << layer << " can't be told from the page");
      CHECK_MESSAGE(contrast(text, ground) >= 4.5, id << ": code.text on " << layer << " is " << contrast(text, ground));
      // Thin enough that a quiet text reads on it in its own color.
      const double quiet = contrast(colors->at("ui.secondary_text"), ground);
      CHECK_MESSAGE(quiet >= 4.5, id << ": ui.secondary_text on " << layer << " is " << quiet);
      for (const auto& [token, color] : *colors) {
        const bool code = token.starts_with("code.") && token != "code.background" && token != "code.selection" && token != "code.current_line";
        if (!code && !token.starts_with("listing.comment") && token != "listing.address" && token != "listing.bytes" && token != "decompiler.comment") continue;
        const double least = token.ends_with(".bytes") ? 2.5 : 3;
        const double c = contrast(on_ground(color, ground, text), ground);
        CHECK_MESSAGE(c >= least, id << ": " << token << " on " << layer << " is " << c << ", under " << least);
      }
    }
  }
}

TEST_CASE("a color made legible reads on any background, and is left alone where it did") {
  for (int v = 0; v < 256; v += 15) {
    const auto g = static_cast<std::uint8_t>(v);
    for (const Rgba color : {Rgba{0x6f, 0xd3, 0xff, 255}, Rgba{0xff, 0x78, 0x00, 255}, Rgba{0x00, 0x00, 0x80, 255}, Rgba{g, g, g, 255}}) {
      const Rgba ground{g, g, g, 255};
      const Rgba made = legible(color, ground);
      CHECK(contrast(made, ground) >= 4.45);  // rounded to whole steps of a color
      if (contrast(color, ground) >= 4.5) CHECK(made == color);
    }
  }
}

TEST_CASE("in every built-in theme the Assistant's color is its own") {
  // Anything in the Assistant's color is the model's, so no code color may look like it.
  const auto distance = [](Rgba a, Rgba b) {
    const auto d = [](int x, int y) { return double(x - y) * double(x - y); };
    return std::sqrt(d(a.r, b.r) + d(a.g, b.g) + d(a.b, b.b));
  };
  for (const auto& [id, theme] : builtin_themes()) {
    const auto colors = theme.resolve();
    REQUIRE(colors);
    const Rgba ai = colors->at("ui.ai");
    for (std::string_view token : {"code.mnemonic", "code.register", "code.constant", "code.label", "code.function",
                                   "code.string", "code.type", "code.keyword", "code.parameter", "code.global",
                                   "code.error", "ui.accent", "ui.error"}) {
      CHECK_MESSAGE(distance(colors->at(std::string(token)), ai) >= 60, id << ": " << token << " is too near ui.ai");
    }
  }
}

TEST_CASE("a theme that isn't there is replaced by the built-in theme of its kind") {
  for (std::string_view gone : {"light", "light-high-contrast", "ghidra-classic-light", "my-light"}) {
    CHECK(fallback_theme_id(gone) == "paper");
  }
  for (std::string_view gone : {"dark", "dark-high-contrast", "ghidra-classic-dark", "solarized", ""}) {
    CHECK(fallback_theme_id(gone) == "graphite");
  }
}

TEST_CASE("radii follow the card's: 4, 7, 10 and 14 at the default, all square at 0") {
  CHECK(radii_for(10) == Radii{4, 7, 10, 14});
  CHECK(radii_for(0) == Radii{0, 0, 0, 0});
  CHECK(radii_for(-3) == Radii{0, 0, 0, 0});
  const Radii big = radii_for(16);
  CHECK(big.small < big.control);
  CHECK(big.control < big.card);
  CHECK(big.card < big.dialog);
}

TEST_CASE("spacing is six steps on a 4 px grid; rows and text have fixed scales") {
  for (int s : kSpacing) CHECK(s % 4 == 0);
  CHECK(std::is_sorted(kSpacing.begin(), kSpacing.end()));
  CHECK(space(Space::M) == 12);
  CHECK(row_height(Density::Compact) < row_height(Density::Regular));
  CHECK(row_height(Density::Regular) < row_height(Density::Comfortable));
  CHECK(text_style(TextRole::Title).scale > text_style(TextRole::Heading).scale);
  CHECK(text_style(TextRole::Heading).scale > text_style(TextRole::Body).scale);
  CHECK(text_style(TextRole::Strong).weight > text_style(TextRole::Body).weight);
  CHECK(text_style(TextRole::Label).caps);
  CHECK(motion_ms(Motion::Instant) == 0);
  CHECK(motion_ms(Motion::Emphasis) <= 220);
}

TEST_CASE("references resolve after overrides") {
  // Every built-in theme writes focus_border = "@ui.accent", so it follows the system accent.
  const std::string text = full_theme("dark", "#000000");
  std::string edited = text;
  const std::string from = "focus_border = \"#000000\"";
  edited.replace(edited.find(from), from.size(), "focus_border = \"@ui.accent\"");
  auto u = Theme::parse(edited, "u");
  REQUIRE(u);
  auto plain = u->resolve();
  REQUIRE(plain);
  CHECK(plain->at("ui.focus_border") == Rgba{0, 0, 0, 255});
  auto system = u->resolve({{"ui.accent", Rgba{0x12, 0x34, 0x56, 255}}});
  REQUIRE(system);
  CHECK(system->at("ui.accent") == Rgba{0x12, 0x34, 0x56, 255});
  CHECK(system->at("ui.focus_border") == Rgba{0x12, 0x34, 0x56, 255});
}

TEST_CASE("bad themes are refused with the reason") {
  const auto error_of = [](const std::string& text) {
    auto t = Theme::parse(text, "bad");
    REQUIRE(!t);
    return t.error().message;
  };
  CHECK(error_of("[ui]\nwindow = \"#000000\"\n").find("no [theme] table") != std::string::npos);
  CHECK(error_of(std::string("[theme]\nkind = \"dark\"\n") + kMinimalTokens).find("missing tokens") != std::string::npos);
  CHECK(error_of("[theme]\nkind = \"gray\"\n").find("kind must be") != std::string::npos);
  CHECK(error_of("[theme]\nkind = \"dark\"\ninherits = \"nope\"\n").find("unknown theme nope") != std::string::npos);
  CHECK(error_of("not = [toml").find("theme bad") != std::string::npos);

  std::string text = full_theme("dark", "#000000");
  const std::string from = "window = \"#000000\"";
  std::string bad_color = text;
  bad_color.replace(bad_color.find(from), from.size(), "window = \"black\"");
  CHECK(error_of(bad_color).find("is not #RRGGBB") != std::string::npos);
  std::string bad_ref = text;
  bad_ref.replace(bad_ref.find(from), from.size(), "window = \"@nowhere\"");
  CHECK(error_of(bad_ref).find("unknown nowhere") != std::string::npos);
  std::string cycle = text;
  cycle.replace(cycle.find(from), from.size(), "window = \"@ui.window\"");
  CHECK(error_of(cycle).find("refers to itself") != std::string::npos);
}

TEST_CASE("a theme written before a token was added takes the token's fallback") {
  std::string text = full_theme("dark", "#000000");
  const std::string line = "control_border = \"#000000\"\n";
  REQUIRE(text.find(line) != std::string::npos);
  text.erase(text.find(line), line.size());
  const std::string border = "\nborder = \"#000000\"";
  const auto at = text.find(border, text.find("[ui]\n"));
  REQUIRE(at != std::string::npos);
  text.replace(at, border.size(), "\nborder = \"#123456\"");
  auto t = Theme::parse(text, "old");
  REQUIRE_MESSAGE(t, (t ? "" : t.error().message));
  CHECK(t->warnings().empty());
  auto colors = t->resolve();
  REQUIRE(colors);
  CHECK(colors->at("ui.control_border") == Rgba{0x12, 0x34, 0x56, 255});  // its fallback, @ui.border
}

TEST_CASE("a theme's [styles] set its tokens' text bold or italic, inherited") {
  const std::string base = full_theme("dark", "#000000") + "[styles]\n\"listing.label\" = \"bold\"\n\"listing.comment_eol\" = \"italic\"\n";
  auto b = Theme::parse(base, "b");
  REQUIRE_MESSAGE(b, (b ? "" : b.error().message));
  CHECK(b->warnings().empty());
  CHECK(b->style("listing.label") == Theme::Style{true, false});
  CHECK(b->style("listing.comment_eol") == Theme::Style{false, true});
  CHECK(b->style("listing.mnemonic") == Theme::Style{});  // unset: plain
  // Comments are said once, for the code everywhere; a view's own say otherwise.
  auto slanted = Theme::parse(full_theme("dark", "#000000") + "[styles]\n\"code.comment\" = \"italic\"\n\"listing.comment_plate\" = \"plain\"\n", "s");
  REQUIRE(slanted);
  CHECK(slanted->style("listing.comment_eol") == Theme::Style{false, true});
  CHECK(slanted->style("decompiler.comment") == Theme::Style{false, true});
  CHECK(slanted->style("listing.comment_plate") == Theme::Style{});
  const auto find = [&](std::string_view id) -> const Theme* { return id == "b" ? &*b : nullptr; };
  // The table form as well as the quoted keys.
  auto child = Theme::parse("[theme]\ninherits = \"b\"\n[styles.listing]\nlabel = \"plain\"\nmnemonic = \"bold italic\"\n", "c", find);
  REQUIRE_MESSAGE(child, (child ? "" : child.error().message));
  CHECK(child->style("listing.label") == Theme::Style{});
  CHECK(child->style("listing.comment_eol") == Theme::Style{false, true});
  CHECK(child->style("listing.mnemonic") == Theme::Style{true, true});
  auto bad = Theme::parse(full_theme("dark", "#000000") + "[styles]\n\"listing.label\" = \"heavy\"\n", "x");
  REQUIRE_FALSE(bad);
  CHECK(bad.error().message.find("must be \"plain\"") != std::string::npos);
  auto unknown = Theme::parse(full_theme("dark", "#000000") + "[styles]\n\"listing.nothing\" = \"bold\"\n", "y");
  REQUIRE(unknown);
  CHECK(unknown->warnings() == std::vector<std::string>{"styles: unknown token listing.nothing"});
}

TEST_CASE("a token renamed is set, referred to and styled by the name it had") {
  CHECK(current_token_name("graph.call_centre") == "graph.call_center");
  CHECK(current_token_name("tint.grey") == "tint.gray");
  CHECK(current_token_name("tint.gray") == "tint.gray");
  // A theme written before: its own color under the old name, another token referring to it, a style.
  std::string text = full_theme("dark", "#000000");
  const std::string center = "\ncall_center = \"#000000\"", gray = "\ngray = \"#000000\"";
  REQUIRE(text.find(center) != std::string::npos);
  REQUIRE(text.find(gray) != std::string::npos);
  text.replace(text.find(center), center.size(), "\ncall_centre = \"#123456\"");
  text.replace(text.find(gray), gray.size(), "\ngrey = \"@graph.call_centre\"");
  text += "[styles]\n\"graph.call_centre\" = \"bold\"\n";
  auto old = Theme::parse(text, "old");
  REQUIRE_MESSAGE(old, (old ? "" : old.error().message));
  CHECK(old->warnings().empty());
  auto colors = old->resolve();
  REQUIRE(colors);
  CHECK(colors->at("graph.call_center") == Rgba{0x12, 0x34, 0x56, 255});
  CHECK(colors->at("tint.gray") == Rgba{0x12, 0x34, 0x56, 255});
  CHECK_FALSE(colors->contains("graph.call_centre"));
  CHECK(old->style("graph.call_center") == Theme::Style{true, false});
  CHECK(old->style("graph.call_centre") == Theme::Style{true, false});
  // Over an inherited theme's; and a file naming both, by the name it has now.
  const auto find = [&](std::string_view id) -> const Theme* { return id == "old" ? &*old : nullptr; };
  auto child = Theme::parse("[theme]\ninherits = \"old\"\n[graph]\ncall_centre = \"#abcdef\"\n", "child", find);
  REQUIRE_MESSAGE(child, (child ? "" : child.error().message));
  CHECK(child->resolve()->at("graph.call_center") == Rgba{0xab, 0xcd, 0xef, 255});
  auto both = Theme::parse("[theme]\ninherits = \"old\"\n[graph]\ncall_center = \"#010203\"\ncall_centre = \"#abcdef\"\n", "both", find);
  REQUIRE_MESSAGE(both, (both ? "" : both.error().message));
  CHECK(both->resolve()->at("graph.call_center") == Rgba{0x01, 0x02, 0x03, 255});
}

TEST_CASE("unknown tables and tokens load with a warning, for themes from newer releases") {
  std::string text = full_theme("light", "#ffffff") + "[ui2]\nx = \"#000000\"\n";
  text.insert(text.find("[ui]\n") + 5, "future = \"#000000\"\n");
  auto t = Theme::parse(text, "t");
  REQUIRE(t);
  REQUIRE(t->warnings().size() == 2);
  CHECK(t->warnings()[0] == "unknown table [ui2]");
  CHECK(t->warnings()[1] == "unknown token ui.future");
}

TEST_CASE("the keymap presets share Geryon's own keys and differ where the tools do") {
  const std::filesystem::path dir = std::filesystem::path(GERYON_RESOURCES_DIR) / "keymaps";
  std::map<std::string, Keymap> maps;
  const auto find = [&](std::string_view id) -> const Keymap* {
    auto it = maps.find(std::string(id));
    return it == maps.end() ? nullptr : &it->second;
  };
  for (const char* id : {"_common", "ghidra", "ida", "binary-ninja"}) {
    CAPTURE(id);
    auto k = Keymap::parse(read_file(dir / (std::string(id) + ".toml")), id, find);
    REQUIRE_MESSAGE(k, (k ? "" : k.error().message));
    maps.emplace(id, std::move(*k));
  }
  for (const char* id : {"ghidra", "ida", "binary-ninja"}) {
    CAPTURE(id);
    CHECK(maps.at(id).bindings().at("app.quit") == std::vector<std::string>{"Ctrl+Q"});
    CHECK(maps.at(id).bindings().contains("app.command_palette"));
  }
  CHECK(maps.at("ghidra").bindings().at("app.go_to") == std::vector<std::string>{"G", "Ctrl+P"});
  CHECK(maps.at("binary-ninja").bindings().at("app.command_palette") == std::vector<std::string>{"Ctrl+P"});
  CHECK(maps.at("ida").name() == "IDA");
}

TEST_CASE("the user's bindings replace the preset's command by command") {
  auto base = Keymap::parse("[keymap]\nname = \"K\"\n[bindings]\n\"a.one\" = [\"Ctrl+1\"]\n\"a.two\" = [\"Ctrl+2\"]\n", "k");
  REQUIRE(base);
  auto user = parse_bindings("[bindings]\n\"a.one\" = [\"Alt+1\", \"G, G\"]\n\"a.two\" = []\n", "keybindings.toml");
  REQUIRE(user);
  const Keymap k = base->with(*user);
  CHECK(k.bindings().at("a.one") == std::vector<std::string>{"Alt+1", "G, G"});
  CHECK(k.bindings().at("a.two").empty());
  // What the keymap editor writes reads back the same.
  auto again = parse_bindings(render_bindings(*user), "again");
  REQUIRE(again);
  CHECK(*again == *user);
}

TEST_CASE("mouse bindings inherit like keys, and users' entries layer on top") {
  auto base = Keymap::parse("[keymap]\nname = \"B\"\n[mouse.listing]\nLeftDoubleClick = \"a.follow\"\nBackClick = \"a.back\"\n", "base");
  REQUIRE(base);
  const auto find = [&](std::string_view id) -> const Keymap* { return id == "base" ? &*base : nullptr; };
  auto child = Keymap::parse("[keymap]\ninherits = \"base\"\n[mouse.listing]\nBackClick = \"a.other\"\nMiddleClick = \"a.pin\"\n", "child", find);
  REQUIRE(child);
  const MouseBindings& m = child->mouse().at("listing");
  CHECK(m.at("LeftDoubleClick") == "a.follow");
  CHECK(m.at("BackClick") == "a.other");
  CHECK(m.at("MiddleClick") == "a.pin");

  MouseBindings mine = with_mouse_entries(m, {"Alt+LeftClick=a.mine", "BackClick=", "BackClick", "=a.none"});
  CHECK(mine.at("Alt+LeftClick") == "a.mine");
  CHECK_FALSE(mine.contains("BackClick"));
  CHECK(mine.size() == 3);
  // What's stored is only what changed, and it gives the same table back.
  const auto entries = mouse_entries(m, mine);
  CHECK(entries == std::vector<std::string>{"BackClick=", "Alt+LeftClick=a.mine"});
  CHECK(with_mouse_entries(m, entries) == mine);
  CHECK(mouse_entries(m, m).empty());

  CHECK(Keymap::parse("[keymap]\n[mouse]\nlisting = 1\n", "k").error().message.find("must be a table") != std::string::npos);
  CHECK(Keymap::parse("[keymap]\n[mouse.listing]\nMiddleClick = 1\n", "k").error().message.find("command id") != std::string::npos);
}

TEST_CASE("a command renamed is bound, and its gesture run, by the id it had") {
  CHECK(current_command_id("graph.call_graph.centre") == "graph.call_graph.center");
  CHECK(current_command_id("nav.next_unlabelled") == "nav.next_unlabeled");
  CHECK(current_command_id("ai.action.summarise") == "ai.action.summarize");
  CHECK(current_command_id("settings.toggle.data_types.editor.colours") == "settings.toggle.data_types.editor.colors");
  CHECK(current_command_id("settings.set.graph.calls.double_click.centre") == "settings.set.graph.calls.double_click.center");
  CHECK(current_command_id("graph.call_graph.center") == "graph.call_graph.center");
  CHECK(current_command_id("app.quit") == "app.quit");
  // Two that became one: the keys of both are its.
  auto merged = Keymap::parse("[keymap]\nname = \"M\"\n[bindings]\n\"decompiler.pin_highlight\" = [\"Ctrl+1\"]\n\"listing.pin_highlight\" = [\"Ctrl+2\"]\n", "m");
  REQUIRE(merged);
  CHECK(merged->bindings().at("code.pin_highlight") == std::vector<std::string>{"Ctrl+1", "Ctrl+2"});
  CHECK(merged->bindings().size() == 1);
  // A keymap and the user's bindings naming the old ids bind the commands' ids now.
  auto base = Keymap::parse("[keymap]\nname = \"K\"\n[bindings]\n\"data_types.favourite\" = [\"Ctrl+1\"]\n"
                            "[mouse.listing]\nMiddleClick = \"graph.ai.summarise\"\n",
                            "k");
  REQUIRE(base);
  CHECK(base->bindings().at("data_types.favorite") == std::vector<std::string>{"Ctrl+1"});
  CHECK_FALSE(base->bindings().contains("data_types.favourite"));
  CHECK(base->mouse().at("listing").at("MiddleClick") == "graph.ai.summarize");
  auto user = parse_bindings("[bindings]\n\"nav.next_unlabelled\" = [\"Alt+U\"]\n\"data_types.favourite\" = [\"Alt+F\"]\n"
                             "\"data_types.favorite\" = [\"Alt+V\"]\n",
                             "keybindings.toml");
  REQUIRE(user);
  CHECK(*user == Bindings{{"data_types.favorite", {"Alt+V"}}, {"nav.next_unlabeled", {"Alt+U"}}});  // the id it has now wins
  const Keymap k = base->with(*user);
  CHECK(k.bindings().at("data_types.favorite") == std::vector<std::string>{"Alt+V"});
  CHECK(k.bindings().at("nav.next_unlabeled") == std::vector<std::string>{"Alt+U"});
  // The user's gestures, as input.mouse.<view> keeps them.
  const MouseBindings mine = with_mouse_entries({}, {"Alt+LeftClick=graph.call_graph.centre"});
  CHECK(mine.at("Alt+LeftClick") == "graph.call_graph.center");
}

TEST_CASE("bad keymaps are refused with the reason") {
  CHECK(Keymap::parse("[bindings]\n", "k").error().message.find("no [keymap] table") != std::string::npos);
  CHECK(Keymap::parse("[keymap]\ninherits = \"x\"\n", "k").error().message.find("unknown keymap x") != std::string::npos);
  CHECK(parse_bindings("[bindings]\n\"a.b\" = \"Ctrl+B\"\n", "f").error().message.find("must be a list") != std::string::npos);
  CHECK(parse_bindings("[bindings]\n\"a.b\" = [1]\n", "f").error().message.find("list of strings") != std::string::npos);
  // Not the abort that toml++ gives malformed table headers by itself.
  for (const char* bad : {"[[[", "[!]", "[.a]"}) {
    CAPTURE(bad);
    CHECK_FALSE(Keymap::parse(bad, "k"));
    CHECK_FALSE(parse_bindings(bad, "f"));
    CHECK_FALSE(Theme::parse(bad, "t"));
  }
}

TEST_CASE("fuzzy matching ranks word starts and runs") {
  auto cp = fuzzy_match("cp", "Command Palette");
  REQUIRE(cp);
  CHECK(cp->positions == std::vector<int>{0, 8});
  CHECK(fuzzy_match("ZIN", "Zoom In"));
  CHECK(fuzzy_match("zoom in", "Zoom In"));
  CHECK(!fuzzy_match("zq", "Zoom In"));
  CHECK(fuzzy_match("", "anything")->score == 0);
  // A run from a word start beats the same letters mid-word.
  CHECK(fuzzy_match("set", "Settings")->score > fuzzy_match("set", "Reset Zoom")->score);
  // camelCase and dotted ids count as words.
  auto id = fuzzy_match("gt", "app.goTo");
  REQUIRE(id);
  CHECK(id->positions == std::vector<int>{4, 6});
}

TEST_CASE("the name typed in full comes first, then what starts with it, then its words") {
  // The names as a list holds them, best first for what's typed.
  const auto ranked = [](std::string_view typed, std::vector<std::string> names) {
    std::vector<std::pair<int, std::string>> found;
    for (std::string& name : names) {
      if (const auto m = fuzzy_match(typed, name)) found.emplace_back(m->score, std::move(name));
    }
    std::ranges::stable_sort(found, std::greater<>{}, &std::pair<int, std::string>::first);
    std::vector<std::string> out;
    for (auto& [score, name] : found) out.push_back(std::move(name));
    return out;
  };
  using Names = std::vector<std::string>;
  CHECK(ranked("main", {"max_input_history", "rl_domain", "__libc_start_main", "main_loop", "main"}) ==
        Names{"main", "main_loop", "__libc_start_main", "rl_domain", "max_input_history"});
  CHECK(ranked("find", {"New Function ID Database", "Find Next", "Find"}) == Names{"Find", "Find Next", "New Function ID Database"});
  CHECK(ranked("undo", {"Undo Stack Edit", "Set: Underline of guessed names", "Undo"}).front() == "Undo");
  // However many letters are typed, words that begin with them don't add up to more.
  CHECK(ranked("initialize", {"i_n_i_t_i_a_l_i_z_e_x", "deinitialize"}).front() == "deinitialize");
  // A name's own part counts as the name, its namespace and a template's arguments don't.
  CHECK(own_part("std::vector<zoo::Animal*,_std::allocator<zoo::Animal*>>::push_back") == 57);
  CHECK(own_part("zoo::Duck::~Duck") == 11);
  CHECK(own_part("zoo::operator<") == 5);
  CHECK(own_part("std::vector<zoo::Animal*>") == 5);
  CHECK(own_part("main") == 0);
  CHECK(ranked("push_back", {"push_back_unchecked", "std::vector<int>::push_back"}).front() == "std::vector<int>::push_back");
  using Fit = FuzzyMatch::Fit;
  CHECK(fuzzy_match("push", "std::vector<int>::push_back")->fit == Fit::Start);
  CHECK(fuzzy_match("read", "Toggle: Read-only memory")->fit == Fit::Word);
  CHECK(fuzzy_match("read", "Toggle Threads Panel")->fit == Fit::Inside);
  CHECK(fuzzy_match("zin", "Zoom In")->fit == Fit::Letters);
  CHECK(fuzzy_match("undrline", "Set: Underline")->fit == Fit::Letters);
  // Letters found anywhere are told apart: a list leaves them out once it has better.
  CHECK(fuzzy_match("read", "Remove Signature Override")->fit == Fit::Loose);
  CHECK(fuzzy_match("tag", "Toggle: Audit log")->fit == Fit::Loose);
  // A word's start isn't taken where the letters after it would be lost.
  CHECK(fuzzy_match("abc", "abxc_b"));
  CHECK(fuzzy_match("find next", "Find Next")->fit == Fit::Whole);
}

TEST_CASE("the listing's field options are settings, at user, project and program scope") {
  settings::Registry reg;
  REQUIRE(ui::register_listing_options(reg));
  std::set<std::string_view> keys;
  for (const ui::ListingOption& o : ui::listing_options()) {
    CAPTURE(o.key);
    CHECK(keys.insert(o.key).second);
    CHECK(o.key.starts_with("listing."));
    CHECK_FALSE(o.ghidra.empty());
    CHECK_FALSE(o.doc.empty());
    const settings::Spec* spec = reg.find(o.key);
    REQUIRE(spec != nullptr);
    CHECK(spec->category == "Listing Fields");
    CHECK(spec->ghidra_option == o.ghidra);
    CHECK(spec->scopes.contains(settings::Scope::Program));
    if (o.kind == ui::ListingOption::Kind::Choice) {
      // The default is one of its choices, by Geryon's name.
      CHECK(std::ranges::any_of(o.choices, [&](const auto& c) { return c.first == o.fallback; }));
    }
  }
  // The P-code pair have settings of their own already.
  CHECK_FALSE(keys.contains("listing.pcode.raw"));

  settings::Store store(reg);
  const auto option = [](std::string_view key) {
    return *std::ranges::find_if(ui::listing_options(), [&](const ui::ListingOption& o) { return o.key == key; });
  };
  const settings::Context here{.program = "prog"};
  // As Ghidra's options write it: a choice by Ghidra's name.
  CHECK(ui::listing_option_value(option("listing.xrefs.sort"), store, here) == "Address");
  REQUIRE(store.set("listing.xrefs.sort", std::string("type"), settings::Scope::User));
  CHECK(ui::listing_option_value(option("listing.xrefs.sort"), store, here) == "Type");
  // A program's own value wins over the user's.
  REQUIRE(store.set("listing.address.show_block_name", true, settings::Scope::User));
  REQUIRE(store.set("listing.address.show_block_name", false, settings::Scope::Program, "prog"));
  CHECK(ui::listing_option_value(option("listing.address.show_block_name"), store, here) == "false");
  CHECK(ui::listing_option_value(option("listing.address.show_block_name"), store, settings::Context{.program = "other"}) == "true");
  REQUIRE(store.set("listing.xrefs.max", std::int64_t{3}, settings::Scope::User));
  CHECK(ui::listing_option_value(option("listing.xrefs.max"), store, here) == "3");
}

TEST_CASE("settings renamed are read from a file under the keys and values they had") {
  settings::Registry reg;
  REQUIRE(ui::register_settings(reg));
  const settings::ParsedLayer parsed = settings::parse_layer(
      "[checks]\nanalysed_threshold = 0.5\n[data_types]\nfavourites = [\"BuiltInTypes:/byte\"]\n[data_types.editor]\ncolours = false\n", "settings.toml",
      settings::Scope::User, reg, false);
  CHECK(parsed.layer.unknown.empty());
  CHECK(parsed.layer.values.size() == 3);
  CHECK(parsed.diagnostics.size() == 3);  // each one "renamed to" its key now
  settings::Store store(reg);
  store.replace_layers(settings::Scope::User, {}, {parsed.layer});
  CHECK(store.get(ui::keys::checks_analyzed_threshold) == 0.5);
  CHECK(store.get(ui::keys::data_types_favorites) == settings::StringList{"BuiltInTypes:/byte"});
  CHECK_FALSE(store.get(ui::keys::type_editor_colors));
  CHECK(ui::keys::checks_analyzed_threshold.name == std::string_view("checks.analyzed_threshold"));
  CHECK(ui::keys::data_types_favorites.name == std::string_view("data_types.favorites"));
  CHECK(ui::keys::type_editor_colors.name == std::string_view("data_types.editor.colors"));
  // A setting set by its old key is the one it names now.
  REQUIRE(store.set("checks.analysed_threshold", 0.25, settings::Scope::User));
  CHECK(store.get(ui::keys::checks_analyzed_threshold) == 0.25);
  // A value renamed is read, and set, as the one it is now.
  const settings::ParsedLayer value = settings::parse_layer("[graph.calls]\ndouble_click = \"centre\"\n", "settings.toml", settings::Scope::User, reg, false);
  CHECK(value.diagnostics.empty());
  store.replace_layers(settings::Scope::User, {}, {value.layer});
  CHECK(store.get(ui::keys::graph_calls_double_click) == "center");
  REQUIRE(store.set("graph.calls.double_click", std::string("centre"), settings::Scope::User));
  CHECK(store.get(ui::keys::graph_calls_double_click) == "center");
}

TEST_CASE("Field Settings… opens at the field's own options") {
  CHECK(ui::listing_field_settings("Operands") == "listing.operands.");
  CHECK(ui::listing_field_settings("EOL Comment") == "listing.eol.");
  CHECK(ui::listing_field_settings("XRef Header") == "listing.xrefs.");
  CHECK(ui::listing_field_settings("Memory Block Start") == "listing.");
  // Each prefix has settings under it (the P-code field's are the P-code pair).
  for (std::string_view field : {"Address", "Bytes", "EOL Comment", "Field Name", "Function Signature", "Label", "Mnemonic", "Operands",
                                 "Plate Comment", "Post-Comment", "Pre-Comment", "Register", "Source Map", "XRef", "Separator"}) {
    CAPTURE(field);
    const std::string_view prefix = ui::listing_field_settings(field);
    CHECK(std::ranges::any_of(ui::listing_options(), [&](const ui::ListingOption& o) { return o.key.starts_with(prefix); }));
  }
}

TEST_CASE("text on a color that isn't the theme's stays readable") {
  const Rgba ink{0x06, 0x20, 0x2e, 255};
  CHECK(readable_on(Rgba{0x6f, 0xd3, 0xff, 255}, ink) == ink);  // the theme's own pair
  // Every gray, the hardest case (black and white both read at about 4.6 on a mid gray), and a
  // desktop's slate accent.
  for (int v = 0; v < 256; v += 5) {
    const Rgba gray{static_cast<std::uint8_t>(v), static_cast<std::uint8_t>(v), static_cast<std::uint8_t>(v), 255};
    CHECK(contrast(gray, readable_on(gray, ink)) >= 4.5);
  }
  CHECK(contrast(Rgba{0x6f, 0x83, 0x96, 255}, readable_on(Rgba{0x6f, 0x83, 0x96, 255}, ink)) >= 4.5);
}

namespace {

/// A registry on a clock the test moves.
struct Clocked {
  TaskRegistry tasks;
  TaskClock::time_point at{std::chrono::seconds(1000)};
  Clocked() { tasks.set_clock([this] { return at; }); }
  void wait(double seconds) { at += std::chrono::duration_cast<TaskClock::duration>(std::chrono::duration<double>(seconds)); }
};

Task named(TaskKind kind, std::string title, TaskState state = TaskState::Running, std::string subject = {}) {
  Task t;
  t.kind = kind;
  t.title = std::move(title);
  t.state = state;
  t.subject = std::move(subject);
  return t;
}

}  // namespace

TEST_CASE("a task runs, says how far it is, and is kept with its result until dismissed") {
  Clocked c;
  std::vector<std::pair<TaskRegistry::Id, TaskRegistry::Change>> heard;
  auto sub = c.tasks.subscribe([&](TaskRegistry::Id id, TaskRegistry::Change change) { heard.emplace_back(id, change); });
  const auto id = c.tasks.add(named(TaskKind::Import, "Importing ls", TaskState::Queued));
  REQUIRE(heard.size() == 1);
  CHECK(heard[0].second == TaskRegistry::Change::Added);
  CHECK(c.tasks.find(id)->state == TaskState::Queued);
  CHECK_FALSE(c.tasks.find(id)->fraction());
  CHECK(c.tasks.unfinished() == 1);

  c.wait(2);
  c.tasks.progress(id, 3, 12, "ls");  // the first word of progress starts it
  const Task* t = c.tasks.find(id);
  CHECK(t->state == TaskState::Running);
  CHECK(t->started == c.at);
  REQUIRE(t->fraction());
  CHECK(*t->fraction() == doctest::Approx(0.25));
  CHECK(t->status == "ls");

  c.wait(5);
  c.tasks.finish(id, TaskState::Succeeded, "12 files");
  t = c.tasks.find(id);
  CHECK(t->state == TaskState::Succeeded);
  CHECK(t->ended - t->started == std::chrono::seconds(5));
  CHECK(t->result == "12 files");
  CHECK(c.tasks.unfinished() == 0);
  CHECK(c.tasks.busiest() == nullptr);

  c.tasks.dismiss(id);
  CHECK(c.tasks.find(id) == nullptr);
  CHECK(heard.back() == std::pair{id, TaskRegistry::Change::Removed});
  sub.reset();
  c.tasks.add(named(TaskKind::Other, "unheard"));
  CHECK(heard.back().second == TaskRegistry::Change::Removed);

  // A subscription may outlive its registry.
  TaskRegistry::Subscription outlives;
  {
    TaskRegistry gone;
    outlives = gone.subscribe([](TaskRegistry::Id, TaskRegistry::Change) {});
  }
  outlives.reset();
}

TEST_CASE("a task's stages: a new name closes the last, and one that comes round again adds to its time") {
  Clocked c;
  const auto id = c.tasks.add(named(TaskKind::Analysis, "Analyzing ls", TaskState::Queued, "/ls"));
  c.tasks.step(id, "Disassemble Entry Points");
  c.wait(1.5);
  c.tasks.step(id, "Function Start Search", 0, 40);
  c.wait(1);
  c.tasks.step(id, "Function Start Search", 10, 40);
  const Task* t = c.tasks.find(id);
  REQUIRE(t->steps.size() == 2);
  CHECK(t->steps[0].over);
  CHECK(t->steps[0].time(c.at) == std::chrono::milliseconds(1500));
  REQUIRE(t->current_step() != nullptr);
  CHECK(t->current_step()->name == "Function Start Search");
  CHECK(t->status == "Function Start Search");
  REQUIRE(t->fraction());  // no count for the whole: the stage's
  CHECK(*t->fraction() == doctest::Approx(0.25));

  c.wait(1);
  c.tasks.step(id, "Disassemble Entry Points");  // again: moved to the end, its time going on
  t = c.tasks.find(id);
  REQUIRE(t->steps.size() == 2);
  CHECK(t->steps[0].name == "Function Start Search");
  CHECK(t->steps[0].time(c.at) == std::chrono::seconds(2));
  c.wait(0.5);
  CHECK(t->steps[1].time(c.at) == std::chrono::seconds(2));
  CHECK_FALSE(t->fraction());

  c.tasks.finish(id, TaskState::Canceled, "Stopped");
  CHECK(c.tasks.find(id)->steps.back().over);
  CHECK(c.tasks.find(id)->steps.back().spent == std::chrono::seconds(2));
}

TEST_CASE("a task's controls: offered only where given, and only in the state they fit") {
  Clocked c;
  int canceled = 0, paused = 0, resumed = 0, acted = 0;
  TaskRegistry::Id id = 0;
  TaskRegistry::Controls controls;
  controls.cancel = [&] {
    ++canceled;
    c.tasks.finish(id, TaskState::Canceled);  // a control may change the task as it is called
  };
  controls.pause = [&] {
    ++paused;
    c.tasks.paused(id);
  };
  controls.resume = [&] {
    ++resumed;
    c.tasks.run(id);
  };
  controls.act = [&] { ++acted; };
  id = c.tasks.add(named(TaskKind::AiBatch, "Naming 40 functions"), std::move(controls));
  CHECK(c.tasks.find(id)->can_cancel);
  CHECK(c.tasks.find(id)->can_pause);
  CHECK_FALSE(c.tasks.resume(id));
  CHECK_FALSE(c.tasks.act(id));
  CHECK(c.tasks.pause(id));
  CHECK(c.tasks.find(id)->state == TaskState::Paused);
  CHECK_FALSE(c.tasks.pause(id));
  CHECK(c.tasks.resume(id));
  CHECK(c.tasks.find(id)->state == TaskState::Running);
  CHECK(c.tasks.cancel(id));
  CHECK(c.tasks.find(id)->state == TaskState::Canceled);
  CHECK_FALSE(c.tasks.find(id)->can_cancel);
  CHECK_FALSE(c.tasks.cancel(id));
  CHECK(c.tasks.act(id));
  CHECK(std::tuple{canceled, paused, resumed, acted} == std::tuple{1, 1, 1, 1});

  const auto bare = c.tasks.add(named(TaskKind::GhidraJob, "Importing in Ghidra"));
  CHECK_FALSE(c.tasks.find(bare)->can_cancel);
  CHECK_FALSE(c.tasks.find(bare)->can_pause);
  CHECK_FALSE(c.tasks.cancel(bare));
  CHECK_FALSE(c.tasks.pause(bare));
}

TEST_CASE("the list's order, the busiest task, and the newest of a kind for a subject") {
  Clocked c;
  const auto first = c.tasks.add(named(TaskKind::Analysis, "Analyzing a", TaskState::Running, "/a"));
  c.wait(1);
  const auto queued = c.tasks.add(named(TaskKind::GhidraJob, "Importing b", TaskState::Queued));
  c.wait(1);
  const auto second = c.tasks.add(named(TaskKind::Analysis, "Analyzing a again", TaskState::Running, "/a"));
  c.wait(1);
  const auto done = c.tasks.add(named(TaskKind::Export, "Exporting a"));
  c.wait(1);
  c.tasks.finish(done, TaskState::Succeeded, "1.2 MB");
  c.wait(1);
  c.tasks.finish(first, TaskState::Failed, "2 analyzers failed");
  std::vector<TaskRegistry::Id> order;
  for (const Task* t : c.tasks.tasks()) order.push_back(t->id);
  // Those still going, newest first, then those over, newest first.
  CHECK(order == std::vector<TaskRegistry::Id>{second, queued, first, done});
  CHECK(c.tasks.busiest()->id == second);  // running beats queued
  CHECK(c.tasks.latest(TaskKind::Analysis, "/a")->id == second);
  CHECK(c.tasks.latest(TaskKind::Analysis, "/b") == nullptr);
  c.tasks.finish(second, TaskState::Succeeded);
  CHECK(c.tasks.latest(TaskKind::Analysis, "/a")->id == second);  // both over: the newer
  CHECK(c.tasks.busiest()->id == queued);

  // Dismissed while running, it goes once it is over.
  c.tasks.dismiss(queued);
  REQUIRE(c.tasks.find(queued) != nullptr);
  c.tasks.finish(queued, TaskState::Succeeded);
  CHECK(c.tasks.find(queued) == nullptr);
  c.tasks.dismiss_over();
  CHECK(c.tasks.tasks().empty());
}

TEST_CASE("only so many tasks that are over are kept, the oldest going first") {
  Clocked c;
  std::vector<TaskRegistry::Id> ids;
  for (std::size_t i = 0; i < TaskRegistry::kKeptOver + 5; ++i) {
    ids.push_back(c.tasks.add(named(TaskKind::Script, "run " + std::to_string(i))));
    c.wait(1);
    c.tasks.finish(ids.back(), TaskState::Succeeded);
  }
  const auto running = c.tasks.add(named(TaskKind::Script, "still running"));
  CHECK(c.tasks.tasks().size() == TaskRegistry::kKeptOver + 1);
  CHECK(c.tasks.find(ids.front()) == nullptr);
  CHECK(c.tasks.find(ids[4]) == nullptr);
  CHECK(c.tasks.find(ids[5]) != nullptr);
  CHECK(c.tasks.find(running) != nullptr);
}

TEST_CASE("the AI's surfaces: each follows the switch from the moment it registers, and leaves as it goes") {
  AiSurfaces surfaces;
  bool chat = false;
  bool triage = false;
  auto chat_in = surfaces.add({"command:ai.chat", AiSurfaceKind::Command, [&](bool on) { chat = on; }, [&] { return chat; }});
  CHECK(chat);
  CHECK(surfaces.size() == 1);

  surfaces.set_on(false);
  CHECK_FALSE(chat);
  CHECK(surfaces.showing().empty());
  // One made while the switch is off starts off.
  triage = true;
  auto triage_in = surfaces.add({"control:triage", AiSurfaceKind::Control, [&](bool on) { triage = on; }, [&] { return triage; }});
  CHECK_FALSE(triage);

  // Something showing by itself, though the switch is off, is what a test finds.
  triage = true;
  CHECK(surfaces.showing() == std::vector<std::string>{"control:triage"});
  const std::vector<AiSurfaces::State> states = surfaces.states();
  REQUIRE(states.size() == 2);
  CHECK(states[0].id == "command:ai.chat");
  CHECK(states[0].kind == AiSurfaceKind::Command);
  CHECK_FALSE(states[0].showing);
  CHECK(states[1].showing);

  surfaces.set_on(true);
  CHECK(chat);
  triage_in.reset();
  CHECK(surfaces.size() == 1);
  // Gone: the switch no longer reaches it.
  surfaces.set_on(false);
  CHECK(triage);
  CHECK_FALSE(chat);
}

TEST_CASE("the AI's surfaces: one may come or go while the switch is being applied, and a registration may outlive the registry") {
  auto surfaces = std::make_unique<AiSurfaces>();
  std::vector<std::string> applied;
  AiSurfaces::Registration rebuilt;
  AiSurfaces::Registration doomed;
  AiSurfaces::Registration panel = surfaces->add({"panel:assistant", AiSurfaceKind::Panel, [&](bool on) {
                                                    applied.push_back(on ? "panel on" : "panel off");
                                                    if (on) return;
                                                    // A panel rebuilt as the switch goes off: its old part leaves, a new one comes.
                                                    doomed.reset();
                                                    rebuilt = surfaces->add({"control:rebuilt", AiSurfaceKind::Control, [&](bool o) { applied.push_back(o ? "rebuilt on" : "rebuilt off"); }, {}});
                                                  },
                                                  {}});
  doomed = surfaces->add({"control:doomed", AiSurfaceKind::Control, [&](bool o) { applied.push_back(o ? "doomed on" : "doomed off"); }, {}});
  applied.clear();
  surfaces->set_on(false);
  CHECK(applied == std::vector<std::string>{"panel off", "rebuilt off"});
  CHECK(surfaces->size() == 2);
  surfaces->set_on(false);  // no change, nothing applied
  CHECK(applied.size() == 2);
  // A surface without `showing` never counts as shown.
  CHECK(surfaces->showing().empty());

  surfaces.reset();
  panel.reset();
  rebuilt = {};
}

TEST_CASE("Runs: finished runs under the day they ended, for a week; a batch's grid and its pace") {
  using ui::CellState;
  // Today, yesterday, earlier this week; older isn't shown; a day ahead is today.
  CHECK(ui::run_day(2461000, 2461000) == ui::RunDay::Today);
  CHECK(ui::run_day(2461001, 2461000) == ui::RunDay::Today);
  CHECK(ui::run_day(2460999, 2461000) == ui::RunDay::Yesterday);
  CHECK(ui::run_day(2460998, 2461000) == ui::RunDay::Earlier);
  CHECK(ui::run_day(2460994, 2461000) == ui::RunDay::Earlier);
  CHECK(ui::run_day(2460993, 2461000) == ui::RunDay::Older);

  // A cell a function, in order.
  const std::vector<CellState> few = {CellState::Done, CellState::Failed, CellState::InFlight, CellState::Waiting};
  const auto cells = ui::grid_cells(few);
  REQUIRE(cells.size() == 4);
  for (std::size_t i = 0; i < few.size(); ++i) {
    CHECK(cells[i].state == few[i]);
    CHECK(cells[i].first == i);
    CHECK(cells[i].count == 1);
  }
  CHECK(ui::grid_cells({}).empty());
  // More than fit: each cell stands for several, a failure showing over the rest, then work
  // under way, then work waiting; done only where all are.
  std::vector<CellState> many(2500, CellState::Done);
  many[4] = CellState::Waiting;
  many[5] = CellState::InFlight;
  many[10] = CellState::Failed;
  many[2499] = CellState::Waiting;
  const auto packed = ui::grid_cells(many);
  REQUIRE(packed.size() == 834);  // three a cell: 2500 / 3, rounded up
  CHECK(packed[0].count == 3);
  CHECK(packed[0].state == CellState::Done);
  CHECK(packed[1].first == 3);
  CHECK(packed[1].state == CellState::InFlight);  // 3, 4 waiting, 5 under way
  CHECK(packed[3].state == CellState::Failed);    // 9, 10, 11
  CHECK(packed.back().first == 2499);
  CHECK(packed.back().count == 1);
  CHECK(packed.back().state == CellState::Waiting);
  CHECK(ui::grid_cells(std::vector<CellState>(1024, CellState::Done)).size() == 1024);
  CHECK(ui::grid_cells(std::vector<CellState>(1025, CellState::Done)).size() == 513);

  // Its pace: none from the first answer or the first seconds; then functions a minute and the time left.
  CHECK_FALSE(ui::batch_pace(1, std::chrono::seconds(60), 10).left);
  CHECK_FALSE(ui::batch_pace(10, std::chrono::seconds(2), 10).left);
  const ui::BatchPace pace = ui::batch_pace(41, std::chrono::seconds(60), 246);
  CHECK(pace.per_minute == doctest::Approx(41.0));
  REQUIRE(pace.left);
  CHECK(pace.left->count() == 360);  // 246 at 41 a minute: six minutes
  CHECK(ui::batch_pace(41, std::chrono::seconds(60), 0).left->count() == 0);
}

TEST_CASE("an agent's steps in words: a built-in tool's own, a list or search by its name, another tool by its name") {
  using geryon::ui::step_words;
  const auto args = [](std::map<std::string, std::string> given) {
    return [given = std::move(given)](std::string_view key) {
      const auto it = given.find(std::string(key));
      return it == given.end() ? std::string() : it->second;
    };
  };
  auto w = step_words("decompile", args({{"function", "drain"}}));
  CHECK(w.doing == "Decompiling");
  CHECK(w.done == "Decompiled");
  CHECK(w.subject == "drain");
  CHECK(w.about == "function");
  CHECK(w.after.empty());
  w = step_words("rename", args({{"target", "FUN_00101190"}, {"new_name", "parse_record"}}));
  using geryon::ui::StepState;
  CHECK(w.done == "Renamed");
  CHECK(w.subject.empty());
  CHECK(w.was == "FUN_00101190");
  CHECK(w.now == "parse_record");
  CHECK(w.line(StepState::Running) == "Renaming FUN_00101190 to parse_record");
  CHECK(w.said(StepState::Staged) == "Staged a rename");
  CHECK(w.line(StepState::Nothing) == "Nothing to change at FUN_00101190");
  // A place without a name is named.
  w = step_words("rename", args({{"target", "00101190"}, {"new_name", "parse_record"}}));
  CHECK(w.line(StepState::Done) == "Named 00101190 parse_record");
  CHECK(w.about == "address");
  w = step_words("rename_variable", args({{"function", "parse_record"}, {"name", "local_10"}, {"new_name", "len"}}));
  CHECK(w.line(StepState::Staged) == "Staged a rename in parse_record local_10 to len");
  CHECK(w.subject == "parse_record");
  // A move of the view, made or suggested; a view by its name, not its id.
  w = step_words("goto", args({{"address", "checksum"}}));
  CHECK(w.line(StepState::Done) == "Went to checksum");
  CHECK(w.line(StepState::Suggested) == "Suggested going to checksum");
  w = step_words("open_view", args({{"view", "function_graph"}}));
  CHECK(w.line(StepState::Done) == "Opened the function graph");
  w = step_words("open_view", args({{"view", "decompiler"}, {"address", "main"}}));
  CHECK(w.line(StepState::Suggested) == "Suggested opening the decompiler at main");
  w = step_words("highlight", args({{"ranges", "00101190"}, {"ranges#", "1"}}));
  CHECK(w.line(StepState::Done) == "Marked 00101190 in the listing");
  w = step_words("highlight", args({{"ranges#", "3"}}));
  CHECK(w.line(StepState::Done) == "Marked 3 places in the listing");
  // The first of the arguments it may be about; words after that name nothing given are left out.
  w = step_words("disassemble", args({{"address", "00101190"}}));
  CHECK(w.subject == "00101190");
  CHECK(w.about == "address");
  w = step_words("compare_functions", args({{"function", "f"}}));
  CHECK(w.after.empty());
  w = step_words("list_tags", args({}));
  CHECK(w.doing == "Listing tags");
  CHECK(w.done == "Listed tags");
  CHECK(w.subject.empty());
  w = step_words("search_strings", args({{"contains", "http"}}));
  CHECK(w.done == "Searched strings");
  // A finding reported as it goes: what it noted, in words, about no one thing.
  w = step_words("report_finding", args({{"title", "an unchecked length"}, {"function", "parse_record"}}));
  CHECK(w.doing == "Noting an unchecked length");
  CHECK(w.done == "Noted an unchecked length");
  CHECK(w.subject.empty());
  w = step_words("my_tool", args({{"address", "00400000"}}));
  CHECK(w.doing == "Running my_tool");
  CHECK(w.done == "Ran my_tool");
  CHECK(w.subject == "00400000");
}

TEST_CASE("English plurals: a word marked (s), (es) or (ies) that goes with %n, by the count") {
  using geryon::ui::english_plurals;
  CHECK(english_plurals("%n row(s)", 1) == "%n row");
  CHECK(english_plurals("%n row(s)", 0) == "%n rows");
  CHECK(english_plurals("%n row(s)", 2) == "%n rows");
  CHECK(english_plurals("Canceled: %n match(es) so far", 1) == "Canceled: %n match so far");
  CHECK(english_plurals("Canceled: %n match(es) so far", 3) == "Canceled: %n matches so far");
  CHECK(english_plurals("%n librar(ies)", 1) == "%n library");
  CHECK(english_plurals("%n librar(ies)", 4) == "%n libraries");
  CHECK(english_plurals("%Ln row(s)", 1) == "%Ln row");
  CHECK(english_plurals("%Ln error(s)", 1) == "%Ln error");  // the count grouped by thousands
  CHECK(english_plurals("%Ln error(s) in %L1 line(s)", 2) == "%Ln errors in %L1 line(s)");
  CHECK(english_plurals("%n entry(ies)", 1) == "%n entry");
  CHECK(english_plurals("%n entry(ies)", 2) == "%n entries");
  CHECK(english_plurals("Line %1: +%n more range(s)", 2) == "Line %1: +%n more ranges");
  // Another number's word is left: it's said with its own.
  CHECK(english_plurals("%n read(s), %1 write(s), %2 address(es) taken", 1) == "%n read, %1 write(s), %2 address(es) taken");
  CHECK(english_plurals("%1: %n function(s)", 1) == "%1: %n function");
  CHECK_FALSE(english_plurals("Remove selected path(s) from list", 2));  // no count
  CHECK_FALSE(english_plurals("%n done", 2));                            // nothing to settle
  CHECK_FALSE(english_plurals("(s) before %n", 2));
}
