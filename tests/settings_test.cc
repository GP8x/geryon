#include <doctest/doctest.h>

#include <atomic>
#include <condition_variable>
#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <thread>

#include "geryon/settings/builtin.hh"
#include "geryon/settings/files.hh"
#include "geryon/settings/history.hh"
#include "geryon/settings/profile.hh"
#include "geryon/settings/reference.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"
#include "geryon/settings/watch.hh"
#include "test_support.hh"

using namespace geryon;
using namespace geryon::settings;

namespace {

Spec make(std::string key, Type type, Value def, ScopeMask scopes = kUpToProgram) {
  Spec s;
  s.key = std::move(key);
  s.type = type;
  s.default_value = std::move(def);
  s.category = "Test";
  s.doc = "A test setting.";
  s.scopes = scopes;
  return s;
}

Registry test_registry() {
  Registry r;
  REQUIRE(r.add(make("ui.flag", Type::Bool, false)));
  REQUIRE(r.add(make("ui.count", Type::Int, std::int64_t{3})));
  {
    Spec s = make("ui.ratio", Type::Float, 0.5);
    s.min = 0;
    s.max = 1;
    REQUIRE(r.add(std::move(s)));
  }
  {
    Spec s = make("ui.mode", Type::Enum, std::string("dark"));
    s.enum_values = {"dark", "light"};
    s.former_values = {{"night", "dark"}};
    s.aliases = {"ui.theme_mode"};
    REQUIRE(r.add(std::move(s)));
  }
  REQUIRE(r.add(make("ui.timeout", Type::Duration, std::string("2s"))));
  REQUIRE(r.add(make("ui.paths", Type::List, StringList{"a"})));
  REQUIRE(r.add(make("ui.accent", Type::Color, std::string("accent.default"))));
  REQUIRE(r.add(make("ai.enabled", Type::Bool, true, kSystemAndUser)));
  return r;
}

}  // namespace

TEST_CASE("spec: validation normalizes and rejects") {
  Registry r = test_registry();
  const Spec& ratio = *r.find("ui.ratio");
  CHECK(std::get<double>(*validate(ratio, std::int64_t{1})) == 1.0);
  CHECK_FALSE(validate(ratio, 1.5));
  CHECK_FALSE(validate(ratio, std::string("x")));

  const Spec& timeout = *r.find("ui.timeout");
  CHECK(std::get<std::int64_t>(timeout.default_value) == 2000);
  CHECK(std::get<std::int64_t>(*validate(timeout, std::string("250ms"))) == 250);
  CHECK(std::get<std::int64_t>(*validate(timeout, std::string("1.5m"))) == 90'000);
  CHECK(std::get<std::int64_t>(*validate(timeout, std::int64_t{7})) == 7);
  CHECK_FALSE(validate(timeout, std::string("soon")));
  CHECK(format_display(timeout, std::int64_t{2000}) == "2s");
  CHECK(format_display(timeout, std::int64_t{250}) == "250ms");

  const Spec& mode = *r.find("ui.mode");
  CHECK(validate(mode, std::string("light")));
  CHECK_FALSE(validate(mode, std::string("purple")));
  CHECK(std::get<std::string>(*validate(mode, std::string("night"))) == "dark");  // its former name

  const Spec& accent = *r.find("ui.accent");
  CHECK(validate(accent, std::string("#11aaFF")));
  CHECK(validate(accent, std::string("#11aaff80")));
  CHECK_FALSE(validate(accent, std::string("#12345")));
  CHECK_FALSE(validate(accent, std::string("Not A Token")));
}

TEST_CASE("spec: parse_text") {
  Registry r = test_registry();
  CHECK(std::get<bool>(*parse_text(*r.find("ui.flag"), "on")) == true);
  CHECK(std::get<std::int64_t>(*parse_text(*r.find("ui.count"), "0x10")) == 16);
  CHECK(std::get<std::int64_t>(*parse_text(*r.find("ui.count"), "-4")) == -4);
  CHECK_FALSE(parse_text(*r.find("ui.count"), "4x"));
  CHECK(std::get<StringList>(*parse_text(*r.find("ui.paths"), "x, y")) == StringList{"x", "y"});
  CHECK(std::get<StringList>(*parse_text(*r.find("ui.paths"), R"(["a,b", "c"])")) ==
        StringList{"a,b", "c"});
  CHECK(std::get<StringList>(*parse_text(*r.find("ui.paths"), "")).empty());
}

TEST_CASE("registry: key rules") {
  Registry r;
  CHECK_FALSE(r.add(make("nodot", Type::Bool, false)));
  CHECK_FALSE(r.add(make("Upper.case", Type::Bool, false)));
  CHECK_FALSE(r.add(make("a..b", Type::Bool, false)));
  REQUIRE(r.add(make("a.b", Type::Bool, false)));
  CHECK_FALSE(r.add(make("a.b", Type::Bool, false)));    // duplicate
  CHECK_FALSE(r.add(make("a.b.c", Type::Bool, false)));  // a.b would be both a value and a table
  CHECK_FALSE(r.add(make("a", Type::Bool, false)));
  Spec bad_default = make("a.c", Type::Int, std::string("x"));
  CHECK_FALSE(r.add(std::move(bad_default)));
  Spec no_doc = make("a.d", Type::Bool, false);
  no_doc.doc.clear();
  CHECK_FALSE(r.add(std::move(no_doc)));
  Spec enum_without_values = make("a.e", Type::Enum, std::string("x"));
  CHECK_FALSE(r.add(std::move(enum_without_values)));
}

TEST_CASE("registry: builtin settings register") {
  Registry r;
  REQUIRE(register_builtin_settings(r));
  CHECK(r.find(keys::log_level.name) != nullptr);
  CHECK(r.find(keys::reload_debounce.name) != nullptr);
}

TEST_CASE("store: a snapshot has the layers as they were, and is its own from then on") {
  Registry reg;
  REQUIRE(reg.add(make("decompiler.x", Type::String, std::string("d"), kUpToFunction)));
  const Key<std::string> x{"decompiler.x"};
  Store store(reg);
  store.replace_layers(Scope::User, {}, {Layer{Scope::User, "mine", true, {{"decompiler.x", std::string("u")}}, {}}});
  store.replace_layers(Scope::Project, "proj", {Layer{Scope::Project, "its", true, {{"decompiler.x", std::string("p")}}, {}}});
  CHECK(store.has_layers(Scope::User));
  CHECK(store.has_layers(Scope::Project, "proj"));
  CHECK_FALSE(store.has_layers(Scope::Project, "another"));
  CHECK_FALSE(store.has_layers(Scope::Function, "f"));
  int heard = 0;
  auto subscription = store.subscribe([&](const std::vector<std::string>&) { ++heard; });

  const std::unique_ptr<Store> copy = store.snapshot();
  CHECK(copy->get(x) == "u");
  CHECK(copy->get(x, Context{.project = "proj"}) == "p");
  // What the copy is given the store doesn't have, and its subscribers don't hear of.
  copy->replace_layers(Scope::Function, "f", {Layer{Scope::Function, "one function's", true, {{"decompiler.x", std::string("f")}}, {}}});
  CHECK(heard == 0);
  CHECK(copy->get(x, Context{.project = "proj", .program = "prog", .function = "f"}) == "f");
  CHECK(copy->has_layers(Scope::Function, "f"));
  CHECK_FALSE(store.has_layers(Scope::Function, "f"));
  CHECK(store.get(x, Context{.project = "proj", .program = "prog", .function = "f"}) == "p");
  // And what the store loses, the copy keeps.
  store.replace_layers(Scope::User, {}, {});
  CHECK(heard == 1);
  CHECK(store.get(x) == "d");
  CHECK(copy->get(x) == "u");
}

TEST_CASE("store: a setting declared after the start takes the value its files kept for it") {
  Registry reg;
  REQUIRE(reg.add(make("ui.count", Type::Int, std::int64_t{1}, kSystemAndUser)));
  Store store(reg);
  // The user's file says something of a script's setting before the script declares it: kept.
  ParsedLayer user = parse_layer("[scripts.sizes]\nleast = 64\nnames = [\"a\", \"b\"]\nwrong = \"text\"\n", "user.toml", Scope::User, reg, false);
  CHECK(user.layer.unknown.size() == 3);
  user.layer.writable = true;  // the user's managed file, as loading marks it
  store.replace_layers(Scope::User, {}, {std::move(user.layer)});
  std::vector<std::string> heard;
  auto subscription = store.subscribe([&](const std::vector<std::string>& keys) { heard.insert(heard.end(), keys.begin(), keys.end()); });

  Spec least = make("scripts.sizes.least", Type::Int, std::int64_t{10}, kUpToProgram);
  least.category = "Scripts/sizes";
  REQUIRE(store.declare(least));
  CHECK(store.get(Key<std::int64_t>{"scripts.sizes.least"}) == 64);
  CHECK(heard == std::vector<std::string>{"scripts.sizes.least"});
  CHECK(reg.find("scripts.sizes.least") != nullptr);
  REQUIRE(store.declare(make("scripts.sizes.names", Type::List, StringList{}, kUpToProgram)));
  CHECK(store.get(Key<StringList>{"scripts.sizes.names"}) == StringList{"a", "b"});
  // A value that isn't one of its type stays as it was in the file, and the default stands.
  REQUIRE(store.declare(make("scripts.sizes.wrong", Type::Int, std::int64_t{3}, kUpToProgram)));
  CHECK(store.get(Key<std::int64_t>{"scripts.sizes.wrong"}) == 3);
  CHECK(store.writable_layer(Scope::User)->unknown.contains("scripts.sizes.wrong"));
  // Declared again: nothing, of the same type; refused, of another.
  CHECK(store.declare(least).has_value());
  CHECK_FALSE(store.declare(make("scripts.sizes.least", Type::String, std::string(), kUpToProgram)).has_value());
  // It is set, and saved, as any setting is.
  REQUIRE(store.set("scripts.sizes.least", std::int64_t{128}, Scope::User));
  CHECK(store.get(Key<std::int64_t>{"scripts.sizes.least"}) == 128);
  // A store over a registry it may not grow declares nothing.
  const Registry& fixed = reg;
  Store frozen(fixed);
  CHECK_FALSE(frozen.declare(make("scripts.other.x", Type::Int, std::int64_t{1}, kUpToProgram)).has_value());
  CHECK(frozen.declare(least).has_value());  // one there already is there
}

TEST_CASE("store: Ghidra's preferences stand in while a setting is unset") {
  Registry reg;
  Spec places = make("analysis.places", Type::List, StringList{"."}, kSystemAndUser);
  places.ghidra_preference = "Places";
  REQUIRE(reg.add(std::move(places)));
  Spec where = make("analysis.where", Type::String, std::string("here"), kSystemAndUser);
  where.ghidra_preference = "Where";
  REQUIRE(reg.add(std::move(where)));
  REQUIRE(reg.add(make("analysis.other", Type::String, std::string("x"), kSystemAndUser)));
  Store store(reg);
  const std::map<std::string, std::string, std::less<>> prefs{{"Places", " a ; ;b;"}, {"Where", "  "}, {"Other", "y"}};
  std::vector<std::string> changed;
  auto subscription = store.subscribe([&](const std::vector<std::string>& keys) { changed = keys; });
  store.set_ghidra_preferences(
      [&](std::string_view name) -> std::optional<std::string> {
        const auto it = prefs.find(name);
        return it == prefs.end() ? std::nullopt : std::optional(it->second);
      },
      "prefs");
  CHECK(changed == std::vector<std::string>{"analysis.places"});
  auto r = store.resolve("analysis.places");
  REQUIRE(r);
  CHECK(std::get<StringList>(r->value) == StringList{"a", "b"});
  CHECK(r->origin.scope == Scope::Default);
  CHECK(r->origin.source == "prefs");
  // A blank one is none, and a setting that names none has none.
  CHECK(store.get(Key<std::string>{"analysis.where"}) == "here");
  CHECK(store.resolve("analysis.where")->origin.source.empty());
  CHECK(store.get(Key<std::string>{"analysis.other"}) == "x");
  // Geryon's own comes first.
  store.replace_layers(Scope::User, {}, {Layer{Scope::User, "mine", true, {{"analysis.places", StringList{"c"}}}, {}}});
  CHECK(store.get(Key<StringList>{"analysis.places"}) == StringList{"c"});
  store.replace_layers(Scope::User, {}, {});
  // Turned off, the default again.
  store.set_ghidra_preferences({}, {});
  CHECK(store.get(Key<StringList>{"analysis.places"}) == StringList{"."});
}

TEST_CASE("store: precedence, contexts, aliases") {
  Registry reg = test_registry();
  Store store(reg);
  CHECK(store.get(Key<std::int64_t>{"ui.count"}) == 3);

  Layer system{Scope::System, "sys", false, {{"ui.count", std::int64_t{10}}}, {}};
  Layer user_frag{Scope::User, "frag", false, {{"ui.count", std::int64_t{20}}}, {}};
  Layer user_managed{Scope::User, "managed", true, {{"ui.count", std::int64_t{30}}}, {}};
  store.replace_layers(Scope::System, {}, {system});
  store.replace_layers(Scope::User, {}, {user_frag, user_managed});
  auto r = store.resolve("ui.count");
  REQUIRE(r);
  CHECK(std::get<std::int64_t>(r->value) == 30);
  CHECK(r->origin.source == "managed");
  REQUIRE(r->overridden.size() == 2);
  CHECK(r->overridden[0].source == "frag");
  CHECK(r->overridden[1].source == "sys");

  Layer project{Scope::Project, "proj", true, {{"ui.count", std::int64_t{40}}}, {}};
  store.replace_layers(Scope::Project, "p1", {project});
  CHECK(store.get(Key<std::int64_t>{"ui.count"}) == 30);  // no project in context
  CHECK(store.get(Key<std::int64_t>{"ui.count"}, Context{.project = "p1"}) == 40);
  CHECK(store.get(Key<std::int64_t>{"ui.count"}, Context{.project = "other"}) == 30);

  REQUIRE(store.set("ui.count", std::int64_t{50}, Scope::Program, "prog"));
  CHECK(store.get(Key<std::int64_t>{"ui.count"}, Context{.project = "p1", .program = "prog"}) == 50);

  // Aliases resolve to the canonical key.
  REQUIRE(store.set("ui.theme_mode", std::string("light"), Scope::User));
  CHECK(store.get(Key<std::string>{"ui.mode"}) == "light");
}

TEST_CASE("store: scope restrictions and validation on set") {
  Registry reg = test_registry();
  Store store(reg);
  CHECK(store.set("ai.enabled", false, Scope::User));
  auto bad_scope = store.set("ai.enabled", false, Scope::Project, "p");
  REQUIRE_FALSE(bad_scope);
  CHECK(bad_scope.error().code == Errc::InvalidArgument);
  CHECK_FALSE(store.set("ui.ratio", 2.0, Scope::User));
  CHECK_FALSE(store.set("ui.count", std::int64_t{1}, Scope::Project));  // needs a context id
  CHECK_FALSE(store.set("no.such", true, Scope::User));
  CHECK_FALSE(store.set("ui.flag", true, Scope::Default));
}

TEST_CASE("store: system locks win over everything") {
  Registry reg = test_registry();
  Store store(reg);
  store.replace_layers(Scope::System, {}, {Layer{Scope::System, "sys", false, {{"ai.enabled", false}}, {}}});
  store.replace_layers(Scope::User, {}, {Layer{Scope::User, "user", true, {{"ai.enabled", true}}, {}}});
  CHECK(store.get(Key<bool>{"ai.enabled"}) == true);

  store.set_locks({"ai.enabled"});
  auto r = store.resolve("ai.enabled");
  REQUIRE(r);
  CHECK(std::get<bool>(r->value) == false);
  CHECK(r->locked);
  CHECK(r->origin.scope == Scope::System);
  REQUIRE(r->overridden.size() == 1);
  CHECK(r->overridden[0].scope == Scope::User);
  auto attempt = store.set("ai.enabled", true, Scope::User);
  REQUIRE_FALSE(attempt);
  CHECK(attempt.error().code == Errc::Locked);

  // Locked without a system value: fixed at the default.
  store.set_locks({"ui.flag"});
  store.replace_layers(Scope::User, {}, {Layer{Scope::User, "user", true, {{"ui.flag", true}}, {}}});
  CHECK(store.get(Key<bool>{"ui.flag"}) == false);
}

TEST_CASE("store: subscribers hear only real changes") {
  Registry reg = test_registry();
  Store store(reg);
  std::vector<std::vector<std::string>> events;
  auto sub = store.subscribe([&](const std::vector<std::string>& keys) { events.push_back(keys); });

  REQUIRE(store.set("ui.count", std::int64_t{5}, Scope::User));
  REQUIRE(store.set("ui.count", std::int64_t{5}, Scope::User));  // no effective change
  REQUIRE(store.reset("ui.count", Scope::User));
  REQUIRE(events.size() == 2);
  CHECK(events[0] == std::vector<std::string>{"ui.count"});

  sub.reset();
  REQUIRE(store.set("ui.count", std::int64_t{6}, Scope::User));
  CHECK(events.size() == 2);
}

TEST_CASE("files: parse, diagnostics, unknown keys, locks") {
  Registry reg = test_registry();
  const char* text = R"(
locked = ["ai.enabled", "no.such"]

[ui]
count = 7
ratio = 9.0          # out of range
theme_mode = "light" # alias
paths = ["x", "y"]
future_option = { nested = 1 }

[ai]
enabled = false
)";
  ParsedLayer system = parse_layer(text, "sys.toml", Scope::System, reg, true);
  CHECK(system.locks == std::set<std::string, std::less<>>{"ai.enabled"});
  CHECK(std::get<std::int64_t>(system.layer.values.at("ui.count")) == 7);
  CHECK_FALSE(system.layer.values.contains("ui.ratio"));
  CHECK(std::get<std::string>(system.layer.values.at("ui.mode")) == "light");
  CHECK(system.layer.unknown.contains("ui.future_option.nested"));
  CHECK(system.diagnostics.size() >= 4);  // ratio, alias, unknown, bad lock entry

  ParsedLayer user = parse_layer(text, "user.toml", Scope::User, reg, false);
  CHECK(user.locks.empty());  // locks only count in system configuration

  ParsedLayer broken = parse_layer("[ui\ncount = ", "broken.toml", Scope::User, reg, false);
  CHECK(broken.layer.values.empty());
  REQUIRE(broken.diagnostics.size() == 1);
  CHECK(broken.diagnostics[0].message.find("line") != std::string::npos);

  // A table header that doesn't start like one is an error too, not an abort (toml++ assumes).
  for (const char* bad : {"[[[", "[!]", "[.a]", "[ $ ]", "[[ # ]]", "[\x01]"}) {
    CAPTURE(bad);
    ParsedLayer header = parse_layer(bad, "bad.toml", Scope::User, reg, false);
    CHECK(header.layer.values.empty());
    CHECK(header.diagnostics.size() == 1);
  }
  // So is a letter outside a string near U+00A0 or U+3000, which toml++ asks about whitespace for.
  for (const char* bad : {"\xca\x91t{", "\xc3\xa9 = 1", "[ui]\ncount = \xc3\xa9", "a\xe3\x82\x80 = 1", "a = 1 \xd2\x80"}) {
    CAPTURE(bad);
    ParsedLayer letter = parse_layer(bad, "bad.toml", Scope::User, reg, false);
    CHECK(letter.layer.values.empty());
    CHECK(letter.diagnostics.size() == 1);
  }
  // U+00A0 itself isn't whitespace in TOML either, but toml++ knew that already.
  CHECK(parse_layer("a\xc2\xa0= 1", "nbsp.toml", Scope::User, reg, false).diagnostics.size() == 1);
  CHECK(parse_layer("# \xc3\xa9 \xca\x91\n", "comment.toml", Scope::User, reg, false).diagnostics.empty());
}

TEST_CASE("files: managed file round-trips, keeps unknown keys, is deterministic") {
  Registry reg = test_registry();
  Layer l{Scope::User, "managed", true, {}, {}};
  l.values["ui.count"] = std::int64_t{9};
  l.values["ui.paths"] = StringList{"q\"uote", "back\\slash"};
  l.values["ui.ratio"] = 0.25;
  l.values["ai.enabled"] = false;
  l.unknown["ui.later"] = "[ 1, 2 ]";
  const std::string text = render_managed(l, reg);
  CHECK(text == render_managed(l, reg));
  CHECK(text.find("# A test setting.") != std::string::npos);

  ParsedLayer back = parse_layer(text, "again", Scope::User, reg, false);
  CHECK(back.layer.values == l.values);
  CHECK(back.layer.unknown.contains("ui.later"));
}

TEST_CASE("files: conf.d fragments load first; the managed file wins and is saved") {
  test::TempDir dir;
  Registry reg = test_registry();
  dir.write("user/conf.d/20-b.toml", "[ui]\ncount = 2\n");
  dir.write("user/conf.d/10-a.toml", "[ui]\ncount = 1\nflag = true\n");
  dir.write("user/settings.toml", "[ui]\ncount = 3\n");

  Store store(reg);
  auto diags = load_standard(store, {dir.path() / "system", dir.path() / "user"});
  CHECK(diags.empty());
  CHECK(store.get(Key<std::int64_t>{"ui.count"}) == 3);
  CHECK(store.get(Key<bool>{"ui.flag"}) == true);
  REQUIRE(store.resolve("ui.count")->overridden.size() == 2);

  REQUIRE(store.set("ui.count", std::int64_t{4}, Scope::User));
  REQUIRE(save_scope(store, Scope::User, dir.path() / "user"));
  Store fresh(reg);
  load_standard(fresh, {dir.path() / "system", dir.path() / "user"});
  CHECK(fresh.get(Key<std::int64_t>{"ui.count"}) == 4);
  // Fragments are never rewritten.
  CHECK(*read_text_file(dir.path() / "user/conf.d/10-a.toml") == "[ui]\ncount = 1\nflag = true\n");
}

TEST_CASE("files: system locks load from the system directory") {
  test::TempDir dir;
  Registry reg = test_registry();
  dir.write("system/settings.toml", "locked = [\"ai.enabled\"]\n[ai]\nenabled = false\n");
  dir.write("user/settings.toml", "[ai]\nenabled = true\n");
  Store store(reg);
  load_standard(store, {dir.path() / "system", dir.path() / "user"});
  CHECK(store.is_locked("ai.enabled"));
  CHECK(store.get(Key<bool>{"ai.enabled"}) == false);
}

TEST_CASE("watcher: reloads after a file changes") {
  test::TempDir dir;
  std::filesystem::create_directories(dir.path() / "user" / "conf.d");
  std::mutex m;
  std::condition_variable cv;
  int calls = 0;
  auto watcher = ConfigWatcher::start({dir.path() / "user"}, std::chrono::milliseconds(50), [&] {
    const std::lock_guard lock(m);
    ++calls;
    cv.notify_all();
  });
  REQUIRE(watcher);
  dir.write("user/conf.d/x.toml", "[ui]\ncount = 1\n");
  std::unique_lock lock(m);
  CHECK(cv.wait_for(lock, std::chrono::seconds(5), [&] { return calls > 0; }));
}

TEST_CASE("reference: deterministic and complete") {
  Registry reg = test_registry();
  const std::string md = render_reference_markdown(reg);
  CHECK(md == render_reference_markdown(reg));
  for (const Spec* s : reg.all()) CHECK(md.find("`" + s->key + "`") != std::string::npos);
  CHECK(md.find("was `ui.theme_mode`") != std::string::npos);
}

TEST_CASE("profiles: export what one person set, import it elsewhere") {
  Registry r = test_registry();
  Store mine(r);
  REQUIRE(mine.set("ui.flag", true, Scope::User));
  REQUIRE(mine.set("ui.count", std::int64_t{7}, Scope::User));
  REQUIRE(mine.set("ai.enabled", false, Scope::User));
  const std::string ui_only = export_profile(mine, Scope::User, {"ui"});
  CHECK(ui_only.find("flag = true") != std::string::npos);
  CHECK(ui_only.find("count = 7") != std::string::npos);
  CHECK(ui_only.find("enabled") == std::string::npos);

  Store theirs(r);
  auto skipped = import_profile(theirs, export_profile(mine, Scope::User), "profile.toml", Scope::User);
  REQUIRE(skipped);
  CHECK(skipped->empty());
  CHECK(theirs.get(Key<bool>{"ui.flag"}));
  CHECK(theirs.get(Key<std::int64_t>{"ui.count"}) == 7);
  CHECK(!theirs.get(Key<bool>{"ai.enabled"}));
  // Bad values, unknown keys and scopes a key can't be set at are reported, not applied.
  auto bad = import_profile(theirs, "[ui]\nratio = 5.0\nnope = 1\n[ai]\nenabled = true\n", "bad.toml", Scope::Project, "p");
  REQUIRE(bad);
  CHECK(bad->size() == 3);
}

TEST_CASE("a remembered choice (a dialog's last) is no preference: in no profile and no history, saved as any other") {
  Registry r = test_registry();
  {
    Spec s = make("ui.last_folder", Type::String, std::string());
    s.remembered = true;
    REQUIRE(r.add(std::move(s)));
  }
  Store store(r);
  test::TempDir dir;
  History history(store, dir.path() / "history.toml");
  REQUIRE(store.set("ui.flag", true, Scope::User));
  REQUIRE(store.set("ui.last_folder", std::string("/srv/out"), Scope::User));
  const std::string profile = export_profile(store, Scope::User);
  CHECK(profile.find("flag = true") != std::string::npos);
  CHECK(profile.find("last_folder") == std::string::npos);
  const auto e = history.entries();
  REQUIRE(e.size() == 1);
  CHECK(e[0].key == "ui.flag");
  REQUIRE(save_scope(store, Scope::User, dir.path()));
  std::ifstream saved(dir.path() / "settings.toml");
  const std::string text{std::istreambuf_iterator<char>(saved), {}};
  CHECK(text.find("last_folder = \"/srv/out\"") != std::string::npos);
}

namespace {
std::int64_t fake_now = 1000;
std::int64_t fake_clock() { return fake_now; }
}  // namespace

TEST_CASE("history: the last changes to your settings and the project's, old and new, a quick run of them one, kept in a file") {
  test::TempDir dir;
  const auto file = dir.path() / "history.toml";
  Registry r = test_registry();
  Store store(r);
  fake_now = 1000;
  {
    History history(store, file, 3);
    history.set_clock(&fake_clock);
    REQUIRE(store.set("ui.count", std::int64_t{5}, Scope::User));
    auto e = history.entries();
    REQUIRE(e.size() == 1);
    CHECK(e[0].key == "ui.count");
    CHECK(e[0].scope == Scope::User);
    CHECK_FALSE(e[0].was.has_value());
    CHECK(e[0].now == Value{std::int64_t{5}});
    CHECK(e[0].when == 1000);
    // A slider dragged: one change, from where it started to where it stopped.
    fake_now = 1010;
    REQUIRE(store.set("ui.count", std::int64_t{6}, Scope::User));
    REQUIRE(store.set("ui.count", std::int64_t{7}, Scope::User));
    e = history.entries();
    REQUIRE(e.size() == 1);
    CHECK_FALSE(e[0].was.has_value());
    CHECK(e[0].now == Value{std::int64_t{7}});
    // Later, a change of its own; taken out is a change too.
    fake_now = 2000;
    REQUIRE(store.reset("ui.count", Scope::User));
    REQUIRE(store.set("ui.mode", std::string("light"), Scope::Project, "p1"));
    e = history.entries();
    REQUIRE(e.size() == 3);
    CHECK(e[0].key == "ui.mode");
    CHECK(e[0].scope == Scope::Project);
    CHECK(e[1].key == "ui.count");
    CHECK(e[1].was == Value{std::int64_t{7}});
    CHECK_FALSE(e[1].now.has_value());
    // Back as it was within the run: no change at all.
    fake_now = 3000;
    REQUIRE(store.set("ui.flag", true, Scope::User));
    REQUIRE(store.reset("ui.flag", Scope::User));
    CHECK(history.entries().size() == 3);
    CHECK(history.entries()[0].key == "ui.mode");
    // A program's or a function's settings aren't kept; nor a project opening (its layers replaced).
    REQUIRE(store.set("ui.count", std::int64_t{9}, Scope::Program, "prog"));
    Layer opened;
    opened.values["ui.ratio"] = 0.25;
    store.replace_layers(Scope::Project, "p2", {opened});
    CHECK(history.entries().size() == 3);
    // Your file read again, edited by hand: kept, the oldest going.
    Layer edited;
    edited.writable = true;
    edited.values["ui.paths"] = StringList{"x", "y"};
    fake_now = 4000;
    store.replace_layers(Scope::User, {}, {edited});
    e = history.entries();
    REQUIRE(e.size() == 3);
    CHECK(e[0].key == "ui.paths");
    CHECK(e[0].now == Value{StringList{"x", "y"}});
    CHECK(e[2].key == "ui.count");
  }
  // Gone, it hears nothing; read again from its file, it's as it was.
  REQUIRE(store.set("ui.flag", true, Scope::User));
  History again(store, file, 3);
  const auto e = again.entries();
  REQUIRE(e.size() == 3);
  CHECK(e[0].key == "ui.paths");
  CHECK(e[0].now == Value{StringList{"x", "y"}});
  CHECK(e[0].when == 4000);
  CHECK(e[1].scope == Scope::Project);
  CHECK(e[1].now == Value{std::string("light")});
  CHECK(e[2].was == Value{std::int64_t{7}});
  CHECK_FALSE(e[2].now.has_value());
}

TEST_CASE("history: a start changes nothing in the file, whatever a setting's type; a time an earlier version quoted again and again reads as it was") {
  test::TempDir dir;
  const auto file = dir.path() / "history.toml";
  const auto read = [&file] {
    std::ifstream in(file);
    return std::string{std::istreambuf_iterator<char>(in), {}};
  };
  Registry r = test_registry();
  REQUIRE(r.add(make("ui.name", Type::String, std::string("a \"b\""))));
  REQUIRE(r.add(make("ui.folder", Type::Path, std::string())));
  REQUIRE(r.add(make("ui.key", Type::KeyBinding, std::string("Ctrl+P"))));
  REQUIRE(r.add(make("ui.font", Type::Font, std::string())));
  const std::map<std::string, Value> values{{"ui.flag", true},
                                            {"ui.count", std::int64_t{8}},
                                            {"ui.ratio", 0.25},
                                            {"ui.mode", std::string("light")},
                                            {"ui.timeout", std::int64_t{1500}},
                                            {"ui.paths", StringList{"x\\y", "z"}},
                                            {"ui.accent", std::string("#112233")},
                                            {"ui.name", std::string("\"q\" \\ \n")},
                                            {"ui.folder", std::string("C:\\a b")},
                                            {"ui.key", std::string("Ctrl+K, Ctrl+S")},
                                            {"ui.font", std::string("Mono")}};
  std::string first;
  {
    Store store(r);
    History history(store, file);
    fake_now = 1000;
    history.set_clock(&fake_clock);
    for (const auto& [key, value] : values) REQUIRE(store.set(key, value, Scope::User));
    fake_now = 5000;
    for (const auto& [key, value] : values) REQUIRE(store.reset(key, Scope::User));
    first = read();
  }
  for (int start = 0; start < 3; ++start) {
    Store store(r);
    History history(store, file);
    const auto entries = history.entries();
    CHECK(entries.size() == 20);
    for (const auto& e : entries) CHECK((e.when == 1000 ? e.now : e.was) == values.at(e.key));
    // Written again: one change more, and back as it was.
    fake_now = 9000;
    history.set_clock(&fake_clock);
    REQUIRE(store.set("ai.enabled", false, Scope::User));
    REQUIRE(store.reset("ai.enabled", Scope::User));
    CHECK(read() == first);
  }
  // Quoted once more with each start: unquoted. One that says nothing any more goes.
  std::string text = "500ms";
  for (int start = 0; start < 8; ++start) text = toml_text(make("ui.name", Type::String, std::string()), text);
  std::ofstream(file) << "[[change]]\nkey = \"ui.timeout\"\nscope = \"user\"\nnow = " << toml_text(make("ui.name", Type::String, std::string()), text)
                      << "\nwhen = 7\n\n[[change]]\nkey = \"ui.mode\"\nscope = \"user\"\nwas = \"\\\"sepia\\\"\"\nwhen = 6\n";
  const std::size_t grown = read().size();
  Store store(r);
  const auto mended = History(store, file).entries();
  REQUIRE(mended.size() == 1);
  CHECK(mended[0].now == Value{std::int64_t{500}});
  CHECK(read().size() < grown / 2);
}
